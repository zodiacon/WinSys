#include "pch.h"
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include "EtwSessions.h"
#include <algorithm>
#include <map>
#include <memory>

#pragma comment(lib, "tdh")

using namespace WinSys;

namespace {
	struct GuidLess {
		bool operator()(GUID const& a, GUID const& b) const {
			return memcmp(&a, &b, sizeof(GUID)) < 0;
		}
	};

	struct KnownProvider {
		std::wstring Name;
		EtwProviderSource Source{ EtwProviderSource::None };
	};

	// the providers TDH knows, by GUID
	std::map<GUID, KnownProvider, GuidLess> ProviderNames() {
		std::map<GUID, KnownProvider, GuidLess> names;
		ULONG size = 0;
		if (::TdhEnumerateProviders(nullptr, &size) != ERROR_INSUFFICIENT_BUFFER)
			return names;
		// the list may grow between the calls
		for (int attempt = 0; attempt < 3; attempt++) {
			auto buffer = std::make_unique<BYTE[]>(size);
			auto info = reinterpret_cast<PROVIDER_ENUMERATION_INFO*>(buffer.get());
			auto error = ::TdhEnumerateProviders(info, &size);
			if (error == ERROR_INSUFFICIENT_BUFFER)
				continue;
			if (error != ERROR_SUCCESS)
				break;
			for (ULONG i = 0; i < info->NumberOfProviders; i++) {
				auto& p = info->TraceProviderInfoArray[i];
				// SchemaSource: 0 a manifest, 1 a MOF class
				names.emplace(p.ProviderGuid, KnownProvider{ reinterpret_cast<PCWSTR>(buffer.get() + p.ProviderNameOffset),
					p.SchemaSource == 0 ? EtwProviderSource::Manifest : EtwProviderSource::Mof });
			}
			break;
		}
		return names;
	}

	std::wstring ModeText(ULONG mode) {
		std::wstring text;
		auto add = [&](PCWSTR part) {
			if (!text.empty())
				text += L", ";
			text += part;
		};
		if (mode & EVENT_TRACE_REAL_TIME_MODE)
			add(L"Real time");
		if (mode & EVENT_TRACE_FILE_MODE_CIRCULAR)
			add(L"File (circular)");
		else if (mode & EVENT_TRACE_FILE_MODE_SEQUENTIAL)
			add(L"File (sequential)");
		if (mode & EVENT_TRACE_FILE_MODE_NEWFILE)
			add(L"New file");
		if (mode & EVENT_TRACE_FILE_MODE_APPEND)
			add(L"Append");
		if (mode & EVENT_TRACE_BUFFERING_MODE)
			add(L"Buffering");
		if (mode & EVENT_TRACE_PRIVATE_LOGGER_MODE)
			add(L"Private");
		if (mode & EVENT_TRACE_SYSTEM_LOGGER_MODE)
			add(L"System logger");
		if (mode & EVENT_TRACE_INDEPENDENT_SESSION_MODE)
			add(L"Independent");
		return text;
	}

	// a provider's instances and the sessions that enabled each (TraceGuidQueryInfo)
	std::vector<EtwProviderInstance> QueryProvider(GUID const& guid) {
		ULONG size = 1024;
		std::unique_ptr<BYTE[]> buffer;
		ULONG error = ERROR_INSUFFICIENT_BUFFER;
		for (int attempt = 0; attempt < 4 && error == ERROR_INSUFFICIENT_BUFFER; attempt++) {
			buffer = std::make_unique<BYTE[]>(size);
			ULONG needed = 0;
			error = ::EnumerateTraceGuidsEx(TraceGuidQueryInfo, const_cast<GUID*>(&guid), sizeof(GUID), buffer.get(), size, &needed);
			if (error == ERROR_INSUFFICIENT_BUFFER)
				size = needed > size ? needed : size * 2;
		}
		if (error != ERROR_SUCCESS)
			return {};
		return EtwSessions::ParseGuidInfo(buffer.get(), size);
	}

	void AddPid(std::vector<uint32_t>& pids, uint32_t pid) {
		if (std::find(pids.begin(), pids.end(), pid) == pids.end())
			pids.push_back(pid);
	}
}

std::vector<EtwProviderInstance> EtwSessions::ParseGuidInfo(void const* buffer, size_t size) {
	std::vector<EtwProviderInstance> instances;
	auto bytes = static_cast<BYTE const*>(buffer);
	if (!buffer || size < sizeof(TRACE_GUID_INFO))
		return instances;
	auto info = reinterpret_cast<TRACE_GUID_INFO const*>(bytes);
	size_t offset = sizeof(TRACE_GUID_INFO);
	for (ULONG i = 0; i < info->InstanceCount; i++) {
		if (offset + sizeof(TRACE_PROVIDER_INSTANCE_INFO) > size)
			break;
		auto instance = reinterpret_cast<TRACE_PROVIDER_INSTANCE_INFO const*>(bytes + offset);
		EtwProviderInstance result;
		result.Pid = instance->Pid;
		auto enables = reinterpret_cast<TRACE_ENABLE_INFO const*>(instance + 1);
		if (offset + sizeof(TRACE_PROVIDER_INSTANCE_INFO) + size_t(instance->EnableCount) * sizeof(TRACE_ENABLE_INFO) > size)
			break;
		for (ULONG e = 0; e < instance->EnableCount; e++) {
			auto& enable = enables[e];
			if (enable.IsEnabled)
				result.Enables.push_back({ enable.LoggerId, enable.Level, enable.MatchAnyKeyword, enable.MatchAllKeyword });
		}
		instances.push_back(std::move(result));
		if (instance->NextOffset == 0)
			break;
		offset += instance->NextOffset;
	}
	return instances;
}

std::optional<std::vector<EtwSession>> EtwSessions::Enum() {
	auto state = Read();
	if (state.SessionsError) {
		::SetLastError(state.SessionsError);
		return std::nullopt;
	}
	return std::move(state.Sessions);
}

EtwState EtwSessions::Read() {
	EtwState state;
	// room for each session's name and log file after its properties
	struct Properties {
		EVENT_TRACE_PROPERTIES Props;
		WCHAR LoggerName[1024];
		WCHAR LogFileName[1024];
	};
	ULONG capacity = 64;
	std::vector<Properties> storage;
	std::vector<EVENT_TRACE_PROPERTIES*> pointers;
	ULONG count = 0;
	ULONG error = ERROR_MORE_DATA;
	for (int attempt = 0; attempt < 3 && error == ERROR_MORE_DATA; attempt++) {
		storage.assign(capacity, Properties{});
		pointers.clear();
		for (auto& p : storage) {
			p.Props.Wnode.BufferSize = sizeof(Properties);
			p.Props.LoggerNameOffset = offsetof(Properties, LoggerName);
			p.Props.LogFileNameOffset = offsetof(Properties, LogFileName);
			pointers.push_back(&p.Props);
		}
		error = ::QueryAllTracesW(pointers.data(), capacity, &count);
		if (error == ERROR_MORE_DATA)
			capacity = count > capacity ? count : capacity * 2;
	}
	if (error != ERROR_SUCCESS) {
		state.SessionsError = error;
		count = 0;
	}

	auto& sessions = state.Sessions;
	sessions.reserve(count);
	for (ULONG i = 0; i < count; i++) {
		auto& p = storage[i];
		auto& props = p.Props;
		EtwSession s;
		// the session's logger ID is in the low word of the handle QueryAllTraces puts in the WNODE
		s.LoggerId = (uint32_t)(props.Wnode.HistoricalContext & 0xFFFF);
		s.Name = p.LoggerName;
		s.LogFile = p.LogFileName;
		s.LogFileMode = props.LogFileMode;
		s.Mode = ModeText(props.LogFileMode);
		s.BufferSizeKB = props.BufferSize;
		s.Buffers = props.NumberOfBuffers;
		s.FreeBuffers = props.FreeBuffers;
		s.MinimumBuffers = props.MinimumBuffers;
		s.MaximumBuffers = props.MaximumBuffers;
		s.EventsLost = props.EventsLost;
		s.BuffersWritten = props.BuffersWritten;
		s.LogBuffersLost = props.LogBuffersLost;
		s.RealTimeBuffersLost = props.RealTimeBuffersLost;
		s.FlushTimer = props.FlushTimer;
		s.EnableFlags = props.EnableFlags;
		sessions.push_back(std::move(s));
	}

	// every provider TDH knows, and every registered one with its instances and the sessions that enabled them
	auto names = ProviderNames();
	std::map<GUID, EtwProvider, GuidLess> providers;
	for (auto& [guid, known] : names) {
		auto& p = providers[guid];
		p.Id = guid;
		p.Name = known.Name;
		p.Source = known.Source;
	}
	ULONG size = 0;
	if (::EnumerateTraceGuidsEx(TraceGuidQueryList, nullptr, 0, nullptr, 0, &size) == ERROR_INSUFFICIENT_BUFFER && size) {
		std::vector<GUID> guids(size / sizeof(GUID) + 16);
		ULONG needed = 0;
		if (::EnumerateTraceGuidsEx(TraceGuidQueryList, nullptr, 0, guids.data(), (ULONG)(guids.size() * sizeof(GUID)), &needed) == ERROR_SUCCESS) {
			guids.resize(needed / sizeof(GUID));
			for (auto& guid : guids) {
				auto& p = providers[guid];
				p.Id = guid;
				for (auto& instance : QueryProvider(guid)) {
					AddPid(p.Pids, instance.Pid);
					for (auto& enable : instance.Enables) {
						// the provider in the session's list (as Enum has always given them)
						auto session = std::find_if(sessions.begin(), sessions.end(), [&](auto& s) { return s.LoggerId == enable.LoggerId; });
						if (session != sessions.end()) {
							auto it = std::find_if(session->Providers.begin(), session->Providers.end(), [&](auto& sp) { return sp.Id == guid; });
							if (it == session->Providers.end()) {
								EtwSessionProvider sp;
								sp.Id = guid;
								sp.Name = p.Name;
								sp.Level = enable.Level;
								sp.MatchAnyKeyword = enable.MatchAnyKeyword;
								sp.MatchAllKeyword = enable.MatchAllKeyword;
								session->Providers.push_back(std::move(sp));
								it = session->Providers.end() - 1;
							}
							AddPid(it->Pids, instance.Pid);
						}
						// and the session in the provider's (a session that couldn't be read: by its logger ID only)
						auto it = std::find_if(p.Sessions.begin(), p.Sessions.end(), [&](auto& ps) { return ps.LoggerId == enable.LoggerId; });
						if (it == p.Sessions.end()) {
							EtwProviderSession ps;
							ps.LoggerId = enable.LoggerId;
							if (session != sessions.end())
								ps.Session = session->Name;
							ps.Level = enable.Level;
							ps.MatchAnyKeyword = enable.MatchAnyKeyword;
							ps.MatchAllKeyword = enable.MatchAllKeyword;
							p.Sessions.push_back(std::move(ps));
							it = p.Sessions.end() - 1;
						}
						AddPid(it->Pids, instance.Pid);
					}
				}
				std::sort(p.Sessions.begin(), p.Sessions.end(), [](auto& a, auto& b) { return a.LoggerId < b.LoggerId; });
			}
		}
	}
	state.Providers.reserve(providers.size());
	for (auto& [guid, p] : providers)
		state.Providers.push_back(std::move(p));
	// by name, case aside; the unnamed ones last
	std::stable_sort(state.Providers.begin(), state.Providers.end(), [](auto& a, auto& b) {
		if (a.Name.empty() != b.Name.empty())
			return b.Name.empty();
		return ::_wcsicmp(a.Name.c_str(), b.Name.c_str()) < 0;
		});
	return state;
}

std::wstring EtwSessions::LevelName(uint8_t level) {
	switch (level) {
		case TRACE_LEVEL_NONE: return L"Always";
		case TRACE_LEVEL_CRITICAL: return L"Critical";
		case TRACE_LEVEL_ERROR: return L"Error";
		case TRACE_LEVEL_WARNING: return L"Warning";
		case TRACE_LEVEL_INFORMATION: return L"Information";
		case TRACE_LEVEL_VERBOSE: return L"Verbose";
		case 0xFF: return L"All";
	}
	return std::to_wstring(level);
}

bool EtwSessions::Stop(std::wstring const& name) {
	// the properties with room for the names ControlTrace writes back
	struct {
		EVENT_TRACE_PROPERTIES Properties;
		WCHAR Names[2048];
	} props{};
	props.Properties.Wnode.BufferSize = sizeof(props);
	props.Properties.LoggerNameOffset = offsetof(decltype(props), Names);
	props.Properties.LogFileNameOffset = offsetof(decltype(props), Names) + 1024 * sizeof(WCHAR);
	auto error = ::ControlTraceW(0, name.c_str(), &props.Properties, EVENT_TRACE_CONTROL_STOP);
	// ERROR_MORE_DATA: stopped, but the statistics didn't fit
	if (error != ERROR_SUCCESS && error != ERROR_MORE_DATA) {
		::SetLastError(error);
		return false;
	}
	return true;
}
