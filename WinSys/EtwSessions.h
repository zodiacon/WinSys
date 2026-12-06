#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

//
// The running ETW sessions and the providers enabled in them (and Stop, the one change):
// - the sessions from QueryAllTraces (their properties: mode, buffers, events and buffers lost, log file)
// - the providers from EnumerateTraceGuidsEx: every registered provider's instances (the processes that registered
//   it) and, for each, the sessions (by logger ID) that enabled it, with the level and keywords; a provider's name from
//   TdhEnumerateProviders (manifest and MOF providers; others show their GUID only)
// The kernel's own loggers (NT Kernel Logger, the system loggers) take events by flags, not from providers, so they
// list none. Most sessions need administrator rights (or Performance Log Users) to be queried.
// Read gives the same from the providers' side too: every provider TDH knows (manifest and MOF; most aren't registered
// by any process at the moment) and every registered one (TraceLogging providers have no name), with the processes
// that registered it and the sessions that enabled it.
//

namespace WinSys {
	struct EtwSessionProvider {
		GUID Id{};
		std::wstring Name;			// empty if it isn't registered with TDH
		uint8_t Level{ 0 };			// TRACE_LEVEL_*
		uint64_t MatchAnyKeyword{ 0 }, MatchAllKeyword{ 0 };
		std::vector<uint32_t> Pids;	// the processes whose instance of it the session enabled (0: the kernel)
	};

	struct EtwSession {
		uint32_t LoggerId{ 0 };
		std::wstring Name;
		std::wstring LogFile;		// empty for a real-time-only session
		uint32_t LogFileMode{ 0 };	// EVENT_TRACE_*_MODE flags
		std::wstring Mode;			// those flags in words: "Real time", "File (circular)"...
		uint32_t BufferSizeKB{ 0 }, Buffers{ 0 }, FreeBuffers{ 0 }, MinimumBuffers{ 0 }, MaximumBuffers{ 0 };
		uint32_t EventsLost{ 0 }, BuffersWritten{ 0 }, LogBuffersLost{ 0 }, RealTimeBuffersLost{ 0 };
		uint32_t FlushTimer{ 0 };	// seconds
		uint32_t EnableFlags{ 0 };	// a kernel logger's EVENT_TRACE_FLAG_*
		std::vector<EtwSessionProvider> Providers;
	};

	// where a provider's name comes from: its manifest or its MOF class (TDH's schema source), or neither (a
	// TraceLogging or other registered provider TDH doesn't know)
	enum class EtwProviderSource { None, Manifest, Mof };

	// a session that enabled a provider
	struct EtwProviderSession {
		uint32_t LoggerId{ 0 };
		std::wstring Session;		// its name; empty if the sessions couldn't be read
		uint8_t Level{ 0 };
		uint64_t MatchAnyKeyword{ 0 }, MatchAllKeyword{ 0 };
		std::vector<uint32_t> Pids;	// the processes whose instances it enabled
	};

	struct EtwProvider {
		GUID Id{};
		std::wstring Name;			// empty if TDH doesn't know it
		EtwProviderSource Source{ EtwProviderSource::None };
		std::vector<uint32_t> Pids;	// the processes that registered it (0: the kernel); none: not registered now
		std::vector<EtwProviderSession> Sessions;	// by logger ID
	};

	// a provider's registered instance, from EnumerateTraceGuidsEx(TraceGuidQueryInfo)'s answer
	struct EtwProviderInstance {
		struct Enable {
			uint32_t LoggerId{ 0 };
			uint8_t Level{ 0 };
			uint64_t MatchAnyKeyword{ 0 }, MatchAllKeyword{ 0 };
		};
		uint32_t Pid{ 0 };
		std::vector<Enable> Enables;	// the sessions that enabled this instance (IsEnabled)
	};

	struct EtwState {
		std::vector<EtwSession> Sessions;	// with their providers, as Enum's
		uint32_t SessionsError{ 0 };		// the sessions couldn't be read (ERROR_ACCESS_DENIED...): none
		std::vector<EtwProvider> Providers;	// by name, the unnamed ones (by GUID) last
	};

	struct EtwSessions final {
		// nothing (with the last error set) if the sessions can't be queried at all (ERROR_ACCESS_DENIED, not elevated)
		[[nodiscard]] static std::optional<std::vector<EtwSession>> Enum();
		// the sessions and the providers at once (the providers even when the sessions can't be read)
		[[nodiscard]] static EtwState Read();
		// a TRACE_GUID_INFO with its instances and their enable entries (TraceGuidQueryInfo's buffer, size bytes of
		// it valid); an instance or entry that doesn't fit ends it
		[[nodiscard]] static std::vector<EtwProviderInstance> ParseGuidInfo(void const* buffer, size_t size);
		[[nodiscard]] static std::wstring LevelName(uint8_t level);
		// stops a session by name (ControlTrace, EVENT_TRACE_CONTROL_STOP): its consumers' ProcessTrace returns and its
		// controller's handle stops working. Needs the rights to control it (administrators for most; some system
		// sessions refuse even them). Failures set the last error
		static bool Stop(std::wstring const& name);
	};
}
