#include "pch.h"
#include "Wsl.h"
#include <algorithm>
#include <unordered_set>

namespace WinSys {
	namespace {
		std::wstring FromUtf8(std::string_view text) {
			if (text.empty())
				return L"";
			int count = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(), nullptr, 0);
			std::wstring result(count, L'\0');
			::MultiByteToWideChar(CP_UTF8, 0, text.data(), (int)text.size(), result.data(), count);
			return result;
		}

		// the next line (without its '\n') and the rest after it
		bool NextLine(std::string_view& text, std::string_view& line) {
			if (text.empty())
				return false;
			auto end = text.find('\n');
			line = text.substr(0, end);
			text = end == std::string_view::npos ? std::string_view() : text.substr(end + 1);
			if (!line.empty() && line.back() == '\r')
				line.remove_suffix(1);
			return true;
		}

		uint64_t ToNumber(std::string_view text) {
			uint64_t value = 0;
			for (auto ch : text) {
				if (ch < '0' || ch > '9')
					break;
				value = value * 10 + (ch - '0');
			}
			return value;
		}

		int64_t ToSigned(std::string_view text) {
			if (text.starts_with('-'))
				return -(int64_t)ToNumber(text.substr(1));
			return (int64_t)ToNumber(text);
		}

		uint64_t FromHex(std::string_view text) {
			uint64_t value = 0;
			for (auto ch : text) {
				int digit = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
				if (digit < 0)
					break;
				value = value * 16 + digit;
			}
			return value;
		}

		uint64_t FromOctal(std::string_view text) {
			uint64_t value = 0;
			for (auto ch : text) {
				if (ch < '0' || ch > '7')
					break;
				value = value * 8 + (ch - '0');
			}
			return value;
		}

		// head's "==> <file> <==" header: the file; empty if the line isn't one
		std::string_view HeadFile(std::string_view line) {
			if (line.starts_with("==> ") && line.ends_with(" <==") && line.size() > 8)
				return line.substr(4, line.size() - 8);
			return {};
		}

		// the number after the last '/' of a path ("/proc/1/fdinfo/12": 12); -1 if it isn't one
		int64_t LastNumber(std::string_view path) {
			auto slash = path.rfind('/');
			auto name = slash == std::string_view::npos ? path : path.substr(slash + 1);
			if (name.empty() || name.find_first_not_of("0123456789") != std::string_view::npos)
				return -1;
			return (int64_t)ToNumber(name);
		}

		// "pid:[4026532235]": the inode; 0 if there's none
		uint64_t NamespaceId(std::wstring const& target) {
			auto open = target.find(L'[');
			return open == std::wstring::npos ? 0 : _wcstoui64(target.c_str() + open + 1, nullptr, 10);
		}

		// a thread from its stat line (parsed as a process's)
		WslThread ThreadOf(WslProcess&& t, uint32_t pid) {
			WslThread thread{ t.Pid, pid, std::move(t.Name), t.State, t.UserTicks, t.SystemTicks, t.StartTicks };
			thread.Priority = t.Priority;
			thread.Nice = t.Nice;
			thread.Processor = t.Processor;
			thread.Policy = t.Policy;
			return thread;
		}

		// the space separated fields
		std::vector<std::string_view> Split(std::string_view text) {
			std::vector<std::string_view> fields;
			size_t i = 0;
			while (i < text.size()) {
				while (i < text.size() && (text[i] == ' ' || text[i] == '\t'))
					i++;
				auto start = i;
				while (i < text.size() && text[i] != ' ' && text[i] != '\t')
					i++;
				if (i > start)
					fields.push_back(text.substr(start, i - start));
			}
			return fields;
		}

		// the pid in "/proc/<pid>/..."
		uint32_t PidOfPath(std::string_view path) {
			if (!path.starts_with("/proc/"))
				return 0;
			return (uint32_t)ToNumber(path.substr(6));
		}

		int64_t Now() {
			int64_t now;
			::GetSystemTimeAsFileTime((FILETIME*)&now);
			return now;
		}

		// starts wsl.exe with its standard handles, inheriting only those: the poll's and the helpers' pipes are made
		// on different threads, and a long-lived helper that inherited the poll's pipe would keep its output from ending
		bool StartWsl(std::wstring& cmd, HANDLE input, HANDLE output, HANDLE error, PROCESS_INFORMATION& pi) {
			HANDLE handles[3];
			DWORD count = 0;
			for (auto h : { input, output, error })
				if (h && std::find(handles, handles + count, h) == handles + count)
					handles[count++] = h;
			SIZE_T size = 0;
			::InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
			auto buffer = std::make_unique<BYTE[]>(size);
			if (!buffer)
				return false;

			auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.get());
			if (!::InitializeProcThreadAttributeList(attributes, 1, 0, &size))
				return false;
			auto ok = ::UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, count * sizeof(HANDLE), nullptr, nullptr);
			if (ok) {
				STARTUPINFOEX si{ { sizeof(si) } };
				si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
				si.StartupInfo.hStdInput = input;
				si.StartupInfo.hStdOutput = output;
				si.StartupInfo.hStdError = error;
				si.lpAttributeList = attributes;
				ok = ::CreateProcess(nullptr, cmd.data(), nullptr, nullptr, count > 0, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
					nullptr, nullptr, &si.StartupInfo, &pi);
			}
			auto error2 = ::GetLastError();
			::DeleteProcThreadAttributeList(attributes);
			::SetLastError(error2);
			return ok;
		}

		// runs wsl.exe with the arguments; its output (stdout and stderr) and exit code; false if it can't start or
		// doesn't finish in time
		bool RunWsl(std::wstring const& arguments, std::string& output, DWORD& exitCode, DWORD timeout) {
			SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
			wil::unique_handle read, write;
			if (!::CreatePipe(read.addressof(), write.addressof(), &sa, 0))
				return false;
			::SetHandleInformation(read.get(), HANDLE_FLAG_INHERIT, 0);
			std::wstring cmd = L"wsl.exe " + arguments;
			PROCESS_INFORMATION pi{};
			if (!StartWsl(cmd, nullptr, write.get(), write.get(), pi))
				return false;
			wil::unique_handle process(pi.hProcess), thread(pi.hThread);
			write.reset();
			char buffer[4096];
			DWORD bytes;
			auto deadline = ::GetTickCount64() + timeout;
			while (::ReadFile(read.get(), buffer, sizeof(buffer), &bytes, nullptr) && bytes > 0) {
				output.append(buffer, bytes);
				if (::GetTickCount64() > deadline)
					break;
			}
			if (::WaitForSingleObject(process.get(), timeout) != WAIT_OBJECT_0) {
				::TerminateProcess(process.get(), 1);
				::SetLastError(ERROR_TIMEOUT);
				return false;
			}
			::GetExitCodeProcess(process.get(), &exitCode);
			return true;
		}

		// wsl.exe writes UTF-16 by default (UTF-8 with WSL_UTF8=1)
		std::wstring DecodeWslOutput(std::string const& output) {
			if (output.size() >= 2 && output.size() % 2 == 0 && output[1] == 0)
				return std::wstring((wchar_t const*)output.data(), output.size() / 2);
			return FromUtf8(output);
		}
	}

	int64_t WslProcess::StartTime(double uptimeSeconds, int64_t readTime, uint32_t clockTicks) const {
		if (!clockTicks)
			return 0;
		double age = uptimeSeconds - double(StartTicks) / clockTicks;
		return readTime - int64_t(age * 10'000'000);
	}

	std::wstring WslProtocol::Script() {
		return L"echo '#K' $(getconf CLK_TCK 2>/dev/null || echo 100) $(grep -c '^cpu[0-9]' /proc/stat) $(getconf PAGESIZE 2>/dev/null || echo 4096) $$; "
			L"echo '#P'; cat /etc/passwd 2>/dev/null; echo '#R'; "
			L"while read -r x d p; do "
			L"echo '#F'; cat /proc/uptime; head -n 1 /proc/stat; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo; "
			L"echo '#S'; cat /proc/[0-9]*/stat 2>/dev/null; "
			L"echo '#U'; grep -H -E '^(Uid|RssAnon|RssFile|RssShmem|VmSwap):' /proc/[0-9]*/status 2>/dev/null; "
			L"echo '#L'; ls -ln /proc/[0-9]*/exe /proc/[0-9]*/cwd /proc/[0-9]*/ns/pid 2>/dev/null; "
			L"echo '#O'; grep -H '^0::' /proc/[0-9]*/cgroup 2>/dev/null; "
			L"echo '#C'; head -c 512 /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' '; echo; "
			L"case $x in *t*) echo '#T'; head -n 1 /proc/[0-9]*/task/[0-9]*/stat 2>/dev/null;; esac; "
			L"case $x in *r*) echo '#Y'; grep -H -E '^(Pss|Private_Clean|Private_Dirty|Shared_Dirty|SwapPss):' /proc/[0-9]*/smaps_rollup 2>/dev/null;; esac; "
			// a process's details: /dev/null makes head print its headers when there's one file to read
			L"case $d in *m*) echo '#M' $p; cat /proc/$p/maps 2>/dev/null || if test -d /proc/$p; then echo '#A'; else echo '#G'; fi;; esac; "
			L"case $d in *f*) echo '#D' $p; ls -l /proc/$p/fd 2>/dev/null || if test -d /proc/$p; then echo '#A'; else echo '#G'; fi; "
			L"echo '#I'; head -n 2 /dev/null /proc/$p/fdinfo/[0-9]* 2>/dev/null; echo;; esac; "
			L"case $d in *h*) echo '#H' $p; if test -d /proc/$p/task; then head -n 1 /dev/null /proc/$p/task/[0-9]*/stat /proc/$p/task/[0-9]*/wchan 2>/dev/null; echo; else echo '#G'; fi;; esac; "
			// every variable a line, each line after a '=', so none can be taken for a section's mark
			L"case $d in *e*) echo '#V' $p; if test -d /proc/$p; then { tr '\\0' '\\n' < /proc/$p/environ || echo '#A'; } 2>/dev/null | sed 's/^/=/'; else echo '#G'; fi;; esac; "
			L"case $d in *s*) echo '#Q' $p; cat /proc/$p/smaps 2>/dev/null || if test -d /proc/$p; then echo '#A'; else echo '#G'; fi;; esac; "
			L"case $d in *n*) echo '#N' $p; if ls /proc/$p/fd >/dev/null 2>&1; then ls -l /proc/$p/fd 2>/dev/null | grep -o 'socket:\\[[0-9]*\\]'; "
			L"grep -H '' /proc/$p/net/tcp /proc/$p/net/tcp6 /proc/$p/net/udp /proc/$p/net/udp6 /proc/$p/net/unix /proc/$p/net/netlink 2>/dev/null; "
			L"elif test -d /proc/$p; then echo '#A'; else echo '#G'; fi;; esac; "
			L"case $d in *u*) echo '#J' $p; if test -d /proc/$p; then sed 's/^/=/' /proc/$p/status 2>/dev/null; sed 's/^/~/' /proc/$p/limits 2>/dev/null; else echo '#G'; fi;; esac; "
			L"case $d in *c*) echo '#X' $p; if test -d /proc/$p; then sed 's/^/=/' /proc/$p/cgroup 2>/dev/null; ls -ln /proc/$p/ns/* /proc/1/ns/* 2>/dev/null; else echo '#G'; fi;; esac; "
			L"echo '#E'; done";
	}

	std::optional<WslWindowsProcess> WslWindowsProcess::Parse(std::wstring_view imageName, std::wstring_view commandLine) {
		auto is = [&](PCWSTR name) {
			return imageName.size() == ::wcslen(name) && ::_wcsnicmp(imageName.data(), name, imageName.size()) == 0;
		};
		bool wsl = is(L"wsl.exe"), host = is(L"wslhost.exe");
		WslWindowsProcess process;
		process.IsVm = is(L"vmmemWSL");
		if (!wsl && !host && !process.IsVm && !is(L"wslrelay.exe") && !is(L"wslservice.exe"))
			return {};
		if (!wsl && !host)
			return process;
		// the arguments, as the C runtime splits them (quotes grouping, no escapes needed here)
		std::vector<std::wstring> args;
		std::wstring arg;
		bool quoted = false, any = false;
		for (auto ch : commandLine) {
			if (ch == L'"') {
				quoted = !quoted;
				any = true;
			}
			else if (!quoted && (ch == L' ' || ch == L'\t')) {
				if (any)
					args.push_back(std::move(arg));
				arg.clear();
				any = false;
			}
			else {
				arg += ch;
				any = true;
			}
		}
		if (any)
			args.push_back(std::move(arg));
		// the first is the program, unless it's an option (wslhost.exe's start with them: wslservice.exe leaves the
		// name out); wsl.exe's options end at its command (--exec, -e, --, or a word that isn't one)
		for (size_t i = !args.empty() && args[0].starts_with(L'-') ? 0 : 1; i < args.size(); i++) {
			auto& a = args[i];
			bool more = i + 1 < args.size();
			if (host) {
				if (a == L"--distro-id" && more)
					process.DistroId = args[++i];
				continue;
			}
			if (a == L"-e" || a == L"--exec" || a == L"--" || !a.starts_with(L'-'))
				break;
			if ((a == L"-d" || a == L"--distribution") && more)
				process.DistroName = args[++i];
			else if (a == L"--distribution-id" && more)
				process.DistroId = args[++i];
			else if ((a == L"-u" || a == L"--user" || a == L"--cd" || a == L"--shell-type") && more)
				i++;
		}
		return process;
	}

	WslDistro const* WslWindowsProcess::Find(std::vector<WslDistro> const& distros) const {
		for (auto& d : distros)
			if ((!DistroId.empty() && ::_wcsicmp(d.Id.c_str(), DistroId.c_str()) == 0)
				|| (!DistroName.empty() && ::_wcsicmp(d.Name.c_str(), DistroName.c_str()) == 0))
				return &d;
		return nullptr;
	}

	std::string WslProtocol::RequestLine(bool threads, uint32_t pid, WslDetailKind kinds, bool rollup) {
		std::string line = threads && rollup ? "tr " : threads ? "t " : rollup ? "r " : "- ";
		std::string letters;
		if (pid) {
			if ((kinds & WslDetailKind::Maps) != WslDetailKind::None)
				letters += 'm';
			if ((kinds & WslDetailKind::Files) != WslDetailKind::None)
				letters += 'f';
			if ((kinds & WslDetailKind::Threads) != WslDetailKind::None)
				letters += 'h';
			if ((kinds & WslDetailKind::Environment) != WslDetailKind::None)
				letters += 'e';
			if ((kinds & WslDetailKind::Memory) != WslDetailKind::None)
				letters += 's';
			if ((kinds & WslDetailKind::Network) != WslDetailKind::None)
				letters += 'n';
			if ((kinds & WslDetailKind::Status) != WslDetailKind::None)
				letters += 'u';
			if ((kinds & WslDetailKind::Namespaces) != WslDetailKind::None)
				letters += 'c';
		}
		if (letters.empty())
			return line + "- 0\n";
		return line + letters + ' ' + std::to_string(pid) + '\n';
	}

	bool WslProtocol::ParseHeader(std::string_view text, WslSystem& system) {
		std::string_view line;
		bool started = false, users = false;
		while (NextLine(text, line)) {
			if (line.starts_with("#K ")) {
				auto f = Split(line.substr(3));
				if (f.size() < 4)
					return false;
				system.ClockTicks = std::max<uint32_t>(1, (uint32_t)ToNumber(f[0]));
				system.Processors = std::max<uint32_t>(1, (uint32_t)ToNumber(f[1]));
				system.PageSize = std::max<uint32_t>(512, (uint32_t)ToNumber(f[2]));
				system.HelperPid = (uint32_t)ToNumber(f[3]);
				started = true;
			}
			else if (line == "#P")
				users = true;
			else if (line == "#R")
				return started;
			else if (users) {
				// name:password:uid:...
				auto first = line.find(':');
				auto second = first == std::string_view::npos ? first : line.find(':', first + 1);
				if (second != std::string_view::npos)
					system.Users[(uint32_t)ToNumber(line.substr(second + 1))] = FromUtf8(line.substr(0, first));
			}
		}
		return false;
	}

	std::optional<WslProcess> WslProtocol::ParseStat(std::string_view line, uint32_t pageSize) {
		// "pid (comm) state ppid ...": comm may hold spaces and parentheses, so it ends at the last ')'
		auto open = line.find(" (");
		auto close = line.rfind(')');
		if (open == std::string_view::npos || close == std::string_view::npos || close < open)
			return {};
		WslProcess p;
		p.Pid = (uint32_t)ToNumber(line.substr(0, open));
		if (p.Pid == 0)
			return {};
		p.Name = FromUtf8(line.substr(open + 2, close - open - 2));
		// the fields after comm, from state (field 3): utime 14, stime 15, threads 20, starttime 22, vsize 23, rss 24
		auto f = Split(line.substr(close + 1));
		if (f.size() < 22)
			return {};
		p.State = (wchar_t)f[0][0];
		p.ParentPid = (uint32_t)ToNumber(f[1]);
		// pgrp 5, session 6, tty_nr 7
		p.ProcessGroup = (uint32_t)ToNumber(f[2]);
		p.Session = (uint32_t)ToNumber(f[3]);
		p.Terminal = (uint32_t)ToSigned(f[4]);
		p.UserTicks = ToNumber(f[11]);
		p.SystemTicks = ToNumber(f[12]);
		p.Threads = (uint32_t)ToNumber(f[17]);
		p.StartTicks = ToNumber(f[19]);
		p.VirtualBytes = ToNumber(f[20]);
		p.ResidentBytes = ToNumber(f[21]) * pageSize;
		// priority 18, nice 19, processor 39, policy 41
		if (f.size() >= 17) {
			p.Priority = (int32_t)ToSigned(f[15]);
			p.Nice = (int32_t)ToSigned(f[16]);
		}
		if (f.size() >= 39) {
			p.Processor = (uint32_t)ToNumber(f[36]);
			p.Policy = (uint32_t)ToNumber(f[38]);
		}
		return p;
	}

	std::optional<WslMapping> WslProtocol::ParseMapping(std::string_view line) {
		// "start-end perms offset dev inode [path]": the path is the rest after the spaces, and may hold spaces
		WslMapping m;
		size_t i = 0;
		auto next = [&]() -> std::string_view {
			while (i < line.size() && line[i] == ' ')
				i++;
			auto start = i;
			while (i < line.size() && line[i] != ' ')
				i++;
			return line.substr(start, i - start);
		};
		auto range = next(), perms = next(), offset = next(), device = next(), inode = next();
		auto dash = range.find('-');
		if (dash == std::string_view::npos || dash == 0 || perms.size() != 4 || offset.empty() || device.find(':') == std::string_view::npos
			|| inode.empty() || inode.find_first_not_of("0123456789") != std::string_view::npos)
			return {};
		m.Start = FromHex(range.substr(0, dash));
		m.End = FromHex(range.substr(dash + 1));
		if (m.End < m.Start)
			return {};
		m.Protection = FromUtf8(perms);
		m.Offset = FromHex(offset);
		m.Device = FromUtf8(device);
		m.Inode = ToNumber(inode);
		while (i < line.size() && line[i] == ' ')
			i++;
		auto path = line.substr(i);
		if (m.Inode && path.ends_with(" (deleted)")) {
			m.Deleted = true;
			path.remove_suffix(10);
		}
		m.Path = FromUtf8(path);
		return m;
	}

	bool WslProtocol::ParseRegionLine(std::string_view line, WslRegion& region) {
		auto colon = line.find(':');
		if (colon == std::string_view::npos || colon == 0)
			return false;
		auto key = line.substr(0, colon);
		auto rest = line.substr(colon + 1);
		if (key == "VmFlags") {
			while (!rest.empty() && rest.front() == ' ')
				rest.remove_prefix(1);
			while (!rest.empty() && rest.back() == ' ')
				rest.remove_suffix(1);
			region.Flags = FromUtf8(rest);
			return true;
		}
		// "Rss:                  36 kB"
		auto f = Split(rest);
		if (f.size() != 2 || f[1] != "kB")
			return false;
		auto bytes = ToNumber(f[0]) * 1024;
		struct Field {
			std::string_view Key;
			uint64_t WslRegion::* Value;
		};
		static const Field fields[] = {
			{ "Rss", &WslRegion::Rss }, { "Pss", &WslRegion::Pss },
			{ "Shared_Clean", &WslRegion::SharedClean }, { "Shared_Dirty", &WslRegion::SharedDirty },
			{ "Private_Clean", &WslRegion::PrivateClean }, { "Private_Dirty", &WslRegion::PrivateDirty },
			{ "Anonymous", &WslRegion::Anonymous }, { "Swap", &WslRegion::Swap }, { "Locked", &WslRegion::Locked },
		};
		for (auto& field : fields)
			if (key == field.Key) {
				region.*field.Value = bytes;
				break;
			}
		// the others (Size, KernelPageSize, Pss_Dirty...) are known lines too
		return true;
	}

	std::optional<WslFileDescriptor> WslProtocol::ParseFileLine(std::string_view line) {
		// "lrwx------+ 1 root root 64 Dec  5 17:17 100 -> socket:[10449]": the descriptor is the word before " -> "
		if (!line.starts_with('l'))
			return {};
		auto arrow = line.find(" -> ");
		if (arrow == std::string_view::npos)
			return {};
		auto left = line.substr(0, arrow);
		auto space = left.find_last_of(' ');
		if (space == std::string_view::npos)
			return {};
		auto fd = LastNumber(left.substr(space + 1));
		if (fd < 0)
			return {};
		WslFileDescriptor d;
		d.Fd = (uint32_t)fd;
		auto target = line.substr(arrow + 4);
		d.Target = FromUtf8(target);
		auto inode = [&](size_t prefix) {
			if (target.size() > prefix && target.back() == ']')
				d.Inode = ToNumber(target.substr(prefix));
		};
		if (target.starts_with("socket:[")) {
			d.Type = WslFileType::Socket;
			inode(8);
		}
		else if (target.starts_with("pipe:[")) {
			d.Type = WslFileType::Pipe;
			inode(6);
		}
		else if (target.starts_with("anon_inode:"))
			d.Type = WslFileType::AnonInode;
		else if (target.starts_with("/dev/"))
			d.Type = WslFileType::Device;
		else if (target.starts_with('/'))
			d.Type = WslFileType::File;
		return d;
	}

	std::vector<WslModule> WslDetails::GetModules() const {
		std::vector<WslModule> modules;
		std::unordered_map<std::wstring, size_t> index;
		for (auto& m : Mappings) {
			if (!m.Inode || !m.Path.starts_with(L'/'))
				continue;
			auto [it, added] = index.try_emplace(m.Path, modules.size());
			if (added) {
				WslModule module;
				module.Path = m.Path;
				module.Base = m.Start;
				module.End = m.End;
				module.Inode = m.Inode;
				modules.push_back(std::move(module));
			}
			auto& module = modules[it->second];
			module.Base = std::min(module.Base, m.Start);
			module.End = std::max(module.End, m.End);
			module.MappedBytes += m.End - m.Start;
			module.Mappings++;
			if (m.Protection.size() > 2 && m.Protection[2] == L'x')
				module.Executable = true;
			if (m.Deleted)
				module.Deleted = true;
		}
		std::ranges::sort(modules, {}, &WslModule::Base);
		return modules;
	}

	std::optional<WslFrame> WslProtocol::ParseFrame(std::string_view text, WslSystem const& system) {
		WslFrame frame;
		std::unordered_map<uint32_t, uint32_t> uids;
		// /proc/<pid>/status's memory lines, its links and its cgroup, by PID
		struct Memory {
			uint64_t RssAnon{ 0 }, RssFile{ 0 }, RssShmem{ 0 }, Swap{ 0 };
		};
		std::unordered_map<uint32_t, Memory> memory;
		struct Rollup {
			uint64_t Pss{ 0 }, Uss{ 0 }, Dirty{ 0 }, SwapPss{ 0 };
		};
		std::unordered_map<uint32_t, Rollup> rollups;
		struct Links {
			std::wstring Executable, WorkingDirectory;
			uint64_t PidNamespace{ 0 };
		};
		std::unordered_map<uint32_t, Links> links;
		std::unordered_map<uint32_t, std::wstring> cgroups;
		std::unordered_map<uint32_t, std::wstring> commandLines;
		enum class Section { None, Header, Stat, Uid, Links, Cgroup, Cmdline, Thread, Rollup, Maps, Files, FileInfo, ThreadDetails, Environment, Memory, Network, Status, Namespaces } section = Section::None;
		std::string limitsHeader;
		std::string_view line;
		bool ended = false, header = false;
		uint32_t cmdlinePid = 0, threadPid = 0;
		// the details' parts
		int64_t infoFd = -1;
		std::unordered_map<uint32_t, std::pair<uint64_t, uint32_t>> infos;	// fd: position, flags
		std::unordered_map<uint32_t, WslThread> detailThreads;
		std::unordered_map<uint32_t, std::wstring> waitChannels;
		uint32_t detailTid = 0;
		bool detailWchan = false;
		// the network: the process's socket inodes in its descriptors' order, and the namespace's sockets by inode
		std::vector<uint64_t> socketInodes;
		std::unordered_map<uint64_t, WslSocket> sockets;
		std::unordered_map<std::wstring, uint64_t> initNamespaces;	// PID 1's, by type
		auto details = [&](WslDetailKind kind, std::string_view rest) -> WslDetails& {
			if (!frame.Details)
				frame.Details.emplace().Pid = (uint32_t)ToNumber(rest);
			frame.Details->Kinds |= kind;
			return *frame.Details;
		};
		std::string cmdline;
		auto flushCmdline = [&] {
			if (cmdlinePid) {
				while (!cmdline.empty() && (cmdline.back() == ' ' || cmdline.back() == '\n'))
					cmdline.pop_back();
				commandLines[cmdlinePid] = FromUtf8(cmdline);
			}
			cmdlinePid = 0;
			cmdline.clear();
		};
		while (NextLine(text, line)) {
			if (line == "#F") {
				section = Section::Header;
				header = true;
				continue;
			}
			if (line.starts_with("#M ") || line.starts_with("#D ") || line.starts_with("#H ") || line.starts_with("#V ") || line.starts_with("#Q ")
				|| line.starts_with("#N ") || line.starts_with("#J ") || line.starts_with("#X ")) {
				if (section == Section::Cmdline)
					flushCmdline();
				switch (line[1]) {
					case 'M': details(WslDetailKind::Maps, line.substr(3)); section = Section::Maps; break;
					case 'D': details(WslDetailKind::Files, line.substr(3)); section = Section::Files; break;
					case 'H': details(WslDetailKind::Threads, line.substr(3)); section = Section::ThreadDetails; break;
					case 'V': details(WslDetailKind::Environment, line.substr(3)); section = Section::Environment; break;
					case 'N': details(WslDetailKind::Network, line.substr(3)); section = Section::Network; break;
					case 'J': details(WslDetailKind::Status, line.substr(3)); section = Section::Status; break;
					case 'X': details(WslDetailKind::Namespaces, line.substr(3)); section = Section::Namespaces; break;
					default: details(WslDetailKind::Memory, line.substr(3)); section = Section::Memory; break;
				}
				continue;
			}
			if (line == "#I" && section == Section::Files) {
				section = Section::FileInfo;
				continue;
			}
			if ((line == "#A" || line == "#G") && frame.Details) {
				auto access = line == "#A" ? WslAccess::Denied : WslAccess::Gone;
				if (section == Section::Maps)
					frame.Details->MapsAccess = access;
				else if (section == Section::Files)
					frame.Details->FilesAccess = access;
				else if (section == Section::ThreadDetails)
					frame.Details->ThreadsAccess = access;
				else if (section == Section::Environment)
					frame.Details->EnvironmentAccess = access;
				else if (section == Section::Memory)
					frame.Details->MemoryAccess = access;
				else if (section == Section::Network)
					frame.Details->NetworkAccess = access;
				else if (section == Section::Status)
					frame.Details->StatusAccess = access;
				else if (section == Section::Namespaces)
					frame.Details->NamespacesAccess = access;
				continue;
			}
			if (line == "#S" || line == "#U" || line == "#L" || line == "#O" || line == "#C" || line == "#T" || line == "#Y" || line == "#E") {
				if (section == Section::Cmdline)
					flushCmdline();
				section = line == "#S" ? Section::Stat : line == "#U" ? Section::Uid : line == "#L" ? Section::Links
					: line == "#O" ? Section::Cgroup : line == "#C" ? Section::Cmdline : line == "#T" ? Section::Thread
					: line == "#Y" ? Section::Rollup : Section::None;
				if (line == "#T")
					frame.HasThreads = true;
				if (line == "#Y")
					frame.HasRollup = true;
				if (line == "#E") {
					ended = true;
					break;
				}
				continue;
			}
			switch (section) {
				case Section::Header:
				{
					auto f = Split(line);
					if (line.starts_with("cpu ")) {
						// user nice system idle iowait irq softirq steal...
						for (size_t i = 1; i < f.size() && i <= 8; i++) {
							auto value = ToNumber(f[i]);
							frame.CpuTotalTicks += value;
							if (i == 4 || i == 5)
								frame.CpuIdleTicks += value;
						}
					}
					else if (line.starts_with("MemTotal:") && f.size() >= 2)
						frame.MemTotal = ToNumber(f[1]) * 1024;
					else if (line.starts_with("MemAvailable:") && f.size() >= 2)
						frame.MemAvailable = ToNumber(f[1]) * 1024;
					else if (!f.empty() && frame.UptimeSeconds == 0) {
						// "12345.67 89012.34"
						std::string number(f[0]);
						frame.UptimeSeconds = ::strtod(number.c_str(), nullptr);
					}
					break;
				}
				case Section::Stat:
					if (auto p = ParseStat(line, system.PageSize))
						frame.Processes.push_back(std::move(*p));
					break;
				case Section::Uid:
				{
					// "/proc/123/status:Uid:\t1000\t1000\t1000\t1000", "/proc/123/status:RssAnon:\t    3772 kB"
					auto colon = line.find("/status:");
					if (colon == std::string_view::npos)
						break;
					auto rest = line.substr(colon + 8);
					auto end = rest.find(':');
					if (end == std::string_view::npos)
						break;
					auto key = rest.substr(0, end);
					auto f = Split(rest.substr(end + 1));
					if (f.empty())
						break;
					auto pid = PidOfPath(line);
					if (key == "Uid")
						uids[pid] = (uint32_t)ToNumber(f[0]);
					else {
						auto& m = memory[pid];
						auto bytes = ToNumber(f[0]) * 1024;
						if (key == "RssAnon")
							m.RssAnon = bytes;
						else if (key == "RssFile")
							m.RssFile = bytes;
						else if (key == "RssShmem")
							m.RssShmem = bytes;
						else if (key == "VmSwap")
							m.Swap = bytes;
					}
					break;
				}
				case Section::Links:
					if (auto link = ParseLinkLine(line)) {
						auto& l = links[link->Pid];
						if (link->Name == "exe")
							l.Executable = std::move(link->Target);
						else if (link->Name == "cwd")
							l.WorkingDirectory = std::move(link->Target);
						else if (link->Name == "ns/pid") {
							// "pid:[4026532235]"
							l.PidNamespace = NamespaceId(link->Target);
						}
					}
					break;
				case Section::Namespaces:
					// "=0::/init.scope" or "=4:cpu,cpuacct:/" (v1's), then the links, the process's and PID 1's
					if (line.starts_with('=')) {
						auto first = line.find(':');
						auto second = first == std::string_view::npos ? first : line.find(':', first + 1);
						if (second != std::string_view::npos)
							frame.Details->Cgroups.push_back({ FromUtf8(line.substr(first + 1, second - first - 1)), FromUtf8(line.substr(second + 1)) });
					}
					else if (auto link = ParseLinkLine(line); link && link->Name.starts_with("ns/")) {
						auto type = FromUtf8(std::string_view(link->Name).substr(3));
						auto id = NamespaceId(link->Target);
						auto children = type.ends_with(L"_for_children");
						if (children)
							type.resize(type.size() - 13);
						if (link->Pid == frame.Details->Pid) {
							// PID 1's own come twice
							auto& all = frame.Details->Namespaces;
							auto it = std::ranges::find(all, type, &WslNamespace::Type);
							if (it == all.end()) {
								all.push_back({ type });
								it = all.end() - 1;
							}
							(children ? it->ChildrenId : it->Id) = id;
						}
						else if (!children)
							initNamespaces[type] = id;
					}
					break;
				case Section::Cgroup:
				{
					// "/proc/123/cgroup:0::/init.scope"
					auto mark = line.find(":0::");
					if (mark != std::string_view::npos)
						cgroups[PidOfPath(line)] = FromUtf8(line.substr(mark + 4));
					break;
				}
				case Section::Cmdline:
					// "==> /proc/123/cmdline <==" starts a process's; the text follows (it may be empty)
					if (line.starts_with("==> /proc/") && line.ends_with(" <==")) {
						flushCmdline();
						cmdlinePid = PidOfPath(line.substr(4));
					}
					else if (cmdlinePid) {
						if (!cmdline.empty())
							cmdline += ' ';
						cmdline += line;
					}
					break;
				case Section::Thread:
					// "==> /proc/123/task/456/stat <==", then the thread's stat line (its first field the thread's ID)
					if (line.starts_with("==> /proc/") && line.ends_with(" <=="))
						threadPid = PidOfPath(line.substr(4));
					else if (threadPid) {
						if (auto t = ParseStat(line, system.PageSize))
							frame.Threads.push_back(ThreadOf(std::move(*t), threadPid));
						threadPid = 0;
					}
					break;
				case Section::Rollup:
				{
					// "/proc/123/smaps_rollup:Pss:                7011 kB"
					auto colon = line.find("/smaps_rollup:");
					if (colon == std::string_view::npos)
						break;
					auto rest = line.substr(colon + 14);
					auto end = rest.find(':');
					if (end == std::string_view::npos)
						break;
					auto key = rest.substr(0, end);
					auto f = Split(rest.substr(end + 1));
					if (f.empty())
						break;
					auto& r = rollups[PidOfPath(line)];
					auto bytes = ToNumber(f[0]) * 1024;
					if (key == "Pss")
						r.Pss = bytes;
					else if (key == "Private_Clean" || key == "Private_Dirty") {
						r.Uss += bytes;
						if (key == "Private_Dirty")
							r.Dirty += bytes;
					}
					else if (key == "Shared_Dirty")
						r.Dirty += bytes;
					else if (key == "SwapPss")
						r.SwapPss = bytes;
					break;
				}
				case Section::Maps:
					if (auto m = ParseMapping(line))
						frame.Details->Mappings.push_back(std::move(*m));
					break;
				case Section::Files:
					if (auto d = ParseFileLine(line))
						frame.Details->Files.push_back(std::move(*d));
					break;
				case Section::Environment:
				{
					// "=NAME=value"; "=#A": not allowed
					if (!line.starts_with('='))
						break;
					auto& env = frame.Details->Environment;
					auto text = line.substr(1);
					if (text == "#A") {
						frame.Details->EnvironmentAccess = WslAccess::Denied;
						break;
					}
					auto eq = text.find('=');
					// no name: the rest of a value with a line break
					if (eq == std::string_view::npos || eq == 0) {
						if (!env.empty())
							env.back().second += L"\n" + FromUtf8(text);
					}
					else
						env.emplace_back(FromUtf8(text.substr(0, eq)), FromUtf8(text.substr(eq + 1)));
					break;
				}
				case Section::Status:
					// "=Name:\tvalue" (status), "~Max cpu time   unlimited   unlimited   seconds" (limits, its header first)
					if (line.starts_with('=')) {
						auto text = line.substr(1);
						auto colon = text.find(':');
						if (colon == std::string_view::npos || colon == 0)
							break;
						auto value = text.substr(colon + 1);
						while (!value.empty() && (value.front() == '\t' || value.front() == ' '))
							value.remove_prefix(1);
						frame.Details->Status.emplace_back(FromUtf8(text.substr(0, colon)), FromUtf8(value));
					}
					else if (line.starts_with('~')) {
						auto text = line.substr(1);
						if (text.starts_with("Limit "))
							limitsHeader = text;
						else if (auto limit = ParseLimitLine(text, limitsHeader))
							frame.Details->Limits.push_back(std::move(*limit));
					}
					break;
				case Section::Memory:
					// a region's mapping line, then its lines
					if (auto m = ParseMapping(line))
						frame.Details->Regions.push_back({ std::move(*m) });
					else if (!frame.Details->Regions.empty())
						ParseRegionLine(line, frame.Details->Regions.back());
					break;
				case Section::Network:
					// "socket:[13382]", then the tables' lines
					if (line.starts_with("socket:[")) {
						if (auto inode = ToNumber(line.substr(8)); inode && std::ranges::find(socketInodes, inode) == socketInodes.end())
							socketInodes.push_back(inode);
					}
					else if (auto s = ParseSocketLine(line); s && s->Inode)
						sockets.try_emplace(s->Inode, std::move(*s));
					break;
				case Section::FileInfo:
					// "==> /proc/123/fdinfo/4 <==", then "pos:\t0" and "flags:\t02004002"
					if (auto file = HeadFile(line); !file.empty())
						infoFd = file.starts_with("/proc/") ? LastNumber(file) : -1;
					else if (infoFd >= 0) {
						if (line.starts_with("pos:")) {
							auto f = Split(line.substr(4));
							infos[(uint32_t)infoFd].first = f.empty() ? 0 : ToNumber(f[0]);
						}
						else if (line.starts_with("flags:")) {
							auto f = Split(line.substr(6));
							infos[(uint32_t)infoFd].second = f.empty() ? 0 : (uint32_t)FromOctal(f[0]);
						}
					}
					break;
				case Section::ThreadDetails:
					// "==> /proc/123/task/456/stat <==" (or wchan), then its line
					if (auto file = HeadFile(line); !file.empty()) {
						detailTid = 0;
						auto task = file.find("/task/");
						if (task != std::string_view::npos && file.starts_with("/proc/")) {
							detailTid = (uint32_t)ToNumber(file.substr(task + 6));
							detailWchan = file.ends_with("/wchan");
						}
					}
					else if (detailTid && !line.empty()) {
						if (detailWchan) {
							// "0": none, or not allowed to see it
							if (line != "0")
								waitChannels[detailTid] = FromUtf8(line);
						}
						else if (auto t = ParseStat(line, system.PageSize))
							detailThreads[detailTid] = ThreadOf(std::move(*t), frame.Details->Pid);
						detailTid = 0;
					}
					break;
			}
		}
		if (!ended || !header)
			return {};

		// the helper, the processes it runs (cat, grep, head, tr), and its WSL session (its Relay and SessionLeader)
		std::unordered_set<uint32_t> hidden;
		if (system.HelperPid) {
			hidden.insert(system.HelperPid);
			for (auto& p : frame.Processes)
				if (p.ParentPid == system.HelperPid)
					hidden.insert(p.Pid);
			auto find = [&](uint32_t pid) {
				return std::find_if(frame.Processes.begin(), frame.Processes.end(), [&](auto& p) { return p.Pid == pid; });
			};
			if (auto helper = find(system.HelperPid); helper != frame.Processes.end()) {
				if (auto relay = find(helper->ParentPid); relay != frame.Processes.end() && relay->Name.starts_with(L"Relay(")) {
					hidden.insert(relay->Pid);
					if (auto leader = find(relay->ParentPid); leader != frame.Processes.end() && leader->Name == L"SessionLeader")
						hidden.insert(leader->Pid);
				}
			}
		}
		std::erase_if(frame.Processes, [&](auto& p) { return hidden.contains(p.Pid); });
		std::erase_if(frame.Threads, [&](auto& t) { return hidden.contains(t.Pid); });
		if (frame.Details) {
			auto& d = *frame.Details;
			std::ranges::sort(d.Files, {}, &WslFileDescriptor::Fd);
			for (auto& f : d.Files)
				if (auto it = infos.find(f.Fd); it != infos.end()) {
					f.HasInfo = true;
					f.Position = it->second.first;
					f.Flags = it->second.second;
				}
			for (auto& [tid, t] : detailThreads) {
				if (auto it = waitChannels.find(tid); it != waitChannels.end())
					t.WaitChannel = std::move(it->second);
				d.Threads.push_back(std::move(t));
			}
			std::ranges::sort(d.Threads, {}, &WslThread::Tid);
			// the process's sockets, from the namespace's (one in no table read: only its inode)
			for (auto inode : socketInodes) {
				if (auto it = sockets.find(inode); it != sockets.end())
					d.Sockets.push_back(std::move(it->second));
				else {
					WslSocket other;
					other.Inode = inode;
					d.Sockets.push_back(std::move(other));
				}
			}
			std::ranges::sort(d.Namespaces, {}, &WslNamespace::Type);
			for (auto& ns : d.Namespaces)
				if (auto it = initNamespaces.find(ns.Type); it != initNamespaces.end())
					ns.InitId = it->second;
			// its links have no target for another user (a zombie still has some)
			if ((d.Kinds & WslDetailKind::Namespaces) != WslDetailKind::None && d.NamespacesAccess == WslAccess::Ok && d.Namespaces.empty())
				d.NamespacesAccess = WslAccess::Denied;
			// no thread at all: the process exited
			if ((d.Kinds & WslDetailKind::Threads) != WslDetailKind::None && d.Threads.empty())
				d.ThreadsAccess = WslAccess::Gone;
		}
		for (auto& p : frame.Processes) {
			if (auto it = uids.find(p.Pid); it != uids.end()) {
				p.Uid = it->second;
				auto user = system.Users.find(p.Uid);
				p.User = user != system.Users.end() ? user->second : std::to_wstring(p.Uid);
			}
			if (auto it = commandLines.find(p.Pid); it != commandLines.end())
				p.CommandLine = std::move(it->second);
			if (auto it = memory.find(p.Pid); it != memory.end()) {
				p.HasMemory = true;
				p.RssAnon = it->second.RssAnon;
				p.RssFile = it->second.RssFile;
				p.RssShmem = it->second.RssShmem;
				p.Swap = it->second.Swap;
			}
			if (auto it = rollups.find(p.Pid); it != rollups.end()) {
				p.HasRollup = true;
				p.Pss = it->second.Pss;
				p.Uss = it->second.Uss;
				p.Dirty = it->second.Dirty;
				p.SwapPss = it->second.SwapPss;
			}
			if (auto it = links.find(p.Pid); it != links.end()) {
				p.Executable = std::move(it->second.Executable);
				p.WorkingDirectory = std::move(it->second.WorkingDirectory);
				p.PidNamespace = it->second.PidNamespace;
			}
			if (auto it = cgroups.find(p.Pid); it != cgroups.end())
				p.Cgroup = std::move(it->second);
		}
		return frame;
	}

	namespace {
		// an address of /proc/net/tcp: the kernel's 32-bit words in hex, each in the machine's order (little-endian)
		std::wstring IpAddress(std::string_view hex, bool& ipv6) {
			uint8_t bytes[16]{};
			ipv6 = hex.size() == 32;
			if (!ipv6 && hex.size() != 8)
				return L"";
			for (size_t w = 0; w < hex.size() / 8; w++) {
				auto word = (uint32_t)FromHex(hex.substr(w * 8, 8));
				for (int b = 0; b < 4; b++)
					bytes[w * 4 + b] = uint8_t(word >> (8 * b));
			}
			auto v4 = [](uint8_t const* b) {
				return std::to_wstring(b[0]) + L"." + std::to_wstring(b[1]) + L"." + std::to_wstring(b[2]) + L"." + std::to_wstring(b[3]);
			};
			if (!ipv6)
				return v4(bytes);
			uint16_t groups[8];
			for (int i = 0; i < 8; i++)
				groups[i] = uint16_t(bytes[i * 2] << 8 | bytes[i * 2 + 1]);
			// an IPv4-mapped address: ::ffff:a.b.c.d
			if (std::all_of(groups, groups + 5, [](auto g) { return g == 0; }) && groups[5] == 0xffff)
				return L"::ffff:" + v4(bytes + 12);
			// the longest run of two or more zero groups becomes "::"
			int best = -1, bestLength = 1;
			for (int i = 0; i < 8;) {
				if (groups[i]) {
					i++;
					continue;
				}
				int j = i;
				while (j < 8 && groups[j] == 0)
					j++;
				if (j - i > bestLength) {
					best = i;
					bestLength = j - i;
				}
				i = j;
			}
			std::wstring text;
			wchar_t buffer[8];
			for (int i = 0; i < 8; i++) {
				if (i == best) {
					text += L"::";
					i += bestLength - 1;
					continue;
				}
				if (!text.empty() && text.back() != L':')
					text += L':';
				StringCchPrintfW(buffer, _countof(buffer), L"%x", groups[i]);
				text += buffer;
			}
			return text;
		}

		// "0100007F:8C63"
		bool Endpoint(std::string_view text, std::wstring& address, uint32_t& port, bool& ipv6) {
			auto colon = text.find(':');
			if (colon == std::string_view::npos)
				return false;
			address = IpAddress(text.substr(0, colon), ipv6);
			port = (uint32_t)FromHex(text.substr(colon + 1));
			return !address.empty();
		}

		PCWSTR NetlinkName(uint32_t protocol) {
			switch (protocol) {
				case 0: return L"Route";
				case 2: return L"Usersock";
				case 4: return L"Sock Diag";
				case 6: return L"XFRM";
				case 7: return L"SELinux";
				case 9: return L"Audit";
				case 10: return L"FIB Lookup";
				case 11: return L"Connector";
				case 12: return L"Netfilter";
				case 15: return L"Kobject UEvent";
				case 16: return L"Generic";
				case 18: return L"SCSI Transport";
				case 19: return L"Crypto";
				case 20: return L"RDMA";
			}
			return nullptr;
		}
	}

	std::optional<WslSocket> WslProtocol::ParseSocketLine(std::string_view line) {
		// "/proc/87/net/tcp:   0: 0100007F:8C63 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 13269 1 ..."
		auto net = line.find("/net/");
		if (!line.starts_with("/proc/") || net == std::string_view::npos)
			return {};
		auto colon = line.find(':', net);
		if (colon == std::string_view::npos)
			return {};
		auto table = line.substr(net + 5, colon - net - 5);
		auto rest = line.substr(colon + 1);
		auto f = Split(rest);
		WslSocket s;
		if (table == "tcp" || table == "tcp6" || table == "udp" || table == "udp6") {
			// the header: "sl local_address ..."
			if (f.size() < 10 || !f[0].ends_with(':'))
				return {};
			s.Kind = table.starts_with("tcp") ? WslSocketKind::Tcp : WslSocketKind::Udp;
			if (!Endpoint(f[1], s.LocalAddress, s.LocalPort, s.IPv6) || !Endpoint(f[2], s.RemoteAddress, s.RemotePort, s.IPv6))
				return {};
			s.State = (uint8_t)FromHex(f[3]);
			if (auto queues = f[4].find(':'); queues != std::string_view::npos) {
				s.SendQueue = (uint32_t)FromHex(f[4].substr(0, queues));
				s.ReceiveQueue = (uint32_t)FromHex(f[4].substr(queues + 1));
			}
			s.Uid = (uint32_t)ToNumber(f[7]);
			s.Inode = ToNumber(f[9]);
			s.Listening = s.Kind == WslSocketKind::Tcp && s.State == 0x0A;
			return s;
		}
		if (table == "unix") {
			// "ffff8d349ad27080: 00000002 00000000 00010000 0001 01 33267 /run/WSL/1_interop" (Num RefCount Protocol Flags
			// Type St Inode Path); the header: "Num RefCount..."
			if (f.size() < 7 || !f[0].ends_with(':'))
				return {};
			s.Kind = WslSocketKind::Unix;
			s.Listening = (FromHex(f[3]) & 0x10000) != 0;
			s.UnixType = (uint32_t)FromHex(f[4]);
			s.State = (uint8_t)FromHex(f[5]);
			s.Inode = ToNumber(f[6]);
			if (f.size() > 7) {
				// the path is the rest of the line, and may hold spaces
				auto path = rest.substr(f[7].data() - rest.data());
				while (!path.empty() && (path.back() == ' ' || path.back() == '\r'))
					path.remove_suffix(1);
				s.LocalAddress = FromUtf8(path);
			}
			return s;
		}
		if (table == "netlink") {
			// "ffff8d3487b66800 0   87         00000111 0        0        0     2        0        13382" (sk Eth Pid Groups
			// Rmem Wmem Dump Locks Drops Inode); the header: "sk Eth..."
			if (f.size() < 10 || f[0] == "sk")
				return {};
			s.Kind = WslSocketKind::Netlink;
			s.NetlinkProtocol = (uint32_t)ToNumber(f[1]);
			auto name = NetlinkName(s.NetlinkProtocol);
			s.LocalAddress = name ? name : std::to_wstring(s.NetlinkProtocol);
			s.LocalPort = (uint32_t)ToNumber(f[2]);
			s.ReceiveQueue = (uint32_t)ToNumber(f[4]);
			s.SendQueue = (uint32_t)ToNumber(f[5]);
			s.Inode = ToNumber(f[9]);
			return s;
		}
		return {};
	}

	PCWSTR WslProtocol::SocketStateName(WslSocket const& s) {
		switch (s.Kind) {
			case WslSocketKind::Tcp:
				switch (s.State) {
					case 0x01: return L"Established";
					case 0x02: return L"SYN Sent";
					case 0x03: return L"SYN Received";
					case 0x04: return L"FIN Wait 1";
					case 0x05: return L"FIN Wait 2";
					case 0x06: return L"Time Wait";
					case 0x07: return L"Closed";
					case 0x08: return L"Close Wait";
					case 0x09: return L"Last ACK";
					case 0x0A: return L"Listen";
					case 0x0B: return L"Closing";
					case 0x0C: return L"New SYN Received";
				}
				break;
			case WslSocketKind::Udp:
				return s.State == 0x01 ? L"Connected" : L"";
			case WslSocketKind::Unix:
				if (s.Listening)
					return L"Listening";
				switch (s.State) {
					case 1: return L"Unconnected";
					case 2: return L"Connecting";
					case 3: return L"Connected";
					case 4: return L"Disconnecting";
				}
				break;
		}
		return L"";
	}

	PCWSTR WslProtocol::SocketKindName(WslSocket const& s) {
		switch (s.Kind) {
			case WslSocketKind::Tcp: return s.IPv6 ? L"TCP6" : L"TCP";
			case WslSocketKind::Udp: return s.IPv6 ? L"UDP6" : L"UDP";
			case WslSocketKind::Unix: return L"Unix";
			case WslSocketKind::Netlink: return L"Netlink";
		}
		return L"Other";
	}

	PCWSTR WslProtocol::UnixTypeName(uint32_t type) {
		switch (type) {
			case 1: return L"Stream";
			case 2: return L"Datagram";
			case 5: return L"Sequenced packets";
		}
		return L"";
	}

	std::wstring WslProtocol::TerminalName(uint32_t ttyNr) {
		if (ttyNr == 0)
			return L"";
		// the kernel's new_encode_dev: major in bits 8-19, minor in bits 0-7 and 20-31
		auto major = (ttyNr >> 8) & 0xfff;
		auto minor = (ttyNr & 0xff) | ((ttyNr >> 12) & 0xfff00);
		switch (major) {
			case 4:
				// tty0-63, then serial ports ttyS0...
				return minor < 64 ? L"tty" + std::to_wstring(minor) : L"ttyS" + std::to_wstring(minor - 64);
			case 5:
				if (minor == 0)
					return L"tty";
				if (minor == 1)
					return L"console";
				break;
			case 229:
				// the hypervisor's console (WSL's init has hvc0)
				return L"hvc" + std::to_wstring(minor);
		}
		// Unix 98 pseudo-terminals: 136-143
		if (major >= 136 && major <= 143)
			return L"pts/" + std::to_wstring((major - 136) * 256 + minor);
		return std::to_wstring(major) + L":" + std::to_wstring(minor);
	}

	std::optional<WslProtocol::Link> WslProtocol::ParseLinkLine(std::string_view line) {
		// "lrwxrwxrwx 1 0 0 0 Dec  5 15:36 /proc/1/exe -> /usr/lib/systemd/systemd"
		if (!line.starts_with('l'))
			return {};
		auto path = line.find(" /proc/");
		auto arrow = line.find(" -> ");
		if (path == std::string_view::npos || arrow == std::string_view::npos || arrow < path)
			return {};
		auto file = line.substr(path + 1, arrow - path - 1);
		Link link;
		link.Pid = PidOfPath(file);
		auto slash = file.find('/', 6);
		if (link.Pid == 0 || slash == std::string_view::npos)
			return {};
		link.Name = std::string(file.substr(slash + 1));
		link.Target = FromUtf8(line.substr(arrow + 4));
		return link;
	}

	std::wstring WslProtocol::NamespaceName(std::wstring const& type) {
		static const struct {
			PCWSTR Type, Name;
		} names[] = {
			{ L"cgroup", L"Control group" }, { L"ipc", L"IPC" }, { L"mnt", L"Mount" }, { L"net", L"Network" },
			{ L"pid", L"PID" }, { L"time", L"Time" }, { L"user", L"User" }, { L"uts", L"UTS" },
		};
		for (auto& n : names)
			if (type == n.Type)
				return n.Name;
		return type;
	}

	std::wstring WslProtocol::NamespaceText(WslNamespace const& ns) {
		std::wstring text;
		if (ns.Id) {
			text = std::to_wstring(ns.Id);
			if (ns.InitId)
				text += ns.Id == ns.InitId ? L" (same as PID 1's)" : L" (not PID 1's)";
		}
		// unshare or setns moves only the children to be, until the first one
		if (ns.ChildrenId && ns.ChildrenId != ns.Id)
			text += (text.empty() ? L"new children: " : L", new children: ") + std::to_wstring(ns.ChildrenId);
		return text;
	}

	PCWSTR WslProtocol::StateName(wchar_t state) {
		switch (state) {
			case L'R': return L"Running";
			case L'S': return L"Sleeping";
			case L'D': return L"Disk sleep";
			case L'Z': return L"Zombie";
			case L'T': return L"Stopped";
			case L't': return L"Tracing stop";
			case L'X': case L'x': return L"Dead";
			case L'I': return L"Idle";
			case L'P': return L"Parked";
			case L'W': return L"Waking";
			case L'K': return L"Wakekill";
		}
		return L"";
	}

	std::wstring WslProtocol::PolicyName(uint32_t policy) {
		switch (policy) {
			case 0: return L"Normal";
			case 1: return L"FIFO";
			case 2: return L"Round Robin";
			case 3: return L"Batch";
			case 5: return L"Idle";
			case 6: return L"Deadline";
		}
		return std::to_wstring(policy);
	}

	std::wstring WslProtocol::FileFlagsText(uint32_t flags) {
		// the generic values (x86-64's and arm64's alike); O_LARGEFILE, O_DIRECT and O_DIRECTORY differ, so they're left out
		std::wstring text;
		if (flags & 010000000)	// O_PATH
			text = L"Path";
		else
			text = (flags & 3) == 0 ? L"Read" : (flags & 3) == 1 ? L"Write" : L"Read/Write";
		if (flags & 02000)
			text += L", Append";
		if (flags & 04000)
			text += L", Non-blocking";
		if (flags & 02000000)
			text += L", Close on exec";
		return text;
	}

	PCWSTR WslProtocol::FileTypeName(WslFileType type) {
		switch (type) {
			case WslFileType::File: return L"File";
			case WslFileType::Device: return L"Device";
			case WslFileType::Socket: return L"Socket";
			case WslFileType::Pipe: return L"Pipe";
			case WslFileType::AnonInode: return L"Anonymous inode";
		}
		return L"Other";
	}

	std::vector<WslDistro> WslDistros::Enum() {
		std::vector<WslDistro> distros;
		HKEY hKey;
		if (::RegOpenKeyEx(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Lxss", 0, KEY_READ, &hKey) != ERROR_SUCCESS)
			return distros;
		wil::unique_hkey key(hKey);
		WCHAR defaultId[64]{};
		DWORD size = sizeof(defaultId);
		::RegGetValue(key.get(), nullptr, L"DefaultDistribution", RRF_RT_REG_SZ, nullptr, defaultId, &size);
		WCHAR name[64];
		for (DWORD i = 0; ; i++) {
			DWORD len = _countof(name);
			if (::RegEnumKeyEx(key.get(), i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
				break;
			WslDistro distro;
			WCHAR text[MAX_PATH]{};
			size = sizeof(text);
			if (::RegGetValue(key.get(), name, L"DistributionName", RRF_RT_REG_SZ, nullptr, text, &size) != ERROR_SUCCESS)
				continue;
			distro.Name = text;
			size = sizeof(text);
			text[0] = 0;
			if (::RegGetValue(key.get(), name, L"BasePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, text, &size) == ERROR_SUCCESS)
				distro.BasePath = text;
			DWORD version = 2;
			size = sizeof(version);
			if (::RegGetValue(key.get(), name, L"Version", RRF_RT_REG_DWORD, nullptr, &version, &size) == ERROR_SUCCESS)
				distro.Version = version;
			distro.Default = ::_wcsicmp(name, defaultId) == 0;
			distro.Id = name;
			DWORD value = 0;
			size = sizeof(value);
			if (::RegGetValue(key.get(), name, L"DefaultUid", RRF_RT_REG_DWORD, nullptr, &value, &size) == ERROR_SUCCESS)
				distro.DefaultUid = value;
			size = sizeof(value);
			if (::RegGetValue(key.get(), name, L"Flags", RRF_RT_REG_DWORD, nullptr, &value, &size) == ERROR_SUCCESS)
				distro.Flags = value;
			auto text2 = [&](PCWSTR valueName) {
				WCHAR buffer[MAX_PATH]{};
				DWORD bytes = sizeof(buffer);
				return ::RegGetValue(key.get(), name, valueName, RRF_RT_REG_SZ, nullptr, buffer, &bytes) == ERROR_SUCCESS ? std::wstring(buffer) : std::wstring();
			};
			distro.VhdFileName = text2(L"VhdFileName");
			distro.Flavor = text2(L"Flavor");
			distro.OsVersion = text2(L"OsVersion");
			distros.push_back(std::move(distro));
		}
		return distros;
	}

	std::optional<std::vector<std::wstring>> WslDistros::GetRunning() {
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"--list --running --quiet", output, code, 10000))
			return {};
		std::vector<std::wstring> names;
		// with nothing running it says so and exits with an error
		if (code != 0)
			return names;
		auto text = DecodeWslOutput(output);
		size_t start = 0;
		while (start < text.size()) {
			auto end = text.find(L'\n', start);
			auto name = text.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start);
			while (!name.empty() && (name.back() == L'\r' || name.back() == L' ' || name.back() == 0))
				name.pop_back();
			while (!name.empty() && (name.front() == 0xFEFF || name.front() == L' '))
				name.erase(0, 1);
			if (!name.empty())
				names.push_back(name);
			if (end == std::wstring::npos)
				break;
			start = end + 1;
		}
		return names;
	}

	namespace {
		// runs wsl.exe with the arguments; false with its output (or why) in error
		bool RunWslCommand(std::wstring const& arguments, PCWSTR program, std::wstring& error, DWORD timeout = 15000) {
			std::string output;
			DWORD code = 0;
			if (!RunWsl(arguments, output, code, timeout)) {
				error = ::GetLastError() == ERROR_TIMEOUT ? L"wsl.exe didn't finish in time" : L"wsl.exe didn't run";
				return false;
			}
			if (code == 0)
				return true;
			error = DecodeWslOutput(output);
			while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
				error.pop_back();
			if (error.empty())
				error = std::wstring(program) + L" failed with exit code " + std::to_wstring(code);
			return false;
		}

		// runs a command as root in the distribution (--exec: no shell)
		bool RunAsRoot(std::wstring const& distro, std::wstring const& command, PCWSTR program, std::wstring& error) {
			return RunWslCommand(L"-d " + distro + L" -u root --exec " + command, program, error);
		}
	}

	bool WslDistros::Start(std::wstring const& distro, std::wstring& error) {
		// a distribution boots in a few seconds, the first after the VM's start longer
		return RunWslCommand(L"-d " + distro + L" --exec /bin/true", L"wsl.exe", error, 60000);
	}

	bool WslDistros::Terminate(std::wstring const& distro, std::wstring& error) {
		return RunWslCommand(L"--terminate " + distro, L"wsl.exe", error, 30000);
	}

	bool WslDistros::Shutdown(std::wstring& error) {
		return RunWslCommand(L"--shutdown", L"wsl.exe", error, 60000);
	}

	bool WslDistros::SetDefault(std::wstring const& distro, std::wstring& error) {
		return RunWslCommand(L"--set-default " + distro, L"wsl.exe", error);
	}

	std::wstring WslDistro::DiskImagePath() const {
		if (Version != 2 || VhdFileName.empty() || BasePath.empty())
			return L"";
		auto path = BasePath;
		if (path.starts_with(L"\\\\?\\"))
			path.erase(0, 4);
		if (!path.ends_with(L'\\'))
			path += L'\\';
		return path + VhdFileName;
	}

	bool WslDistros::GetDetails(std::wstring const& distro, uint32_t defaultUid, WslDistroDetails& details, std::wstring& error) {
		// one line without double quotes, as the helper's script
		auto uid = std::to_wstring(defaultUid);
		std::wstring script = L"echo '#K'; cat /proc/sys/kernel/osrelease; echo '#O'; cat /etc/os-release 2>/dev/null; "
			L"echo '#W'; cat /etc/wsl.conf 2>/dev/null; echo '#D'; df -kP / | tail -n 1; echo '#I'; cat /proc/1/comm; "
			L"echo '#C'; grep -c ^processor /proc/cpuinfo; echo '#M'; head -n 1 /proc/meminfo; "
			L"echo '#U'; grep -m 1 '^[^:]*:[^:]*:" + uid + L":' /etc/passwd | cut -d: -f1; echo '#E'";
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"-d " + distro + L" -u root --exec /bin/sh -c \"" + script + L"\"", output, code, 30000)) {
			error = L"wsl.exe didn't run";
			return false;
		}
		if (ParseDetails(output, details))
			return true;
		error = DecodeWslOutput(output);
		while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
			error.pop_back();
		if (error.empty())
			error = L"wsl.exe failed with exit code " + std::to_wstring(code);
		return false;
	}

	bool WslDistros::ParseDetails(std::string_view text, WslDistroDetails& details) {
		enum class Section { None, Kernel, OsRelease, WslConf, Disk, Init, Processors, Memory, User } section = Section::None;
		std::string_view line;
		std::string wslConf;
		bool kernel = false, ended = false;
		auto unquote = [](std::string_view v) {
			if (v.size() >= 2 && (v.front() == '"' || v.front() == '\'') && v.back() == v.front())
				v = v.substr(1, v.size() - 2);
			return FromUtf8(v);
		};
		while (NextLine(text, line)) {
			if (line.size() == 2 && line[0] == '#') {
				switch (line[1]) {
					case 'K': section = Section::Kernel; kernel = true; continue;
					case 'O': section = Section::OsRelease; continue;
					case 'W': section = Section::WslConf; continue;
					case 'D': section = Section::Disk; continue;
					case 'I': section = Section::Init; continue;
					case 'C': section = Section::Processors; continue;
					case 'M': section = Section::Memory; continue;
					case 'U': section = Section::User; continue;
					case 'E': ended = true; section = Section::None; continue;
				}
			}
			switch (section) {
				case Section::Kernel:
					if (details.Kernel.empty())
						details.Kernel = FromUtf8(line);
					break;
				case Section::OsRelease:
					if (line.starts_with("PRETTY_NAME="))
						details.PrettyName = unquote(line.substr(12));
					else if (line.starts_with("VERSION_ID="))
						details.VersionId = unquote(line.substr(11));
					break;
				case Section::WslConf:
					details.HasWslConf = true;
					wslConf.append(line).append("\n");
					break;
				case Section::Disk:
				{
					// "/dev/sde        1055762868 4298348 997761048       1% /": 1K blocks, used, available
					auto f = Split(line);
					if (f.size() >= 4) {
						details.DiskTotal = ToNumber(f[1]) * 1024;
						details.DiskUsed = ToNumber(f[2]) * 1024;
						details.DiskAvailable = ToNumber(f[3]) * 1024;
					}
					break;
				}
				case Section::Init:
					if (details.Init.empty())
						details.Init = FromUtf8(line);
					break;
				case Section::Processors:
					details.Processors = (uint32_t)ToNumber(line);
					break;
				case Section::Memory:
					// "MemTotal:       64595088 kB"
					if (line.starts_with("MemTotal:")) {
						auto f = Split(line.substr(9));
						if (!f.empty())
							details.MemoryTotal = ToNumber(f[0]) * 1024;
					}
					break;
				case Section::User:
					if (details.DefaultUser.empty())
						details.DefaultUser = FromUtf8(line);
					break;
			}
		}
		if (!wslConf.empty())
			details.WslConf = ParseConfig(FromUtf8(wslConf));
		return kernel && ended;
	}

	std::vector<std::pair<std::wstring, std::wstring>> WslDistros::ParseConfig(std::wstring_view text) {
		std::vector<std::pair<std::wstring, std::wstring>> values;
		std::wstring section;
		auto trim = [](std::wstring_view v) {
			while (!v.empty() && (v.front() == L' ' || v.front() == L'\t'))
				v.remove_prefix(1);
			while (!v.empty() && (v.back() == L' ' || v.back() == L'\t' || v.back() == L'\r'))
				v.remove_suffix(1);
			return v;
		};
		while (!text.empty()) {
			auto end = text.find(L'\n');
			auto line = trim(text.substr(0, end));
			text = end == std::wstring_view::npos ? std::wstring_view() : text.substr(end + 1);
			if (line.empty() || line.front() == L'#' || line.front() == L';')
				continue;
			if (line.front() == L'[') {
				auto close = line.find(L']');
				section = std::wstring(trim(line.substr(1, close == std::wstring_view::npos ? std::wstring_view::npos : close - 1)));
				continue;
			}
			auto eq = line.find(L'=');
			if (eq == std::wstring_view::npos)
				continue;
			auto key = std::wstring(trim(line.substr(0, eq)));
			values.emplace_back(section.empty() ? key : section + L"." + key, std::wstring(trim(line.substr(eq + 1))));
		}
		return values;
	}

	bool WslDistros::FindFiles(std::wstring const& distro, std::wstring_view text, std::vector<WslFoundFile>& found, std::wstring& error) {
		// one line without double quotes; the text isn't in it: the matching is done here
		std::wstring script = L"echo '#S' $$; for d in /proc/[0-9]*; do echo '#P' ${d#/proc/} $(cat $d/comm 2>/dev/null); "
			L"ls -l $d/fd 2>/dev/null; echo '#X'; sed -n 's/^[^ ]* [^ ]* [^ ]* [^ ]* [^ ]* *//p' $d/maps 2>/dev/null | sort -u; done; echo '#E'";
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"-d " + distro + L" -u root --exec /bin/sh -c \"" + script + L"\"", output, code, 60000)) {
			error = ::GetLastError() == ERROR_TIMEOUT ? L"wsl.exe didn't finish in time" : L"wsl.exe didn't run";
			return false;
		}
		if (auto result = ParseFindOutput(output, text)) {
			found = std::move(*result);
			return true;
		}
		error = DecodeWslOutput(output);
		while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
			error.pop_back();
		if (error.empty())
			error = L"wsl.exe failed with exit code " + std::to_wstring(code);
		return false;
	}

	std::optional<std::vector<WslFoundFile>> WslDistros::ParseFindOutput(std::string_view output, std::wstring_view text) {
		std::vector<WslFoundFile> found;
		// case-insensitive: both lowered (paths are mostly ASCII)
		std::wstring lowered(text);
		::CharLowerBuffW(lowered.data(), (DWORD)lowered.size());
		auto matches = [&](std::wstring const& path) {
			if (lowered.empty())
				return true;
			std::wstring p(path);
			::CharLowerBuffW(p.data(), (DWORD)p.size());
			return p.find(lowered) != std::wstring::npos;
		};
		uint32_t self = 0, pid = 0;
		std::wstring name;
		bool maps = false, ended = false, started = false;
		std::string_view line;
		while (NextLine(output, line)) {
			if (line.starts_with("#S ")) {
				self = (uint32_t)ToNumber(line.substr(3));
				started = true;
				continue;
			}
			if (line.starts_with("#P ")) {
				// "#P 302 bash": comm may hold spaces
				auto rest = line.substr(3);
				auto space = rest.find(' ');
				pid = (uint32_t)ToNumber(rest.substr(0, space));
				name = space == std::string_view::npos ? std::wstring() : FromUtf8(rest.substr(space + 1));
				maps = false;
				continue;
			}
			if (line == "#X") {
				maps = true;
				continue;
			}
			if (line == "#E") {
				ended = true;
				break;
			}
			if (pid == 0 || pid == self)
				continue;
			if (maps) {
				// a file's path; not [heap], [stack], [vdso], nor anonymous memory's empty one
				if (line.empty() || line.starts_with('['))
					continue;
				WslFoundFile f;
				f.Pid = pid;
				f.ProcessName = name;
				f.Mapped = true;
				f.Path = FromUtf8(line);
				if (matches(f.Path))
					found.push_back(std::move(f));
			}
			else if (auto fd = WslProtocol::ParseFileLine(line)) {
				if (!matches(fd->Target))
					continue;
				WslFoundFile f;
				f.Pid = pid;
				f.ProcessName = name;
				f.Fd = fd->Fd;
				f.Path = std::move(fd->Target);
				found.push_back(std::move(f));
			}
		}
		if (!started || !ended)
			return {};
		return found;
	}

	bool WslDistros::GetPorts(std::wstring const& distro, std::vector<WslPort>& ports, std::wstring& error) {
		// one line without double quotes
		std::wstring script = L"echo '#S'; grep -H '' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null; "
			L"for d in /proc/[0-9]*; do echo '#P' ${d#/proc/} $(cat $d/comm 2>/dev/null); ls -l $d/fd 2>/dev/null | grep -o 'socket:\\[[0-9]*\\]'; done; echo '#E'";
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"-d " + distro + L" -u root --exec /bin/sh -c \"" + script + L"\"", output, code, 30000)) {
			error = ::GetLastError() == ERROR_TIMEOUT ? L"wsl.exe didn't finish in time" : L"wsl.exe didn't run";
			return false;
		}
		if (auto result = ParsePorts(output)) {
			ports = std::move(*result);
			return true;
		}
		error = DecodeWslOutput(output);
		while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
			error.pop_back();
		if (error.empty())
			error = L"wsl.exe failed with exit code " + std::to_wstring(code);
		return false;
	}

	std::optional<std::vector<WslPort>> WslDistros::ParsePorts(std::string_view output) {
		std::vector<WslSocket> sockets;
		// inode -> the processes holding it, each once
		std::unordered_map<uint64_t, std::vector<std::pair<uint32_t, std::wstring>>> holders;
		uint32_t pid = 0;
		std::wstring name;
		bool started = false, ended = false;
		std::string_view line;
		while (NextLine(output, line)) {
			if (line == "#S") {
				started = true;
				continue;
			}
			if (line == "#E") {
				ended = true;
				break;
			}
			if (!started)
				continue;
			if (line.starts_with("#P ")) {
				auto rest = line.substr(3);
				auto space = rest.find(' ');
				pid = (uint32_t)ToNumber(rest.substr(0, space));
				name = space == std::string_view::npos ? std::wstring() : FromUtf8(rest.substr(space + 1));
				continue;
			}
			if (line.starts_with("socket:[")) {
				auto inode = ToNumber(line.substr(8));
				auto& list = holders[inode];
				if (pid && std::ranges::none_of(list, [&](auto& h) { return h.first == pid; }))
					list.emplace_back(pid, name);
				continue;
			}
			if (pid == 0) {
				if (auto s = WslProtocol::ParseSocketLine(line); s && (s->Kind == WslSocketKind::Tcp || s->Kind == WslSocketKind::Udp))
					sockets.push_back(std::move(*s));
			}
		}
		if (!started || !ended)
			return {};
		std::vector<WslPort> ports;
		for (auto& s : sockets) {
			auto it = s.Inode ? holders.find(s.Inode) : holders.end();
			if (it == holders.end() || it->second.empty()) {
				ports.push_back({ s, 0, {} });
				continue;
			}
			for (auto& [p, n] : it->second)
				ports.push_back({ s, p, n });
		}
		return ports;
	}

	bool WslDistros::ParsePortProxy(std::wstring_view name, std::wstring_view data, WslPortProxy& proxy) {
		// "0.0.0.0/8080", "::/22", "172.20.1.2/80"; the port after the last slash
		auto split = [](std::wstring_view text, std::wstring& address, uint32_t& port) {
			auto slash = text.rfind(L'/');
			if (slash == std::wstring_view::npos || slash == 0 || slash + 1 == text.size())
				return false;
			uint32_t value = 0;
			for (auto c : text.substr(slash + 1)) {
				if (c < L'0' || c > L'9')
					return false;
				value = value * 10 + (c - L'0');
				if (value > 65535)
					return false;
			}
			address = text.substr(0, slash);
			port = value;
			return true;
		};
		return split(name, proxy.ListenAddress, proxy.ListenPort) && split(data, proxy.ConnectAddress, proxy.ConnectPort);
	}

	std::vector<WslPortProxy> WslDistros::GetPortProxies() {
		std::vector<WslPortProxy> proxies;
		static const struct {
			PCWSTR Key;
			bool ListenV6, ConnectV6;
		} keys[] = {
			{ L"v4tov4", false, false }, { L"v4tov6", false, true }, { L"v6tov4", true, false }, { L"v6tov6", true, true },
		};
		for (auto& k : keys) {
			HKEY hKey;
			auto path = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\PortProxy\\") + k.Key + L"\\tcp";
			if (::RegOpenKeyEx(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_READ, &hKey) != ERROR_SUCCESS)
				continue;
			for (DWORD i = 0; ; i++) {
				WCHAR name[256], data[256];
				DWORD nameSize = _countof(name), dataSize = sizeof(data) - sizeof(WCHAR), type = 0;
				if (::RegEnumValue(hKey, i, name, &nameSize, nullptr, &type, (BYTE*)data, &dataSize) != ERROR_SUCCESS)
					break;
				if (type != REG_SZ)
					continue;
				data[dataSize / sizeof(WCHAR)] = 0;
				WslPortProxy proxy;
				proxy.ListenV6 = k.ListenV6;
				proxy.ConnectV6 = k.ConnectV6;
				if (ParsePortProxy(name, data, proxy))
					proxies.push_back(std::move(proxy));
			}
			::RegCloseKey(hKey);
		}
		return proxies;
	}

	bool WslDistros::GetUnits(std::wstring const& distro, std::vector<WslUnit>& units, std::wstring& error) {
		// one line without double quotes; /run/systemd/system exists only when systemd is init
		std::wstring script = L"if [ ! -d /run/systemd/system ]; then echo '#N'; exit 0; fi; echo '#S'; "
			L"systemctl show --type=service --all --no-pager -p Id,Description,LoadState,ActiveState,SubState,UnitFileState,"
			L"MainPID,FragmentPath,MemoryCurrent,TasksCurrent,ExecMainStartTimestamp; echo '#F'; "
			L"systemctl list-unit-files --type=service --no-legend --no-pager; echo '#E'";
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"-d " + distro + L" -u root --exec /bin/sh -c \"" + script + L"\"", output, code, 30000)) {
			error = ::GetLastError() == ERROR_TIMEOUT ? L"wsl.exe didn't finish in time" : L"wsl.exe didn't run";
			return false;
		}
		bool systemd = true;
		if (ParseUnits(output, units, systemd))
			return true;
		if (!systemd) {
			error = L"systemd isn't running in this distribution";
			return false;
		}
		error = DecodeWslOutput(output);
		while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
			error.pop_back();
		if (error.empty())
			error = L"wsl.exe failed with exit code " + std::to_wstring(code);
		return false;
	}

	bool WslDistros::GetCgroups(std::wstring const& distro, std::vector<WslCgroupNode>& groups, std::wstring& error) {
		// one line without double quotes; v2 is at /sys/fs/cgroup, or in its unified folder beside v1's hierarchies
		std::wstring script = L"r=/sys/fs/cgroup; test -f $r/cgroup.controllers || r=$r/unified; "
			L"if test ! -f $r/cgroup.controllers; then echo '#N'; exit 0; fi; cd $r; echo '#S' $$; find . -type d 2>/dev/null; "
			L"echo '#V'; find . \\( -name cgroup.procs -o -name cgroup.events -o -name cgroup.type -o -name cgroup.controllers "
			L"-o -name memory.current -o -name memory.peak -o -name memory.max -o -name memory.swap.current -o -name pids.current "
			L"-o -name pids.max -o -name cpu.stat -o -name cpu.weight -o -name cpu.max \\) -exec grep -H '' {} + 2>/dev/null; "
			L"echo '#C'; grep -H '' /proc/[0-9]*/comm 2>/dev/null; echo '#E'";
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"-d " + distro + L" -u root --exec /bin/sh -c \"" + script + L"\"", output, code, 30000)) {
			error = ::GetLastError() == ERROR_TIMEOUT ? L"wsl.exe didn't finish in time" : L"wsl.exe didn't run";
			return false;
		}
		bool cgroup2 = true;
		if (ParseCgroups(output, groups, cgroup2))
			return true;
		if (!cgroup2) {
			error = L"this distribution has no cgroup v2 hierarchy";
			return false;
		}
		error = DecodeWslOutput(output);
		while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
			error.pop_back();
		if (error.empty())
			error = L"wsl.exe failed with exit code " + std::to_wstring(code);
		return false;
	}

	bool WslDistros::ParseCgroups(std::string_view text, std::vector<WslCgroupNode>& groups, bool& cgroup2) {
		groups.clear();
		cgroup2 = true;
		static constexpr std::string_view files[] = {
			"cgroup.procs", "cgroup.events", "cgroup.type", "cgroup.controllers", "memory.current", "memory.peak", "memory.max",
			"memory.swap.current", "pids.current", "pids.max", "cpu.stat", "cpu.weight", "cpu.max",
		};
		std::unordered_map<std::string, WslCgroupNode> nodes;	// by folder ("", "/init.scope")
		std::unordered_map<uint32_t, std::wstring> names;
		uint32_t shell = 0;
		enum class Section { None, Folders, Values, Names } section = Section::None;
		bool ended = false;
		auto limit = [](std::string_view v) -> std::optional<uint64_t> {
			if (v.empty() || v.front() < '0' || v.front() > '9')
				return {};	// "max"
			return ToNumber(v);
		};
		std::string_view line;
		while (NextLine(text, line)) {
			if (line == "#N") {
				cgroup2 = false;
				return false;
			}
			if (line.starts_with("#S ")) {
				shell = (uint32_t)ToNumber(line.substr(3));
				section = Section::Folders;
				continue;
			}
			if (line == "#V" || line == "#C") {
				section = line == "#V" ? Section::Values : Section::Names;
				continue;
			}
			if (line == "#E") {
				ended = true;
				break;
			}
			if (section == Section::Folders && line.starts_with('.'))
				nodes.try_emplace(std::string(line.substr(1)));
			else if (section == Section::Names) {
				// "/proc/123/comm:cron"
				if (auto colon = line.find("/comm:"); colon != std::string_view::npos)
					names[PidOfPath(line)] = FromUtf8(line.substr(colon + 6));
			}
			else if (section == Section::Values && line.starts_with('.')) {
				// "./system.slice/dbus-:1.2-x@0.service/cpu.stat:usage_usec 123": a folder's name may hold colons
				std::string_view file, value;
				size_t end = std::string_view::npos;
				for (auto f : files)
					for (auto at = line.find(f); at != std::string_view::npos; at = line.find(f, at + 1))
						if (at > 0 && line[at - 1] == '/' && at + f.size() < line.size() && line[at + f.size()] == ':') {
							if (at < end) {
								end = at;
								file = f;
								value = line.substr(at + f.size() + 1);
							}
							break;
						}
				if (file.empty())
					continue;
				auto it = nodes.find(std::string(line.substr(1, end - 2)));
				// a group made since the folders were listed
				if (it == nodes.end())
					continue;
				auto& g = it->second;
				auto f = Split(value);
				if (file == "cgroup.procs") {
					auto pid = (uint32_t)ToNumber(value);
					// 0: a process outside the distribution's PID namespace; the kernel may list one twice
					if (pid && pid != shell && std::ranges::find(g.Processes, pid, &WslCgroupProcess::Pid) == g.Processes.end())
						g.Processes.push_back({ pid });
				}
				else if (file == "cgroup.events") {
					if (value == "frozen 1")
						g.Frozen = true;
				}
				else if (file == "cgroup.type")
					g.Type = FromUtf8(value);
				else if (file == "cgroup.controllers")
					g.Controllers = FromUtf8(value);
				else if (file == "memory.current")
					g.Memory = ToNumber(value);
				else if (file == "memory.peak")
					g.PeakMemory = ToNumber(value);
				else if (file == "memory.max")
					g.MemoryLimit = limit(value);
				else if (file == "memory.swap.current")
					g.Swap = ToNumber(value);
				else if (file == "pids.current")
					g.Tasks = ToNumber(value);
				else if (file == "pids.max")
					g.TaskLimit = limit(value);
				else if (file == "cpu.weight")
					g.CpuWeight = (uint32_t)ToNumber(value);
				else if (file == "cpu.stat") {
					if (f.size() == 2 && f[0] == "usage_usec")
						g.CpuMicroseconds = ToNumber(f[1]);
				}
				else if (file == "cpu.max" && f.size() == 2) {
					// "50000 100000": microseconds in every period; "max 100000"
					if (auto quota = limit(f[0]); quota && ToNumber(f[1]))
						g.CpuLimit = double(*quota) / ToNumber(f[1]);
				}
			}
		}
		if (!ended || !nodes.contains(""))
			return false;

		// by path: a parent before its children
		std::vector<std::string> folders;
		for (auto& [folder, g] : nodes)
			folders.push_back(folder);
		std::ranges::sort(folders);
		std::unordered_map<std::string, int> index;
		for (auto& folder : folders) {
			auto& g = nodes[folder];
			if (!folder.empty()) {
				auto parent = index.find(folder.substr(0, folder.rfind('/')));
				// its parent went while the folders were listed
				if (parent == index.end())
					continue;
				g.Parent = parent->second;
			}
			g.Path = folder.empty() ? L"/" : FromUtf8(folder);
			std::erase_if(g.Processes, [&](auto& p) { return !names.contains(p.Pid); });
			for (auto& p : g.Processes)
				p.Name = names[p.Pid];
			std::ranges::sort(g.Processes, {}, &WslCgroupProcess::Pid);
			g.TotalProcesses = (uint32_t)g.Processes.size();
			index[folder] = (int)groups.size();
			groups.push_back(std::move(g));
		}
		// the children first
		for (size_t i = groups.size(); i-- > 1;)
			groups[groups[i].Parent].TotalProcesses += groups[i].TotalProcesses;
		return true;
	}

	WslNamespaceProcess const* WslPidNamespace::GetInit() const {
		auto it = std::ranges::find_if(Processes, [&](auto& p) { return p.Pids.size() == Level + 1 && p.Pids.back() == 1; });
		return it == Processes.end() ? nullptr : &*it;
	}

	bool WslDistros::GetPidNamespaces(std::wstring const& distro, std::vector<WslPidNamespace>& namespaces, std::wstring& error) {
		// one line without double quotes
		std::wstring script = L"echo '#S' $$; lsns -t pid -n -r -o NS,PNS 2>/dev/null; echo '#L'; ls -ln /proc/[0-9]*/ns/pid 2>/dev/null; "
			L"echo '#V'; grep -H -e ^Name: -e ^PPid: -e ^NSpid: /proc/[0-9]*/status 2>/dev/null; "
			L"echo '#C'; head -c 512 /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' '; echo; echo '#E'";
		std::string output;
		DWORD code = 0;
		if (!RunWsl(L"-d " + distro + L" -u root --exec /bin/sh -c \"" + script + L"\"", output, code, 30000)) {
			error = ::GetLastError() == ERROR_TIMEOUT ? L"wsl.exe didn't finish in time" : L"wsl.exe didn't run";
			return false;
		}
		if (ParsePidNamespaces(output, namespaces))
			return true;
		error = DecodeWslOutput(output);
		while (!error.empty() && (error.back() == L'\n' || error.back() == L'\r'))
			error.pop_back();
		if (error.empty())
			error = L"wsl.exe failed with exit code " + std::to_wstring(code);
		return false;
	}

	bool WslDistros::ParsePidNamespaces(std::string_view text, std::vector<WslPidNamespace>& namespaces) {
		namespaces.clear();
		struct Info {
			uint64_t Namespace{ 0 };
			uint32_t ParentPid{ 0 };
			WslNamespaceProcess Process;
		};
		std::unordered_map<uint32_t, Info> processes;
		std::unordered_map<uint64_t, uint64_t> parents;	// lsns's
		uint32_t shell = 0, cmdlinePid = 0;
		enum class Section { None, Parents, Links, Values, Cmdlines } section = Section::None;
		bool ended = false;
		std::string_view line;
		while (NextLine(text, line)) {
			if (line.starts_with("#S ") && section == Section::None) {
				shell = (uint32_t)ToNumber(line.substr(3));
				section = Section::Parents;
				continue;
			}
			if (line == "#L" || line == "#V" || line == "#C") {
				section = line == "#L" ? Section::Links : line == "#V" ? Section::Values : Section::Cmdlines;
				continue;
			}
			if (line == "#E") {
				ended = true;
				break;
			}
			switch (section) {
				case Section::Parents:
					// "4026532284 4026532409"; 0: none it can see
					if (auto f = Split(line); f.size() == 2)
						if (auto id = ToNumber(f[0]), parent = ToNumber(f[1]); id && parent)
							parents[id] = parent;
					break;
				case Section::Links:
					if (auto link = WslProtocol::ParseLinkLine(line); link && link->Name == "ns/pid")
						processes[link->Pid].Namespace = NamespaceId(link->Target);
					break;
				case Section::Values:
				{
					// "/proc/123/status:NSpid:\t123\t7\t1"
					auto colon = line.find("/status:");
					auto it = processes.find(PidOfPath(line));
					if (colon == std::string_view::npos || it == processes.end())
						break;
					auto value = line.substr(colon + 8);
					auto& info = it->second;
					if (value.starts_with("Name:\t"))
						info.Process.Name = FromUtf8(value.substr(6));
					else if (value.starts_with("PPid:\t"))
						info.ParentPid = (uint32_t)ToNumber(value.substr(6));
					else if (value.starts_with("NSpid:"))
						for (auto pid : Split(value.substr(6)))
							info.Process.Pids.push_back((uint32_t)ToNumber(pid));
					break;
				}
				case Section::Cmdlines:
					if (auto file = HeadFile(line); file.starts_with("/proc/"))
						cmdlinePid = PidOfPath(file);
					else if (auto it = processes.find(cmdlinePid); it != processes.end() && !line.empty()) {
						// an argument may have line breaks
						auto& command = it->second.Process.CommandLine;
						command += (command.empty() ? L"" : L" ") + FromUtf8(line);
					}
					break;
			}
		}
		auto init = processes.find(1);
		if (!ended || init == processes.end() || init->second.Namespace == 0)
			return false;
		auto root = init->second.Namespace;

		std::unordered_map<uint64_t, WslPidNamespace> nodes;
		for (auto& [pid, info] : processes) {
			// gone between the links and the values, or the script's own
			if (info.Namespace == 0 || info.Process.Pids.empty() || pid == shell || info.ParentPid == shell)
				continue;
			auto& command = info.Process.CommandLine;
			while (!command.empty() && command.back() == L' ')
				command.pop_back();
			auto& n = nodes[info.Namespace];
			n.Id = info.Namespace;
			n.Level = (uint32_t)info.Process.Pids.size() - 1;
			n.Processes.push_back(info.Process);
		}
		nodes[root].Id = root;
		nodes[root].Level = 0;

		// by level: a parent before its children
		for (auto& [id, n] : nodes) {
			std::ranges::sort(n.Processes, {}, [](auto& p) { return p.Pids[0]; });
			namespaces.push_back(std::move(n));
		}
		std::ranges::sort(namespaces, [](auto& a, auto& b) { return a.Level != b.Level ? a.Level < b.Level : a.Id < b.Id; });
		auto indexOf = [&](uint64_t id) {
			auto it = std::ranges::find(namespaces, id, &WslPidNamespace::Id);
			return it == namespaces.end() ? -1 : int(it - namespaces.begin());
		};
		for (auto& n : namespaces) {
			if (n.Id == root)
				continue;
			if (auto it = parents.find(n.Id); it != parents.end())
				if (auto index = indexOf(it->second); index >= 0 && namespaces[index].Level < n.Level) {
					n.Parent = index;
					continue;
				}
			// those at the level above
			std::vector<int> above;
			for (int i = 0; i < (int)namespaces.size(); i++)
				if (namespaces[i].Level + 1 == n.Level)
					above.push_back(i);
			n.Parent = above.empty() ? 0 : above[0];
			if (above.size() == 1)
				continue;
			n.ParentGuessed = true;
			// the first ancestor of its PID 1 (or of any of its processes) that's outside: whoever made it, unless that exited
			auto first = n.GetInit();
			auto pid = first ? first->Pids[0] : n.Processes[0].Pids[0];
			for (size_t steps = 0; steps < processes.size(); steps++) {
				auto it = processes.find(pid);
				if (it == processes.end())
					break;
				if (auto index = indexOf(it->second.Namespace); index >= 0 && namespaces[index].Level < n.Level) {
					if (namespaces[index].Level + 1 == n.Level)
						n.Parent = index;
					break;
				}
				pid = it->second.ParentPid;
			}
		}
		for (auto& n : namespaces)
			n.TotalProcesses = (uint32_t)n.Processes.size();
		// the children first
		for (size_t i = namespaces.size(); i-- > 1;)
			namespaces[namespaces[i].Parent].TotalProcesses += namespaces[i].TotalProcesses;
		return true;
	}

	bool WslDistros::ParseUnits(std::string_view text, std::vector<WslUnit>& units, bool& systemd) {
		units.clear();
		systemd = true;
		enum class Section { None, Show, Files } section = Section::None;
		bool ended = false;
		WslUnit unit;
		auto push = [&] {
			if (!unit.Name.empty())
				units.push_back(std::move(unit));
			unit = {};
		};
		// "[not set]", or UINT64_MAX when accounting is off
		auto counter = [](std::string_view v) -> uint64_t {
			if (v.empty() || v.front() < '0' || v.front() > '9')
				return 0;
			auto n = ToNumber(v);
			return n == UINT64_MAX ? 0 : n;
		};
		std::string_view line;
		while (NextLine(text, line)) {
			if (line == "#N") {
				systemd = false;
				return false;
			}
			if (line == "#S") {
				section = Section::Show;
				continue;
			}
			if (line == "#F") {
				push();
				section = Section::Files;
				continue;
			}
			if (line == "#E") {
				push();
				ended = true;
				break;
			}
			if (section == Section::Show) {
				if (line.empty()) {
					push();
					continue;
				}
				auto eq = line.find('=');
				if (eq == std::string_view::npos)
					continue;
				auto key = line.substr(0, eq);
				auto value = line.substr(eq + 1);
				if (key == "Id") {
					// the next unit's, should a blank line be missing
					if (!unit.Name.empty())
						push();
					unit.Name = FromUtf8(value);
				}
				else if (key == "Description")
					unit.Description = FromUtf8(value);
				else if (key == "LoadState")
					unit.Load = FromUtf8(value);
				else if (key == "ActiveState")
					unit.Active = FromUtf8(value);
				else if (key == "SubState")
					unit.Sub = FromUtf8(value);
				else if (key == "UnitFileState")
					unit.UnitFile = FromUtf8(value);
				else if (key == "FragmentPath")
					unit.Path = FromUtf8(value);
				else if (key == "ExecMainStartTimestamp")
					unit.Started = FromUtf8(value);
				else if (key == "MainPID")
					unit.MainPid = (uint32_t)counter(value);
				else if (key == "MemoryCurrent")
					unit.Memory = counter(value);
				else if (key == "TasksCurrent")
					unit.Tasks = (uint32_t)counter(value);
			}
			else if (section == Section::Files) {
				// "ssh.service    disabled    disabled": an installed unit; the loaded ones are known already
				auto space = line.find_first_of(" \t");
				if (space == std::string_view::npos)
					continue;
				auto name = line.substr(0, space);
				auto rest = line.substr(space);
				auto start = rest.find_first_not_of(" \t");
				if (start == std::string_view::npos)
					continue;
				rest = rest.substr(start);
				auto state = rest.substr(0, rest.find_first_of(" \t"));
				// a template ("getty@.service") isn't a unit until instantiated, and an alias is another name for one
				if (name.find("@.") != std::string_view::npos || state == "alias")
					continue;
				auto wname = FromUtf8(name);
				if (std::ranges::any_of(units, [&](auto& u) { return u.Name == wname; }))
					continue;
				WslUnit file;
				file.Name = std::move(wname);
				file.UnitFile = FromUtf8(state);
				file.Active = L"inactive";
				file.Sub = L"dead";
				units.push_back(std::move(file));
			}
		}
		if (!ended)
			return false;
		std::ranges::sort(units, [](auto& a, auto& b) { return ::_wcsicmp(a.Name.c_str(), b.Name.c_str()) < 0; });
		return true;
	}

	bool WslDistros::IsValidUnitName(std::wstring_view name) {
		constexpr std::wstring_view suffix = L".service";
		if (name.size() <= suffix.size() || !name.ends_with(suffix) || name.front() == L'-')
			return false;
		return std::ranges::all_of(name, [](wchar_t c) {
			return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || std::wstring_view(L":-_.@\\").find(c) != std::wstring_view::npos;
			});
	}

	bool WslDistros::ControlUnit(std::wstring const& distro, std::wstring const& unit, WslUnitAction action, std::wstring& error) {
		if (!IsValidUnitName(unit)) {
			error = L"Not a service unit's name: " + unit;
			return false;
		}
		PCWSTR verb = action == WslUnitAction::Start ? L"start" : action == WslUnitAction::Stop ? L"stop" : L"restart";
		// a unit may take a while to start or stop (systemd's own limit is 90 seconds)
		return RunWslCommand(L"-d " + distro + L" -u root --exec systemctl --no-ask-password " + verb + L" -- " + unit, L"systemctl", error, 120000);
	}

	std::optional<std::wstring> WslDistros::ReadWslConfig() {
		WCHAR profile[MAX_PATH];
		if (!::GetEnvironmentVariable(L"USERPROFILE", profile, _countof(profile)))
			return {};
		wil::unique_hfile file(::CreateFile((std::wstring(profile) + L"\\.wslconfig").c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
			nullptr, OPEN_EXISTING, 0, nullptr));
		if (!file)
			return {};
		std::string text;
		char buffer[4096];
		DWORD bytes;
		while (::ReadFile(file.get(), buffer, sizeof(buffer), &bytes, nullptr) && bytes > 0 && text.size() < 1 << 20)
			text.append(buffer, bytes);
		if (text.starts_with("\xEF\xBB\xBF"))
			text.erase(0, 3);
		return FromUtf8(text);
	}

	bool WslDistros::Signal(std::wstring const& distro, uint32_t pid, PCWSTR signal, std::wstring& error) {
		return RunAsRoot(distro, L"kill -s " + std::wstring(signal) + L" " + std::to_wstring(pid), L"kill", error);
	}

	std::wstring WslDetails::GetStatus(std::wstring_view name) const {
		auto it = std::ranges::find(Status, name, [](auto& field) -> std::wstring const& { return field.first; });
		return it == Status.end() ? std::wstring() : it->second;
	}

	std::optional<WslLimit> WslProtocol::ParseLimitLine(std::string_view line, std::string_view header) {
		auto soft = header.find("Soft Limit"), hard = header.find("Hard Limit"), units = header.find("Units");
		if (soft == std::string_view::npos || hard == std::string_view::npos || units == std::string_view::npos
			|| !(soft < hard && hard < units) || line.size() <= soft)
			return {};
		auto cell = [&](size_t from, size_t to) {
			auto text = from < line.size() ? line.substr(from, to == std::string_view::npos ? to : to - from) : std::string_view();
			while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
				text.remove_suffix(1);
			while (!text.empty() && text.front() == ' ')
				text.remove_prefix(1);
			return FromUtf8(text);
		};
		WslLimit limit{ cell(0, soft), cell(soft, hard), cell(hard, units), cell(units, std::string_view::npos) };
		if (limit.Name.empty() || limit.Soft.empty())
			return {};
		return limit;
	}

	std::optional<uint64_t> WslProtocol::ParseMask(std::wstring_view text) {
		if (text.empty() || text.size() > 16)
			return {};
		uint64_t value = 0;
		for (auto ch : text) {
			int digit = ch >= L'0' && ch <= L'9' ? ch - L'0' : ch >= L'a' && ch <= L'f' ? ch - L'a' + 10 : ch >= L'A' && ch <= L'F' ? ch - L'A' + 10 : -1;
			if (digit < 0)
				return {};
			value = value << 4 | (uint64_t)digit;
		}
		return value;
	}

	std::vector<std::wstring> WslProtocol::CapabilityNames(uint64_t mask) {
		// linux/capability.h, by bit
		static PCWSTR const names[] = {
			L"CHOWN", L"DAC_OVERRIDE", L"DAC_READ_SEARCH", L"FOWNER", L"FSETID", L"KILL", L"SETGID", L"SETUID",
			L"SETPCAP", L"LINUX_IMMUTABLE", L"NET_BIND_SERVICE", L"NET_BROADCAST", L"NET_ADMIN", L"NET_RAW", L"IPC_LOCK", L"IPC_OWNER",
			L"SYS_MODULE", L"SYS_RAWIO", L"SYS_CHROOT", L"SYS_PTRACE", L"SYS_PACCT", L"SYS_ADMIN", L"SYS_BOOT", L"SYS_NICE",
			L"SYS_RESOURCE", L"SYS_TIME", L"SYS_TTY_CONFIG", L"MKNOD", L"LEASE", L"AUDIT_WRITE", L"AUDIT_CONTROL", L"SETFCAP",
			L"MAC_OVERRIDE", L"MAC_ADMIN", L"SYSLOG", L"WAKE_ALARM", L"BLOCK_SUSPEND", L"AUDIT_READ", L"PERFMON", L"BPF",
			L"CHECKPOINT_RESTORE",
		};
		std::vector<std::wstring> result;
		for (int bit = 0; bit < 64; bit++)
			if (mask & (1ull << bit))
				result.push_back(L"CAP_" + (bit < _countof(names) ? std::wstring(names[bit]) : std::to_wstring(bit)));
		return result;
	}

	std::vector<std::wstring> WslProtocol::SignalNames(uint64_t mask) {
		// x64's and ARM64's numbers, 1 to 31; 32 and 33 are glibc's own; SIGRTMIN is 34 to glibc
		static PCWSTR const names[] = {
			L"HUP", L"INT", L"QUIT", L"ILL", L"TRAP", L"ABRT", L"BUS", L"FPE", L"KILL", L"USR1", L"SEGV", L"USR2", L"PIPE", L"ALRM",
			L"TERM", L"STKFLT", L"CHLD", L"CONT", L"STOP", L"TSTP", L"TTIN", L"TTOU", L"URG", L"XCPU", L"XFSZ", L"VTALRM", L"PROF",
			L"WINCH", L"IO", L"PWR", L"SYS",
		};
		std::vector<std::wstring> result;
		for (int bit = 0; bit < 64; bit++) {
			if (!(mask & (1ull << bit)))
				continue;
			int signal = bit + 1;
			result.push_back(signal <= _countof(names) ? std::wstring(names[signal - 1])
				: signal >= 34 ? L"RTMIN+" + std::to_wstring(signal - 34) : L"SIG" + std::to_wstring(signal));
		}
		return result;
	}

	std::span<WslSignal const> WslDistros::Signals() {
		static const WslSignal signals[] = {
			{ L"HUP", 1, L"Hangup" },
			{ L"INT", 2, L"Interrupt" },
			{ L"QUIT", 3, L"Quit" },
			{ L"ABRT", 6, L"Abort" },
			{ L"KILL", 9, L"Kill" },
			{ L"USR1", 10, L"User defined 1" },
			{ L"USR2", 12, L"User defined 2" },
			{ L"ALRM", 14, L"Alarm" },
			{ L"TERM", 15, L"Terminate" },
			{ L"CONT", 18, L"Continue" },
			{ L"STOP", 19, L"Stop" },
			{ L"TSTP", 20, L"Terminal stop" },
			{ L"WINCH", 28, L"Window size changed" },
		};
		return signals;
	}

	bool WslDistros::Renice(std::wstring const& distro, uint32_t pid, int nice, std::wstring& error) {
		if (nice < MinNice || nice > MaxNice) {
			error = L"The nice value must be from -20 to 19";
			return false;
		}
		return RunAsRoot(distro, L"renice -n " + std::to_wstring(nice) + L" -p " + std::to_wstring(pid), L"renice", error);
	}

	WslProcessMonitor::~WslProcessMonitor() {
		Stop();
	}

	bool WslProcessMonitor::Start(std::wstring const& distro, bool asRoot) {
		// wsl.exe parses its own command line: a quoted name keeps its quotes (and names have no spaces)
		Stop();
		m_Distro = distro;
		SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
		wil::unique_handle inRead, inWrite, outRead, outWrite;
		if (!::CreatePipe(inRead.addressof(), inWrite.addressof(), &sa, 0) || !::CreatePipe(outRead.addressof(), outWrite.addressof(), &sa, 0))
			return false;
		// the ends kept here aren't inherited
		::SetHandleInformation(inWrite.get(), HANDLE_FLAG_INHERIT, 0);
		::SetHandleInformation(outRead.get(), HANDLE_FLAG_INHERIT, 0);
		std::wstring cmd = L"wsl.exe -d " + distro + (asRoot ? L" -u root" : L"") + L" --exec /bin/sh -c \"" + WslProtocol::Script() + L"\"";
		PROCESS_INFORMATION pi{};
		if (!StartWsl(cmd, inRead.get(), outWrite.get(), nullptr, pi))
			return false;
		m_Process.reset(pi.hProcess);
		::CloseHandle(pi.hThread);
		m_Input = std::move(inWrite);
		m_Output = std::move(outRead);
		m_Thread.reset(::CreateThread(nullptr, 0, ReaderThread, this, 0, nullptr));
		if (!m_Thread) {
			auto error = ::GetLastError();
			Stop();
			::SetLastError(error);
			return false;
		}
		return true;
	}

	void WslProcessMonitor::Stop() {
		// the helper's read ends: it exits, wsl.exe with it, and the reader sees the end of its output
		m_Input.reset();
		if (m_Process && ::WaitForSingleObject(m_Process.get(), 3000) != WAIT_OBJECT_0)
			::TerminateProcess(m_Process.get(), 1);
		if (m_Thread) {
			if (::WaitForSingleObject(m_Thread.get(), 3000) != WAIT_OBJECT_0) {
				// a read that doesn't return: its pipe goes, which ends it
				::CancelSynchronousIo(m_Thread.get());
				::WaitForSingleObject(m_Thread.get(), 1000);
			}
			m_Thread.reset();
		}
		m_Output.reset();
		m_Process.reset();
		auto lock = m_Lock.lock_exclusive();
		m_System.reset();
		m_Frame.reset();
	}

	bool WslProcessMonitor::IsRunning() const {
		return m_Process && ::WaitForSingleObject(m_Process.get(), 0) == WAIT_TIMEOUT;
	}

	std::optional<WslSystem> WslProcessMonitor::GetSystem() const {
		auto lock = m_Lock.lock_shared();
		return m_System;
	}

	void WslProcessMonitor::Request(bool threads, uint32_t pid, WslDetailKind kinds, bool rollup) {
		if (!m_Input)
			return;
		auto line = WslProtocol::RequestLine(threads, pid, kinds, rollup);
		DWORD written;
		if (!::WriteFile(m_Input.get(), line.data(), (DWORD)line.size(), &written, nullptr))
			m_Input.reset();
	}

	std::optional<WslFrame> WslProcessMonitor::TakeFrame() {
		auto lock = m_Lock.lock_exclusive();
		auto frame = std::move(m_Frame);
		m_Frame.reset();
		return frame;
	}

	DWORD WINAPI WslProcessMonitor::ReaderThread(void* param) {
		static_cast<WslProcessMonitor*>(param)->Read();
		return 0;
	}

	void WslProcessMonitor::Read() {
		std::string buffer;
		std::optional<WslSystem> system;
		char chunk[16384];
		DWORD bytes;
		while (::ReadFile(m_Output.get(), chunk, sizeof(chunk), &bytes, nullptr) && bytes > 0) {
			buffer.append(chunk, bytes);
			for (;;) {
				if (!system) {
					auto end = buffer.find("\n#R\n");
					if (end == std::string::npos)
						break;
					WslSystem s;
					if (WslProtocol::ParseHeader(std::string_view(buffer).substr(0, end + 4), s)) {
						system = s;
						auto lock = m_Lock.lock_exclusive();
						m_System = s;
					}
					buffer.erase(0, end + 4);
					continue;
				}
				auto end = buffer.find("\n#E\n");
				if (end == std::string::npos)
					break;
				auto frame = WslProtocol::ParseFrame(std::string_view(buffer).substr(0, end + 4), *system);
				buffer.erase(0, end + 4);
				if (frame) {
					frame->ReadTime = Now();
					auto lock = m_Lock.lock_exclusive();
					m_Frame = std::move(frame);
				}
			}
		}
	}
}
