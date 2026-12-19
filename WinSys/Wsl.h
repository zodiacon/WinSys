#pragma once

#include <vector>
#include <string>
#include <string_view>
#include <optional>
#include <span>
#include <unordered_map>
#include <wil/resource.h>

namespace WinSys {
	// an installed WSL distribution (HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss)
	struct WslDistro {
		std::wstring Name;
		std::wstring BasePath;
		uint32_t Version{ 2 };	// 1: WSL 1 (its processes are Windows pico processes), 2: in the WSL 2 VM
		bool Default{ false };
		// the rest of its registry entry: its key's name (a GUID), the user wsl.exe runs as, WSL's flags (interop 1,
		// Windows' PATH appended 2, drives mounted 4, WSL 2 8), its disk image's file name in BasePath (WSL 2), and
		// what the installer says it is
		std::wstring Id;
		uint32_t DefaultUid{ 0 };
		uint32_t Flags{ 0 };
		std::wstring VhdFileName;
		std::wstring Flavor, OsVersion;

		// BasePath\VhdFileName without "\\?\"; empty for WSL 1 or without the value
		[[nodiscard]] std::wstring DiskImagePath() const;
	};

	// a Windows process of WSL's (wsl.exe, wslhost.exe, wslrelay.exe, wslservice.exe, vmmemWSL) and the distribution it's
	// for, when its command line says: wsl.exe's -d or --distribution (a name) or --distribution-id, wslhost.exe's
	// --distro-id (the registry key's name, WslDistro::Id); neither for the VM's processes and wsl.exe's other commands
	// (--list, --shutdown...), nor for wsl.exe without one (the default distribution's, if it runs one)
	struct WslWindowsProcess {
		std::wstring DistroName;
		std::wstring DistroId;	// "{fa9a7c96-...}"
		bool IsVm{ false };		// vmmemWSL: the WSL 2 VM's memory and processors

		// nothing if it isn't one of WSL's
		[[nodiscard]] static std::optional<WslWindowsProcess> Parse(std::wstring_view imageName, std::wstring_view commandLine);
		// the distribution among these that it's for, or null
		[[nodiscard]] WslDistro const* Find(std::vector<WslDistro> const& distros) const;
	};

	// a netsh interface portproxy rule (HKLM\SYSTEM\CurrentControlSet\Services\PortProxy): Windows listens on one
	// address and port and connects to another, as a WSL 2 distribution's address in NAT mode
	struct WslPortProxy {
		std::wstring ListenAddress, ConnectAddress;	// as netsh stores them: an address, a name or "*"
		uint32_t ListenPort{ 0 }, ConnectPort{ 0 };
		bool ListenV6{ false }, ConnectV6{ false };	// the key: v4tov4, v4tov6, v6tov4, v6tov6
	};

	// a systemd service unit in a running distribution (WslDistros::GetUnits)
	struct WslUnit {
		std::wstring Name;			// "cron.service"
		std::wstring Description;
		std::wstring Load;			// LoadState: loaded, not-found, masked...; empty: installed but not loaded
		std::wstring Active;		// ActiveState: active, inactive, failed, activating, deactivating...
		std::wstring Sub;			// SubState: running, exited, dead, failed...
		std::wstring UnitFile;		// UnitFileState: enabled, disabled, static, masked, generated...
		std::wstring Path;			// FragmentPath: the unit file
		std::wstring Started;		// ExecMainStartTimestamp as systemd writes it (the distribution's time and zone)
		uint32_t MainPid{ 0 };
		uint64_t Memory{ 0 };		// MemoryCurrent, in bytes; 0: not known
		uint32_t Tasks{ 0 };		// TasksCurrent; 0: not known
	};

	enum class WslUnitAction {
		Start, Stop, Restart,
	};

	struct WslCgroupProcess {
		uint32_t Pid{ 0 };
		std::wstring Name;			// comm
	};

	// a control group of a distribution's cgroup v2 hierarchy (WslDistros::GetCgroups); the kernel's numbers cover the
	// groups below it too, and are 0 where its controller isn't enabled
	struct WslCgroupNode {
		std::wstring Path;			// "/system.slice/cron.service"; the root's "/"
		int Parent{ -1 };			// its parent's index; -1: the root
		std::vector<WslCgroupProcess> Processes;	// its own, by PID
		uint32_t TotalProcesses{ 0 };	// with those of the groups below it
		uint64_t Tasks{ 0 };		// pids.current: processes and threads
		uint64_t Memory{ 0 }, PeakMemory{ 0 }, Swap{ 0 };	// bytes
		uint64_t CpuMicroseconds{ 0 };	// cpu.stat's usage_usec
		uint32_t CpuWeight{ 0 };	// its share among its siblings (100: the default)
		// its own limits (a group above may have a lower one); nothing for "max"
		std::optional<uint64_t> MemoryLimit, TaskLimit;
		std::optional<double> CpuLimit;	// cpu.max, in processors: 0.5 is 50 ms in every 100
		std::wstring Controllers;	// "cpu memory pids"
		std::wstring Type;			// "domain", "threaded"...; empty for the hierarchy's real root
		bool Frozen{ false };
	};

	// a process of a PID namespace (WslPidNamespace)
	struct WslNamespaceProcess {
		std::vector<uint32_t> Pids;	// its PID in every namespace it's visible in: the distribution's first, its own last
		std::wstring Name, CommandLine;	// comm; the command line's start, empty for a kernel thread
	};

	// a PID namespace of a distribution (WslDistros::GetPidNamespaces)
	struct WslPidNamespace {
		uint64_t Id{ 0 };			// its inode, as in "pid:[4026532235]"
		int Parent{ -1 };			// its parent's index; -1: the distribution's own, the root
		// the parent is the likely one: lsns couldn't tell it, and more than one namespace was at the level above
		bool ParentGuessed{ false };
		uint32_t Level{ 0 };		// 0: the distribution's own
		std::vector<WslNamespaceProcess> Processes;	// its own, by PID
		uint32_t TotalProcesses{ 0 };	// with those of the namespaces below it
		// its PID 1, which takes the whole namespace along when it ends; nullptr if it was gone when read
		[[nodiscard]] WslNamespaceProcess const* GetInit() const;
	};

	// a process's open file or mapped file that matched a search (WslDistros::FindFiles)
	struct WslFoundFile {
		uint32_t Pid{ 0 };
		std::wstring ProcessName;	// comm
		bool Mapped{ false };		// a file in its maps (a module, a mapped data file); else a descriptor
		uint32_t Fd{ 0 };			// a descriptor's
		std::wstring Path;			// the descriptor's target ("socket:[123]", "/dev/pts/1"...) or the mapped file's path
	};

	// a running distribution's details, from inside it (WslDistros::GetDetails)
	struct WslDistroDetails {
		std::wstring Kernel;				// /proc/sys/kernel/osrelease
		std::wstring PrettyName, VersionId;	// /etc/os-release's PRETTY_NAME and VERSION_ID, unquoted
		std::wstring Init;					// PID 1's name: systemd, or WSL's init
		std::vector<std::pair<std::wstring, std::wstring>> WslConf;	// /etc/wsl.conf (ParseConfig); empty without one
		bool HasWslConf{ false };
		uint64_t DiskTotal{ 0 }, DiskUsed{ 0 }, DiskAvailable{ 0 };	// the root file system's, in bytes (df)
		uint32_t Processors{ 0 };
		uint64_t MemoryTotal{ 0 };			// bytes
		std::wstring DefaultUser;			// DefaultUid's name in /etc/passwd
	};

	// a Linux process of a distribution, from its /proc
	struct WslProcess {
		uint32_t Pid{ 0 }, ParentPid{ 0 };
		std::wstring Name;		// comm: at most 15 characters, as the kernel keeps it
		wchar_t State{ L'?' };	// R, S, D, Z, T, t, X, I...
		uint32_t Uid{ UINT32_MAX };	// the real user ID; UINT32_MAX if not read
		std::wstring User;		// from the distribution's /etc/passwd; the ID as text if not there
		uint64_t UserTicks{ 0 }, SystemTicks{ 0 };	// clock ticks (WslSystem::ClockTicks a second)
		uint32_t Threads{ 0 };
		uint64_t StartTicks{ 0 };	// clock ticks after the (VM's) boot
		uint64_t VirtualBytes{ 0 }, ResidentBytes{ 0 };
		std::wstring CommandLine;	// its arguments separated by spaces (the first 512 bytes); empty for a zombie
		int32_t Priority{ 0 }, Nice{ 0 };	// the kernel's priority (20 for nice 0; negative for real time), nice -20 to 19
		uint32_t Processor{ 0 };	// the processor it last ran on
		uint32_t Policy{ 0 };	// the scheduling policy (SCHED_OTHER 0, FIFO 1, RR 2, BATCH 3, IDLE 5, DEADLINE 6)
		uint32_t ProcessGroup{ 0 }, Session{ 0 };
		uint32_t Terminal{ 0 };	// its controlling terminal's device number (tty_nr; 0: none): WslProtocol::TerminalName
		// the resident set's parts, from /proc/<pid>/status (a kernel thread has none: HasMemory false): anonymous (its
		// private memory), file-backed and shared memory; and swapped out
		bool HasMemory{ false };
		uint64_t RssAnon{ 0 }, RssFile{ 0 }, RssShmem{ 0 }, Swap{ 0 };
		// from /proc/<pid>/smaps_rollup, in a frame that asked for it (WslFrame::HasRollup; a kernel thread, or another
		// user's process when the helper isn't root, has none: HasRollup false): the proportional set size (each page
		// shared by n processes counted 1/n: the distribution's processes add up to its memory), the unique set size
		// (Private_Clean and Private_Dirty: what its exit would free), the dirty pages (Private_Dirty and Shared_Dirty:
		// what's written to, so can't be dropped and read again) and the swapped out pages' proportional size
		bool HasRollup{ false };
		uint64_t Pss{ 0 }, Uss{ 0 }, Dirty{ 0 }, SwapPss{ 0 };
		// the links of /proc/<pid>: exe (" (deleted)" kept), cwd; empty when not read (a kernel thread, not allowed)
		std::wstring Executable, WorkingDirectory;
		uint64_t PidNamespace{ 0 };	// ns/pid's inode: a container's processes have their own
		std::wstring Cgroup;	// its cgroup v2 path ("/user.slice/user-1000.slice/session-c1.scope"); empty without v2

		// WSL's own: its init and what it starts (the distribution's init, plan9, SessionLeader, Relay) are /init
		[[nodiscard]] bool IsWslInit() const {
			return Executable == L"/init";
		}

		// the process's start as a Windows FILETIME, from the frame's uptime and the time it was read
		[[nodiscard]] int64_t StartTime(double uptimeSeconds, int64_t readTime, uint32_t clockTicks) const;
	};

	// a thread of a Linux process, from /proc/<pid>/task/<tid>/stat (the main thread's ID is the process's)
	struct WslThread {
		uint32_t Tid{ 0 }, Pid{ 0 };
		std::wstring Name;		// its comm (the process's unless the thread named itself)
		wchar_t State{ L'?' };
		uint64_t UserTicks{ 0 }, SystemTicks{ 0 };
		uint64_t StartTicks{ 0 };
		// in WslDetails::Threads only (a frame's threads leave them as they are)
		int32_t Priority{ 0 }, Nice{ 0 };
		uint32_t Processor{ 0 }, Policy{ 0 };
		std::wstring WaitChannel;	// the kernel function it waits in (root only: empty for others, and while it runs)
	};

	// a mapping of a process's address space, a line of /proc/<pid>/maps
	struct WslMapping {
		uint64_t Start{ 0 }, End{ 0 };
		std::wstring Protection;	// "r-xp": read, write, execute, p(rivate) or s(hared)
		uint64_t Offset{ 0 };		// in the file
		uint64_t Inode{ 0 };		// 0: not a file's
		std::wstring Device;		// "08:30"
		std::wstring Path;			// a file's, "[heap]", "[stack]", "[vdso]"..., or empty (anonymous); " (deleted)" cut
		bool Deleted{ false };		// the file was deleted (or replaced) since it was mapped
	};

	// a file mapped in a process (its mappings, from /proc/<pid>/maps, together): an executable, a shared library, a
	// locale or font file
	struct WslModule {
		std::wstring Path;
		uint64_t Base{ 0 }, End{ 0 };	// the lowest mapping's start and the highest's end
		uint64_t MappedBytes{ 0 };		// its mappings' sizes added up (less than End - Base: gaps, other mappings)
		uint32_t Mappings{ 0 };
		uint64_t Inode{ 0 };
		bool Executable{ false };		// a mapping has execute access: code, not data
		bool Deleted{ false };
	};

	enum class WslSocketKind {
		Other,		// a socket in none of the tables read (packet, raw, vsock...): only its inode
		Tcp, Udp, Unix, Netlink,
	};

	// a socket of a process: its row in its network namespace's /proc/net table, found by the inode of one of its
	// descriptors (socket:[inode])
	struct WslSocket {
		WslSocketKind Kind{ WslSocketKind::Other };
		bool IPv6{ false };
		// IP addresses ("127.0.0.1", "::", "::ffff:10.0.0.1"); a Unix socket's path in LocalAddress (empty: unnamed;
		// "@name": abstract); a netlink socket's protocol name
		std::wstring LocalAddress, RemoteAddress;
		uint32_t LocalPort{ 0 }, RemotePort{ 0 };	// a netlink socket's port ID in LocalPort
		uint8_t State{ 0 };	// TCP's (WslProtocol::SocketStateName); UDP: 7 unconnected, 1 connected; Unix: 1 to 4
		uint32_t SendQueue{ 0 }, ReceiveQueue{ 0 };
		uint32_t Uid{ UINT32_MAX };		// TCP's and UDP's owner
		uint64_t Inode{ 0 };
		uint32_t UnixType{ 0 };		// 1 stream, 2 datagram, 5 sequenced packets
		bool Listening{ false };	// TCP's LISTEN; a Unix socket accepting connections
		uint32_t NetlinkProtocol{ 0 };
	};

	// a TCP or UDP socket seen from a distribution, and a process of it holding the socket (WslDistros::GetPorts)
	struct WslPort {
		WslSocket Socket;
		uint32_t Pid{ 0 };			// 0: no process of this distribution holds it (another's, WSL's own, or closing)
		std::wstring ProcessName;	// comm
	};

	// a memory region of a process, from /proc/<pid>/smaps: its mapping, and how much of it is in memory, in bytes
	struct WslRegion {
		WslMapping Mapping;
		uint64_t Rss{ 0 }, Pss{ 0 };	// resident; its proportional share (a shared page divided among its sharers)
		uint64_t SharedClean{ 0 }, SharedDirty{ 0 }, PrivateClean{ 0 }, PrivateDirty{ 0 };
		uint64_t Anonymous{ 0 }, Swap{ 0 }, Locked{ 0 };
		std::wstring Flags;	// VmFlags: two letters each ("rd ex mr mw me sd")

		[[nodiscard]] uint64_t Private() const {
			return PrivateClean + PrivateDirty;
		}
		[[nodiscard]] uint64_t Shared() const {
			return SharedClean + SharedDirty;
		}
	};

	enum class WslFileType { File, Device, Socket, Pipe, AnonInode, Other };

	// an open file descriptor of a process, from ls -l /proc/<pid>/fd and its /proc/<pid>/fdinfo
	struct WslFileDescriptor {
		uint32_t Fd{ 0 };
		std::wstring Target;		// the link's: a path, "socket:[12345]", "pipe:[678]", "anon_inode:[eventfd]"...
		WslFileType Type{ WslFileType::Other };
		uint64_t Inode{ 0 };		// a socket's or a pipe's (in its brackets)
		bool HasInfo{ false };		// its fdinfo was read (Position and Flags)
		uint64_t Position{ 0 };
		uint32_t Flags{ 0 };		// O_* (octal in fdinfo): the access mode in the low bits
	};

	// what a details request asks for (WslProcessMonitor::Request)
	enum class WslDetailKind : uint32_t {
		None = 0,
		Maps = 1,		// /proc/<pid>/maps: WslDetails::Mappings, and Modules()
		Files = 2,		// the file descriptors
		Threads = 4,	// the threads, with their priority, processor and wait channel
		Environment = 8,	// /proc/<pid>/environ
		Memory = 16,	// /proc/<pid>/smaps: WslDetails::Regions
		Network = 32,	// its sockets: WslDetails::Sockets
		Status = 64,	// /proc/<pid>/status and limits: WslDetails::Status and Limits
		Namespaces = 128,	// /proc/<pid>/cgroup and ns: WslDetails::Cgroups and Namespaces
	};
	DEFINE_ENUM_FLAG_OPERATORS(WslDetailKind);

	// a part of WslDetails: read, not allowed (another user's process when the helper isn't root), or the process exited
	enum class WslAccess { Ok, Denied, Gone };

	// a resource limit of /proc/<pid>/limits, its values as the kernel writes them ("unlimited", or a number)
	struct WslLimit {
		std::wstring Name, Soft, Hard, Units;	// Units empty when the kernel gives none
	};

	// a namespace a process is in, from its /proc/<pid>/ns links
	struct WslNamespace {
		std::wstring Type;			// as the kernel has it: "cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"
		uint64_t Id{ 0 };			// its inode: processes in the same namespace have the same; 0 if it can't be read
		uint64_t ChildrenId{ 0 };	// the one its new children will be in (pid and time only; 0 for others)
		uint64_t InitId{ 0 };		// the distribution's PID 1's; 0 if it can't be read, and for PID 1 itself
	};

	// a process's control group, a line of /proc/<pid>/cgroup
	struct WslCgroup {
		std::wstring Controllers;	// a v1 hierarchy's ("cpu,cpuacct", "name=systemd"); empty for v2's single one
		std::wstring Path;
	};

	// one process's details, answered with the frame that asked for them
	struct WslDetails {
		uint32_t Pid{ 0 };
		WslDetailKind Kinds{ WslDetailKind::None };	// the parts answered
		WslAccess MapsAccess{ WslAccess::Ok }, FilesAccess{ WslAccess::Ok }, ThreadsAccess{ WslAccess::Ok };
		WslAccess EnvironmentAccess{ WslAccess::Ok }, MemoryAccess{ WslAccess::Ok };
		std::vector<WslMapping> Mappings;
		std::vector<WslFileDescriptor> Files;	// by descriptor
		std::vector<WslThread> Threads;			// by TID
		// its variables, as name and value, in the order the process has them (a value with a line break keeps it)
		std::vector<std::pair<std::wstring, std::wstring>> Environment;
		std::vector<WslRegion> Regions;			// by address
		WslAccess NetworkAccess{ WslAccess::Ok };
		std::vector<WslSocket> Sockets;			// in its descriptors' order, each once
		WslAccess StatusAccess{ WslAccess::Ok };
		// /proc/<pid>/status's fields, as name and value (the value's leading tabs and spaces gone), in its order
		std::vector<std::pair<std::wstring, std::wstring>> Status;
		std::vector<WslLimit> Limits;			// /proc/<pid>/limits, in its order
		WslAccess NamespacesAccess{ WslAccess::Ok };	// the namespaces' (the control groups are anyone's to read)
		std::vector<WslNamespace> Namespaces;	// by type
		std::vector<WslCgroup> Cgroups;			// in the kernel's order

		// a status field's value; empty if it has none
		[[nodiscard]] std::wstring GetStatus(std::wstring_view name) const;

		// the mapped files (the mappings with an inode, by path), by base address
		[[nodiscard]] std::vector<WslModule> GetModules() const;
	};

	// what the helper says once, when it starts
	struct WslSystem {
		uint32_t ClockTicks{ 100 }, Processors{ 1 }, PageSize{ 4096 };
		uint32_t HelperPid{ 0 };	// the helper's shell, left out of the frames with its children and its WSL session
		std::unordered_map<uint32_t, std::wstring> Users;	// /etc/passwd: user ID to name
	};

	// a snapshot of a distribution's processes
	struct WslFrame {
		double UptimeSeconds{ 0 };
		uint64_t CpuTotalTicks{ 0 }, CpuIdleTicks{ 0 };	// /proc/stat's cpu line: all processors, idle and iowait for idle
		uint64_t MemTotal{ 0 }, MemAvailable{ 0 };	// bytes (the VM's, shared by its distributions)
		int64_t ReadTime{ 0 };	// FILETIME, when the frame arrived
		std::vector<WslProcess> Processes;
		// the processes' threads, when the request asked for them (HasThreads)
		bool HasThreads{ false };
		std::vector<WslThread> Threads;
		// the processes' smaps_rollup were read (the request asked for them): WslProcess::HasRollup
		bool HasRollup{ false };
		// a process's details, when the request asked for them
		std::optional<WslDetails> Details;
	};

	//
	// The helper's protocol, apart from the process for the tests: a shell loop in the distribution that prints its
	// system's constants and users once ("#K <clock ticks> <processors> <page size> <its PID>", "#P" and /etc/passwd,
	// "#R"), then a frame for every line it reads ("#F" uptime, /proc/stat's cpu line, MemTotal and MemAvailable; "#S"
	// every /proc/<pid>/stat; "#U" every Uid, RssAnon, RssFile, RssShmem and VmSwap line of /proc/<pid>/status, by grep -H;
	// "#L" ls -ln of every exe, cwd and ns/pid link; "#O" every cgroup's v2 line by grep -H; "#C" every cmdline by head -c 512,
	// with head's "==> file <==" headers and the NULs made spaces; for a request line with "t", "#T" and every
	// /proc/<pid>/task/<tid>/stat by head -n 1, with its headers; with "r", "#Y" and every smaps_rollup's Pss,
	// Private_Clean, Private_Dirty, Shared_Dirty and SwapPss lines by grep -H; for a request line naming a process's details, "#M <pid>"
	// and its maps, "#D <pid>", ls -l of its fd folder, "#I" and the first two lines of every fdinfo by head, "#H <pid>"
	// and head -n 1 of every task's stat and wchan, with the headers, "#V <pid>" and its environ's variables, a line each
	// after a '=' (by sed, so none is taken for a mark; "=#A" when not allowed), "#Q <pid>" and its smaps, a part that
	// "#N <pid>" and its descriptors' "socket:[inode]" by grep -o, then grep -H of its network namespace's tcp, tcp6,
	// udp, udp6, unix and netlink tables, "#J <pid>" and its status's lines after a '=' and its limits' after a '~' (by
	// sed), "#X <pid>" and its cgroup's lines after a '=' and ls -ln of its ns links and PID 1's, a part that can't be
	// read ending in "#A" (not allowed) or "#G" (gone); "#E").
	// A request line is "<t and r, or -> <m, f, h, e, s, n, u and c, or -> <pid>". It ends when its input closes.
	//
	struct WslProtocol final {
		// the script for /bin/sh -c: one line without double quotes, so it goes through wsl.exe's command line as one
		// argument
		[[nodiscard]] static std::wstring Script();
		// the start, "#K" to "#R"; false if it isn't one
		static bool ParseHeader(std::string_view text, WslSystem& system);
		// a frame, "#F" to "#E" (the markers included or not); the helper, its children and its WSL session processes
		// (its Relay and SessionLeader) left out; nothing if it isn't one
		[[nodiscard]] static std::optional<WslFrame> ParseFrame(std::string_view text, WslSystem const& system);
		// a /proc/<pid>/stat line; nothing if it isn't one
		[[nodiscard]] static std::optional<WslProcess> ParseStat(std::string_view line, uint32_t pageSize);
		// a /proc/<pid>/maps line; nothing if it isn't one
		[[nodiscard]] static std::optional<WslMapping> ParseMapping(std::string_view line);
		// a line of ls -l /proc/<pid>/fd ("lrwx------ 1 root root 64 Dec  5 17:17 3 -> socket:[10449]"; GNU's or
		// busybox's); nothing if it isn't one ("total 0")
		[[nodiscard]] static std::optional<WslFileDescriptor> ParseFileLine(std::string_view line);
		// a line of smaps after a region's mapping ("Rss:   36 kB", "VmFlags: rd mr"), into the region; false if it's none
		static bool ParseRegionLine(std::string_view line, WslRegion& region);
		// a line of grep -H of /proc/<pid>/net/{tcp,tcp6,udp,udp6,unix,netlink}; nothing for a header or another line
		[[nodiscard]] static std::optional<WslSocket> ParseSocketLine(std::string_view line);
		// a socket's state in words: TCP's ("Established", "Listen"...), UDP's ("Connected" or nothing), a Unix
		// socket's ("Listening", "Connected"...); empty when it has none
		[[nodiscard]] static PCWSTR SocketStateName(WslSocket const& socket);
		// "TCP", "TCP6", "UDP", "UDP6", "Unix", "Netlink", "Other"
		[[nodiscard]] static PCWSTR SocketKindName(WslSocket const& socket);
		// a Unix socket's type: "Stream", "Datagram", "Sequenced packets"
		[[nodiscard]] static PCWSTR UnixTypeName(uint32_t type);
		// the request line for a frame, with threads or not, a process's details or not, and the processes'
		// smaps_rollup or not
		[[nodiscard]] static std::string RequestLine(bool threads, uint32_t pid = 0, WslDetailKind kinds = WslDetailKind::None, bool rollup = false);
		// "Running", "Sleeping", "Disk sleep", "Zombie", "Stopped"...
		[[nodiscard]] static PCWSTR StateName(wchar_t state);
		// a terminal's name from its device number: "pts/1", "tty3", "ttyS0"; empty for none
		[[nodiscard]] static std::wstring TerminalName(uint32_t ttyNr);
		// a link of ls -ln /proc/<pid>/<name>: its PID, its name under the process's folder ("exe", "cwd", "ns/pid") and
		// its target; nothing if the line isn't one (a link that can't be read has no target)
		struct Link {
			uint32_t Pid{ 0 };
			std::string Name;
			std::wstring Target;
		};
		[[nodiscard]] static std::optional<Link> ParseLinkLine(std::string_view line);
		// a namespace type in words: "Control group", "IPC", "Mount", "Network", "PID", "Time", "User", "UTS"; the type
		// itself for one the table doesn't know
		[[nodiscard]] static std::wstring NamespaceName(std::wstring const& type);
		// a namespace's ID, whether it's PID 1's, and its children's when they'll be in another
		[[nodiscard]] static std::wstring NamespaceText(WslNamespace const& ns);
		// "Normal", "FIFO", "Round Robin", "Batch", "Idle", "Deadline"; the number for others
		[[nodiscard]] static std::wstring PolicyName(uint32_t policy);
		// a descriptor's open flags in words: "Read/Write, Append, Non-blocking, Close on exec"
		[[nodiscard]] static std::wstring FileFlagsText(uint32_t flags);
		// "File", "Device", "Socket", "Pipe", "Anonymous inode", "Other"
		[[nodiscard]] static PCWSTR FileTypeName(WslFileType type);
		// a limits line by the header's columns (the offsets of "Soft Limit", "Hard Limit" and "Units" in it)
		[[nodiscard]] static std::optional<WslLimit> ParseLimitLine(std::string_view line, std::string_view header);
		// the capabilities of a status line's mask (CapEff: 000001ffffffffff), by name (CAP_CHOWN...); bits the table
		// doesn't know as "CAP_<bit>"
		[[nodiscard]] static std::vector<std::wstring> CapabilityNames(uint64_t mask);
		// the signals of a status line's mask (SigBlk: bit n-1 for signal n), by name (HUP...; RTMIN+n for real time)
		[[nodiscard]] static std::vector<std::wstring> SignalNames(uint64_t mask);
		// a status mask's value (hexadecimal); nullopt if it isn't one
		[[nodiscard]] static std::optional<uint64_t> ParseMask(std::wstring_view text);
	};

	// a signal a process can be sent: its name for kill -s, its number (x64's and ARM64's), what it asks
	struct WslSignal {
		PCWSTR Name;
		int Number;
		PCWSTR Description;
	};

	//
	// The installed distributions and which run, and signals and nice values to a distribution's processes, through
	// wsl.exe (a distribution that isn't running isn't started).
	//
	struct WslDistros final {
		[[nodiscard]] static std::vector<WslDistro> Enum();
		// the running distributions' names (wsl.exe --list --running --quiet, about 0.1 s); nothing if wsl.exe can't run
		[[nodiscard]] static std::optional<std::vector<std::wstring>> GetRunning();
		// sends a signal (kill -s <name>: TERM, KILL...) as root in the distribution; false with wsl.exe's or kill's
		// message in error
		static bool Signal(std::wstring const& distro, uint32_t pid, PCWSTR signal, std::wstring& error);
		// the signals worth offering, by number: HUP, INT, QUIT, ABRT, KILL, USR1, USR2, ALRM, TERM, CONT, STOP, TSTP, WINCH
		[[nodiscard]] static std::span<WslSignal const> Signals();
		// sets a process's nice value (renice -n, as root: lowering it is allowed), -20 (the highest priority) to 19;
		// its threads keep theirs (Linux sets a thread's, the process's main one). false with renice's message in error
		static bool Renice(std::wstring const& distro, uint32_t pid, int nice, std::wstring& error);
		static constexpr int MinNice = -20, MaxNice = 19;
		// the distributions themselves, by wsl.exe; false with its message in error (such as a name it doesn't have).
		// Start boots one (wsl.exe -d <name> --exec /bin/true): it idles out unless something keeps it running, as a
		// WslProcessMonitor's helper does
		static bool Start(std::wstring const& distro, std::wstring& error);
		// wsl.exe --terminate: its processes end, and the VM goes on for the others
		static bool Terminate(std::wstring const& distro, std::wstring& error);
		// wsl.exe --shutdown: every distribution and the VM
		static bool Shutdown(std::wstring& error);
		// wsl.exe --set-default: the one wsl.exe runs without -d
		static bool SetDefault(std::wstring const& distro, std::wstring& error);
		// a running distribution's details, by one script as root (a distribution that isn't running would be started:
		// the caller asks only for running ones); false with wsl.exe's message in error
		static bool GetDetails(std::wstring const& distro, uint32_t defaultUid, WslDistroDetails& details, std::wstring& error);
		// the script's output: "#K" kernel, "#O" os-release, "#W" wsl.conf, "#D" df's line, "#I" PID 1's name, "#C"
		// processors, "#M" MemTotal, "#U" the user's name, "#E"; false if it isn't complete
		static bool ParseDetails(std::string_view text, WslDistroDetails& details);
		// an INI file as wsl.conf and .wslconfig have it: "section.key" and value, in the file's order, without comments
		// (# and ;) and blank lines; a key before any section has no prefix
		[[nodiscard]] static std::vector<std::pair<std::wstring, std::wstring>> ParseConfig(std::wstring_view text);
		// every process's descriptors and mapped files whose path holds the text (case-insensitive; empty: all), by one
		// script as root in a running distribution (it would start a stopped one); false with wsl.exe's message in error
		static bool FindFiles(std::wstring const& distro, std::wstring_view text, std::vector<WslFoundFile>& found, std::wstring& error);
		// the script's output: "#S <its pid>", then per process "#P <pid> <comm>", ls -l of its fd folder, "#X" and the
		// paths of its maps, each once; "#E". The script's own shell is left out, and so are the maps' pseudo-paths
		// ([heap], [stack], [vdso]...). Nothing if it isn't complete
		[[nodiscard]] static std::optional<std::vector<WslFoundFile>> ParseFindOutput(std::string_view output, std::wstring_view text);
		// the TCP and UDP sockets a running distribution sees (WSL 2's distributions share one network, so each sees all
		// of them) with the processes of its own holding them, by one script as root: one entry per socket and process
		// holding it, a socket no process of it holds once with Pid 0. false with wsl.exe's message in error
		static bool GetPorts(std::wstring const& distro, std::vector<WslPort>& ports, std::wstring& error);
		// the script's output: "#S", grep -H of /proc/net/{tcp,tcp6,udp,udp6}, then per process "#P <pid> <comm>" and
		// its descriptors' "socket:[inode]"; "#E". Nothing if it isn't complete
		[[nodiscard]] static std::optional<std::vector<WslPort>> ParsePorts(std::string_view output);
		// the portproxy rules for TCP, from the registry (no rights needed to read them)
		[[nodiscard]] static std::vector<WslPortProxy> GetPortProxies();
		// a rule's registry value: name "listenaddress/port", data "connectaddress/port"; false if either isn't one
		static bool ParsePortProxy(std::wstring_view name, std::wstring_view data, WslPortProxy& proxy);
		// a running distribution's service units, by one script as root: the loaded ones (systemctl show --all) and the
		// installed ones that aren't loaded (list-unit-files, without templates), by name. false with the reason in error,
		// "systemd isn't running in this distribution" when it isn't its init
		static bool GetUnits(std::wstring const& distro, std::vector<WslUnit>& units, std::wstring& error);
		// the script's output: "#N" (no systemd), or "#S" with systemctl show's blocks (Key=Value lines, a blank line
		// between units), "#F" with list-unit-files' lines (name, state, preset) and "#E". false if it isn't complete;
		// systemd: false after "#N"
		static bool ParseUnits(std::string_view text, std::vector<WslUnit>& units, bool& systemd);
		// a unit name systemctl can be given on a command line: letters, digits and ":-_.@\", ending in ".service"
		[[nodiscard]] static bool IsValidUnitName(std::wstring_view name);
		// systemctl start, stop or restart as root; false with systemctl's message in error (an invalid name isn't run)
		static bool ControlUnit(std::wstring const& distro, std::wstring const& unit, WslUnitAction action, std::wstring& error);
		// a running distribution's cgroup v2 hierarchy as it sees it (its own part of the VM's, from its cgroup
		// namespace's root), by one script as root: the root first, a parent before its children. false with the reason
		// in error, "this distribution has no cgroup v2 hierarchy" without one
		static bool GetCgroups(std::wstring const& distro, std::vector<WslCgroupNode>& groups, std::wstring& error);
		// the script's output: "#N" (no cgroup v2), or "#S <its shell's pid>" with every group's folder ("./init.scope"),
		// "#V" with grep -H of the groups' files, "#C" with grep -H of every process's comm and "#E". The shell, and
		// processes gone by the time of "#C" (the script's own), are left out. false if it isn't complete; cgroup2:
		// false after "#N"
		static bool ParseCgroups(std::string_view text, std::vector<WslCgroupNode>& groups, bool& cgroup2);
		// a running distribution's PID namespaces with processes, by one script as root: its own first (what it sees; the
		// VM's, above it, is hidden from it), a parent before its children. The parents are lsns's (the kernel only tells
		// them by an ioctl), else worked out (see ParsePidNamespaces). false with the reason in error
		static bool GetPidNamespaces(std::wstring const& distro, std::vector<WslPidNamespace>& namespaces, std::wstring& error);
		// the script's output: "#S <its shell's pid>" with lsns's NS and PNS columns (nothing from an lsns without PNS, or
		// none), "#L" with ls -ln of every process's ns/pid, "#V" with grep -H of their Name, PPid and NSpid, "#C" with
		// head's cmdlines and "#E". The shell and its children are left out. Without lsns's, a namespace's parent is the one
		// at the level above (NSpid has a PID for every level), of several the one its processes' ancestors are in, else the
		// first (ParentGuessed). false if the output isn't complete
		static bool ParsePidNamespaces(std::string_view text, std::vector<WslPidNamespace>& namespaces);
		// %USERPROFILE%\.wslconfig's text (UTF-8); nothing if there's none
		[[nodiscard]] static std::optional<std::wstring> ReadWslConfig();
	};

	//
	// A distribution's processes, from the helper (WslProtocol) run in it by wsl.exe -d <distro> --exec /bin/sh -c,
	// its output read on a thread of the monitor's own. Request asks for a frame, TakeFrame takes the last one that
	// arrived (each refresh takes the frame its previous request made, so a slow distribution delays the rows by a
	// refresh and never blocks the caller). The helper keeps the distribution from idling out while it runs; Stop (and
	// the destructor) closes its input, which ends it.
	//
	class WslProcessMonitor {
	public:
		WslProcessMonitor() = default;
		WslProcessMonitor(WslProcessMonitor const&) = delete;
		WslProcessMonitor& operator=(WslProcessMonitor const&) = delete;
		~WslProcessMonitor();

		// starts the helper, as the distribution's default user or as root (which reads every process's maps, file
		// descriptors and wait channels; the default user only its own processes'); false with the last error if wsl.exe
		// can't start
		bool Start(std::wstring const& distro, bool asRoot = false);
		void Stop();
		// the helper runs (wsl.exe hasn't exited: the distribution shutting down ends it)
		[[nodiscard]] bool IsRunning() const;
		[[nodiscard]] std::wstring const& GetDistro() const {
			return m_Distro;
		}
		// the start's constants and users; nothing until the helper said them
		[[nodiscard]] std::optional<WslSystem> GetSystem() const;
		// asks the helper for a frame, with the processes' threads or not, and a process's details (WslFrame::Details)
		void Request(bool threads = false, uint32_t pid = 0, WslDetailKind kinds = WslDetailKind::None, bool rollup = false);
		// the last frame that arrived since the last call; nothing if none did
		[[nodiscard]] std::optional<WslFrame> TakeFrame();

	private:
		static DWORD WINAPI ReaderThread(void* param);
		void Read();

		std::wstring m_Distro;
		wil::unique_handle m_Process, m_Input, m_Output, m_Thread;
		mutable wil::srwlock m_Lock;
		std::optional<WslSystem> m_System;
		std::optional<WslFrame> m_Frame;
	};
}
