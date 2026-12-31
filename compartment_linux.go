package vayu

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// ---- Kavach T2/self-sandbox: Linux enforcement via raw syscalls ----
//
// Zero-dependency constraint: no golang.org/x/sys. Landlock, seccomp
// and prctl are invoked with syscall.Syscall and the stable kernel
// numbers/constants below (amd64 + arm64; other arches report
// unavailable rather than guessing numbers).

const (
	sysLandlockCreateRuleset = 444 // amd64 + arm64
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockRulePathBeneath = 1
	landlockCreateVersion   = 1

	// Landlock FS access rights (uapi/linux/landlock.h).
	llExecute   = 1 << 0
	llWriteFile = 1 << 1
	llReadFile  = 1 << 2
	llReadDir   = 1 << 3
	llRemoveDir = 1 << 4
	llRemoveFil = 1 << 5
	llMakeChar  = 1 << 6
	llMakeDir   = 1 << 7
	llMakeReg   = 1 << 8
	llMakeSock  = 1 << 9
	llMakeFIFO  = 1 << 10
	llMakeBlock = 1 << 11
	llMakeSym   = 1 << 12
	llRefer     = 1 << 13 // ABI >= 2
	llTruncate  = 1 << 14 // ABI >= 3
	llIoctlDev  = 1 << 15 // ABI >= 5
)

func landlockHandledRights(abi int) uint64 {
	r := uint64((1 << 13) - 1) // v1 rights
	if abi >= 2 {
		r |= llRefer
	}
	if abi >= 3 {
		r |= llTruncate
	}
	if abi >= 5 {
		r |= llIoctlDev
	}
	return r
}

// landlockABI returns the kernel Landlock ABI version, or 0.
func landlockABI() int {
	r, _, errno := syscall.Syscall(sysLandlockCreateRuleset, 0, 0, landlockCreateVersion)
	if errno != 0 {
		return 0
	}
	return int(r)
}

type landlockRulesetAttr struct{ handledAccessFS uint64 }
type landlockPathBeneathAttr struct {
	allowedAccess uint64
	parentFD      int32
	_             int32
}

// applyLandlock restricts the CURRENT process (irreversible) to the
// given paths. No paths = no filesystem access at all (already-open
// fds keep working). Caller must set no_new_privs first (or hold
// CAP_SYS_ADMIN); applyNoNewPrivs is called here to be safe.
func applyLandlock(paths []LandlockPath) (abi int, err error) {
	abi = landlockABI()
	if abi == 0 {
		return 0, fmt.Errorf("landlock unavailable (kernel < 5.13 or disabled)")
	}
	if err := applyNoNewPrivs(); err != nil {
		return abi, err
	}
	handled := landlockHandledRights(abi)
	attr := landlockRulesetAttr{handledAccessFS: handled}
	fd, _, errno := syscall.Syscall(sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return abi, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer syscall.Close(int(fd))
	for _, p := range paths {
		f, err := os.OpenFile(p.Path, 0o10000000|syscall.O_CLOEXEC /* O_PATH */, 0)
		if err != nil {
			return abi, fmt.Errorf("landlock path %q: %w", p.Path, err)
		}
		// Rights must match the file type: READ_DIR/MAKE_*/REMOVE_*
		// on a regular file is EINVAL, not a subset grant.
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return abi, fmt.Errorf("landlock path %q: %w", p.Path, err)
		}
		var access uint64
		switch {
		case st.IsDir() && p.Writable:
			access = handled
		case st.IsDir():
			access = llExecute | llReadFile | llReadDir
		case p.Writable:
			access = llExecute | llReadFile | llWriteFile | (handled & llTruncate)
		default:
			access = llExecute | llReadFile
		}
		rule := landlockPathBeneathAttr{allowedAccess: access, parentFD: int32(f.Fd())}
		_, _, errno := syscall.Syscall6(sysLandlockAddRule, fd, landlockRulePathBeneath,
			uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		f.Close()
		if errno != 0 {
			return abi, fmt.Errorf("landlock_add_rule %q: %w", p.Path, errno)
		}
	}
	_, _, errno = syscall.Syscall(sysLandlockRestrictSelf, fd, 0, 0)
	if errno != 0 {
		return abi, fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return abi, nil
}

// prctl numbers / options per arch.
func prctlSyscall() (uintptr, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 157, true
	case "arm64":
		return 167, true
	}
	return 0, false
}

const (
	prSetNoNewPrivs = 38
	prGetNoNewPrivs = 39
	prGetSeccomp    = 21
)

func applyNoNewPrivs() error {
	nr, ok := prctlSyscall()
	if !ok {
		return fmt.Errorf("prctl unavailable on %s", runtime.GOARCH)
	}
	_, _, errno := syscall.Syscall6(nr, prSetNoNewPrivs, 1, 0, 0, 0, 0)
	if errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	return nil
}

func noNewPrivsSet() bool {
	nr, ok := prctlSyscall()
	if !ok {
		return false
	}
	r, _, errno := syscall.Syscall6(nr, prGetNoNewPrivs, 0, 0, 0, 0, 0)
	return errno == 0 && r == 1
}

func seccompMode() int {
	nr, ok := prctlSyscall()
	if !ok {
		return -1
	}
	r, _, errno := syscall.Syscall6(nr, prGetSeccomp, 0, 0, 0, 0, 0)
	if errno != 0 {
		return -1
	}
	return int(r) // 0 none, 1 strict, 2 filter
}

// ---- seccomp BPF allowlist ----
//
// Default action is ERRNO(EPERM), not KILL: a Go runtime syscall we
// failed to list degrades to an error the runtime/handler can see,
// instead of a mysterious process death. Denied-by-omission includes
// openat, socket, connect, execve, ptrace, mount, setuid, bpf,
// io_uring — the worker cannot name a file, host, or new program.
// clone is allowed (Go threads) but clone with namespace flags is
// refused via an argument check, so the worker cannot mint itself a
// fresh user/net namespace.

type sockFilter struct {
	code uint16
	jt   uint8
	jf   uint8
	k    uint32
}
type sockFprog struct {
	len    uint16
	_      [6]byte
	filter *sockFilter
}

const (
	bpfLDWAbs  = 0x20 // BPF_LD|BPF_W|BPF_ABS
	bpfALUAndK = 0x54 // BPF_ALU|BPF_AND|BPF_K
	bpfJMPEqK  = 0x15 // BPF_JMP|BPF_JEQ|BPF_K
	bpfRETK    = 0x06 // BPF_RET|BPF_K

	seccompRetAllow       = 0x7fff0000
	seccompRetErrnoEPERM  = 0x00050000 | 1
	seccompRetKillProcess = 0x80000000
	seccompSetModeFilter  = 1
)

func seccompArch() (syscallNr uintptr, auditArch uint32, cloneNr uint32, ok bool) {
	switch runtime.GOARCH {
	case "amd64":
		return 317, 0xC000003E, 56, true
	case "arm64":
		return 277, 0xC00000B7, 220, true
	}
	return 0, 0, 0, false
}

// workerSyscalls: what a Go process serving pipe IPC needs, and
// (deliberately) nothing that names a file/host/program.
func workerSyscalls() []uint32 {
	switch runtime.GOARCH {
	case "amd64":
		return []uint32{
			0, 1, 3, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
			24, 25, 27, 28, 32, 33, 35, 39, 60, 63, 72, 74, 75, 102, 104,
			107, 108, 131, 158, 186, 202, 203, 204, 218, 219, 228, 230, 231,
			129, 232, 233, 234, 271, 297, 281, 290, 291, 292, 293, 302, 309, 318, 324, 334,
		}
	case "arm64":
		return []uint32{
			19, 20, 21, 22, 23, 24, 25, 29, 57, 59, 62, 63, 64, 65, 66, 67,
			68, 73, 82, 83, 93, 94, 96, 98, 101, 113, 115, 122, 123, 124,
			128, 131, 132, 134, 135, 138, 139, 240, 160, 168, 172, 174, 175, 176, 177,
			178, 214, 215, 216, 222, 226, 232, 233, 261, 278, 283, 293,
		}
	}
	return nil
}

// serverSyscalls adds the data-plane surface for the (opt-in,
// experimental) self-sandbox seccomp profile. openat stays allowed
// there because Landlock is the filesystem boundary for the server.
func serverSyscalls() []uint32 {
	base := workerSyscalls()
	switch runtime.GOARCH {
	case "amd64":
		return append(base, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
			52, 53, 54, 55, 217, 257, 258, 262, 263, 267, 275, 276, 278,
			288, 299, 307, 316, 332)
	case "arm64":
		return append(base, 34, 35, 56, 61, 71, 76, 77, 75, 78, 79, 198,
			199, 200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211,
			212, 242, 243, 269, 276, 291)
	}
	return base
}

const cloneNamespaceMask = 0x02000000 | // CLONE_NEWCGROUP
	0x00020000 | // CLONE_NEWNS
	0x04000000 | // CLONE_NEWUTS
	0x08000000 | // CLONE_NEWIPC
	0x10000000 | // CLONE_NEWUSER
	0x20000000 | // CLONE_NEWPID
	0x40000000 // CLONE_NEWNET

// buildSeccompFilter assembles the classic-BPF program.
//
// clone3/openat2 get ENOSYS, not EPERM: glibc only falls back to
// clone/openat on ENOSYS — EPERM makes pthread_create abort the
// worker when the Go runtime needs a new OS thread.
func buildSeccompFilter(allow []uint32) ([]sockFilter, error) {
	_, auditArch, cloneNr, ok := seccompArch()
	if !ok {
		return nil, fmt.Errorf("seccomp unavailable on %s", runtime.GOARCH)
	}
	if len(allow) > 200 {
		return nil, fmt.Errorf("seccomp allowlist too large (%d)", len(allow))
	}
	enosys := []uint32{435, 437} // clone3, openat2 (amd64 + arm64)
	// Layout:
	//  0 LD arch; 1 JEQ arch -> 3 else 2; 2 RET KILL; 3 LD nr
	//  4 JEQ clone -> cloneCheck
	//  5.. JEQ enosys[i] -> enosysRet
	//  .. JEQ allow[i] -> allowRet
	//  errnoRet: RET ERRNO(EPERM)
	//  enosysRet: RET ERRNO(ENOSYS)
	//  cloneCheck: LD args[0].lo; AND nsMask; JEQ 0 -> allowRet
	//              else fallthrough to errnoRet2
	//  errnoRet2: RET ERRNO(EPERM)
	//  allowRet: RET ALLOW
	head := 5
	enosysStart := head
	allowStart := enosysStart + len(enosys)
	errnoRet := allowStart + len(allow)
	enosysRet := errnoRet + 1
	cloneCheck := enosysRet + 1
	allowRet := cloneCheck + 4
	f := []sockFilter{
		{bpfLDWAbs, 0, 0, 4},                   // arch
		{bpfJMPEqK, 1, 0, auditArch},           // -> LD nr / KILL
		{bpfRETK, 0, 0, seccompRetKillProcess}, //
		{bpfLDWAbs, 0, 0, 0},                   // nr
		{bpfJMPEqK, uint8(cloneCheck - head), 0, cloneNr},
	}
	for i, nr := range enosys {
		pos := enosysStart + i
		f = append(f, sockFilter{bpfJMPEqK, uint8(enosysRet - pos - 1), 0, nr})
	}
	for i, nr := range allow {
		pos := allowStart + i
		f = append(f, sockFilter{bpfJMPEqK, uint8(allowRet - pos - 1), 0, nr})
	}
	f = append(f,
		sockFilter{bpfRETK, 0, 0, seccompRetErrnoEPERM},  // errnoRet
		sockFilter{bpfRETK, 0, 0, 0x00050000 | 38},       // enosysRet: ENOSYS
		sockFilter{bpfLDWAbs, 0, 0, 16},                  // cloneCheck: args[0] low
		sockFilter{bpfALUAndK, 0, 0, cloneNamespaceMask}, //
		sockFilter{bpfJMPEqK, 1, 0, 0},                   // masked==0 -> ALLOW
		sockFilter{bpfRETK, 0, 0, seccompRetErrnoEPERM},  //
		sockFilter{bpfRETK, 0, 0, seccompRetAllow},       // allowRet
	)
	if len(f) > 255 {
		return nil, fmt.Errorf("seccomp filter too large")
	}
	return f, nil
}

// applySeccomp installs the allowlist on the current process.
func applySeccomp(allow []uint32) error {
	syscallNr, _, _, ok := seccompArch()
	if !ok {
		return fmt.Errorf("seccomp unavailable on %s", runtime.GOARCH)
	}
	if err := applyNoNewPrivs(); err != nil {
		return err
	}
	filter, err := buildSeccompFilter(allow)
	if err != nil {
		return err
	}
	prog := sockFprog{len: uint16(len(filter)), filter: &filter[0]}
	_, _, errno := syscall.Syscall(syscallNr, seccompSetModeFilter, 0,
		uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER): %w", errno)
	}
	return nil
}

// ---- rlimits ----

func setRlimit(resource int, value uint64) error {
	// Hard = soft so a seccomp-allowed prlimit64 cannot raise it back.
	return syscall.Setrlimit(resource, &syscall.Rlimit{Cur: value, Max: value})
}

// ---- platform hooks used by compartment_process.go / sandbox.go ----

func platformProbeEntries() []IsolationEntry {
	entries := []IsolationEntry{}
	if abi := landlockABI(); abi > 0 {
		entries = append(entries, IsolationEntry{"landlock", "available",
			fmt.Sprintf("kernel ABI v%d", abi)})
	} else {
		entries = append(entries, IsolationEntry{"landlock", "unavailable",
			"kernel < 5.13 or Landlock disabled"})
	}
	if _, _, _, ok := seccompArch(); ok {
		entries = append(entries, IsolationEntry{"seccomp", "available",
			fmt.Sprintf("allowlist BPF (%s); current mode %d", runtime.GOARCH, seccompMode())})
	} else {
		entries = append(entries, IsolationEntry{"seccomp", "unavailable",
			"no syscall table for " + runtime.GOARCH})
	}
	entries = append(entries,
		IsolationEntry{"namespaces", "available", "clone flags (net/mount/pid/user/ipc/uts); unprivileged use needs userns enabled"},
		IsolationEntry{"no-new-privs", "available", fmt.Sprintf("currently %v", noNewPrivsSet())},
	)
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		entries = append(entries, IsolationEntry{"cgroup-v2", "available",
			"/sys/fs/cgroup present; limits need a writable delegated subtree"})
	} else {
		entries = append(entries, IsolationEntry{"cgroup-v2", "unavailable", "no /sys/fs/cgroup v2 hierarchy"})
	}
	return entries
}

// platformSpawnAttr builds SysProcAttr for a T2 worker.
func platformSpawnAttr(c *Compartment) (*syscall.SysProcAttr, []IsolationEntry, error) {
	ns := c.cfg.Namespaces
	var flags uintptr
	var names []string
	if ns.Net {
		flags |= syscall.CLONE_NEWNET
		names = append(names, "net")
	}
	if ns.Mount {
		flags |= syscall.CLONE_NEWNS
		names = append(names, "mount")
	}
	if ns.PID {
		flags |= syscall.CLONE_NEWPID
		names = append(names, "pid")
	}
	if ns.IPC {
		flags |= syscall.CLONE_NEWIPC
		names = append(names, "ipc")
	}
	if ns.UTS {
		flags |= syscall.CLONE_NEWUTS
		names = append(names, "uts")
	}
	attr := &syscall.SysProcAttr{Cloneflags: flags, Pdeathsig: syscall.SIGKILL}
	entries := []IsolationEntry{}
	if ns.User {
		attr.Cloneflags |= syscall.CLONE_NEWUSER
		names = append(names, "user")
		uid, gid := os.Getuid(), os.Getgid()
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: gid, Size: 1}}
		attr.GidMappingsEnableSetgroups = false
	} else if c.cfg.WorkerUID != 0 || c.cfg.WorkerGID != 0 {
		attr.Credential = &syscall.Credential{
			Uid: uint32(c.cfg.WorkerUID), Gid: uint32(c.cfg.WorkerGID)}
	}
	if len(names) > 0 {
		entries = append(entries, IsolationEntry{"namespaces", "requested",
			strings.Join(names, ",") + " (spawn success = applied)"})
	} else {
		entries = append(entries, IsolationEntry{"namespaces", "not-requested", ""})
	}
	return attr, entries, nil
}

// platformApplyWorkerSandbox runs inside the worker before it serves.
// Order matters: gather facts, mount-private, nnp, rlimits, Landlock,
// seccomp last (it denies the syscalls the earlier steps need).
func platformApplyWorkerSandbox(init workerInit) []IsolationEntry {
	entries := []IsolationEntry{}
	if init.Namespaces.Mount {
		if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
			entries = append(entries, IsolationEntry{"mount-private", "failed", err.Error()})
		} else {
			entries = append(entries, IsolationEntry{"mount-private", "enforced", "/ remounted MS_REC|MS_PRIVATE"})
		}
	}
	if err := applyNoNewPrivs(); err != nil {
		entries = append(entries, IsolationEntry{"no-new-privs", "failed", err.Error()})
	} else {
		entries = append(entries, IsolationEntry{"no-new-privs", "enforced", "PR_SET_NO_NEW_PRIVS=1"})
	}
	// rlimits: few fds, no core dumps, bounded file size.
	rlErr := []string{}
	if err := setRlimit(syscall.RLIMIT_NOFILE, 256); err != nil {
		rlErr = append(rlErr, "nofile: "+err.Error())
	}
	if err := setRlimit(syscall.RLIMIT_CORE, 0); err != nil {
		rlErr = append(rlErr, "core: "+err.Error())
	}
	fsize := uint64(0)
	for _, p := range init.LandlockPaths {
		if p.Writable {
			fsize = 64 << 20
		}
	}
	if err := setRlimit(syscall.RLIMIT_FSIZE, fsize); err != nil {
		rlErr = append(rlErr, "fsize: "+err.Error())
	}
	if len(rlErr) == 0 {
		entries = append(entries, IsolationEntry{"rlimits", "enforced",
			fmt.Sprintf("nofile=256 core=0 fsize=%d", fsize)})
	} else {
		entries = append(entries, IsolationEntry{"rlimits", "failed", strings.Join(rlErr, "; ")})
	}
	if abi, err := applyLandlock(init.LandlockPaths); err != nil {
		entries = append(entries, IsolationEntry{"landlock", "failed", err.Error()})
	} else {
		detail := fmt.Sprintf("ABI v%d; %d path(s) granted", abi, len(init.LandlockPaths))
		if len(init.LandlockPaths) == 0 {
			detail += "; no filesystem access"
		}
		entries = append(entries, IsolationEntry{"landlock", "enforced", detail})
	}
	if init.DisableSeccomp {
		entries = append(entries, IsolationEntry{"seccomp", "not-requested", "DisableSeccomp set"})
	} else if err := applySeccomp(workerSyscalls()); err != nil {
		entries = append(entries, IsolationEntry{"seccomp", "failed", err.Error()})
	} else {
		entries = append(entries, IsolationEntry{"seccomp", "enforced",
			"allowlist BPF; default ERRNO(EPERM); openat/socket/connect/execve denied; clone namespace flags denied"})
	}
	return entries
}

// platformCgroupApply creates a cgroup v2 leaf for the worker and
// writes memory/cpu limits. Best-effort: failure is reported, and is
// fatal only if the caller required it.
func platformCgroupApply(c *Compartment, pid int) (func(), []IsolationEntry) {
	entries := []IsolationEntry{}
	if c.cfg.MemoryBytes <= 0 && c.cfg.CPUMaxPercent <= 0 {
		return nil, append(entries, IsolationEntry{"cgroup-v2", "not-requested", "no memory/cpu limit configured"})
	}
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, c.name)
	dir := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("vayu-kavach-%s-%d", safe, pid))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, append(entries, IsolationEntry{"cgroup-v2", "unavailable",
			"mkdir " + dir + ": " + err.Error()})
	}
	cleanup := func() { _ = os.Remove(dir) }
	write := func(file, val, mech string) {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(val), 0o644); err != nil {
			entries = append(entries, IsolationEntry{mech, "unavailable", file + ": " + err.Error()})
		} else {
			entries = append(entries, IsolationEntry{mech, "enforced", file + "=" + val})
		}
	}
	if c.cfg.MemoryBytes > 0 {
		write("memory.max", fmt.Sprint(c.cfg.MemoryBytes), "cgroup-memory")
	}
	if c.cfg.CPUMaxPercent > 0 {
		quota := c.cfg.CPUMaxPercent * 1000 // period 100000us
		write("cpu.max", fmt.Sprintf("%d 100000", quota), "cgroup-cpu")
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(fmt.Sprint(pid)), 0o644); err != nil {
		entries = append(entries, IsolationEntry{"cgroup-v2", "failed", "cgroup.procs: " + err.Error()})
		cleanup()
		return nil, entries
	}
	return cleanup, entries
}

// platformNetInterfaces lists interfaces visible to this process
// (worker self-report, gathered before Landlock/seccomp).
func platformNetInterfaces() []string {
	// net.Interfaces uses netlink against THIS process's netns.
	// (/sys/class/net would show the host sysfs view, which does not
	// reflect a private netns unless sysfs is remounted.)
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ifaces))
	for _, i := range ifaces {
		out = append(out, i.Name)
	}
	return out
}

// platformSelfSandbox enforces the main-process sandbox (Linux):
// no_new_privs, rlimits, Landlock (read-only binary/config paths +
// writable data dir), optional seccomp server profile. Irreversible.
func platformSelfSandbox(cfg SelfSandboxConfig) ([]IsolationEntry, error) {
	entries := []IsolationEntry{}
	var firstErr error
	note := func(mech string, err error, detail string) {
		if err != nil {
			entries = append(entries, IsolationEntry{mech, "failed", err.Error()})
			if firstErr == nil {
				firstErr = err
			}
		} else {
			entries = append(entries, IsolationEntry{mech, "enforced", detail})
		}
	}
	note("no-new-privs", applyNoNewPrivs(), "PR_SET_NO_NEW_PRIVS=1")
	// rlimits
	rlDetail := []string{}
	if cfg.MaxOpenFiles > 0 {
		if err := setRlimit(syscall.RLIMIT_NOFILE, uint64(cfg.MaxOpenFiles)); err != nil {
			note("rlimit-nofile", err, "")
		} else {
			rlDetail = append(rlDetail, fmt.Sprintf("nofile=%d", cfg.MaxOpenFiles))
		}
	}
	if cfg.MaxFileSizeBytes > 0 {
		if err := setRlimit(syscall.RLIMIT_FSIZE, uint64(cfg.MaxFileSizeBytes)); err != nil {
			note("rlimit-fsize", err, "")
		} else {
			rlDetail = append(rlDetail, fmt.Sprintf("fsize=%d", cfg.MaxFileSizeBytes))
		}
	}
	if cfg.CPUSeconds > 0 {
		if err := setRlimit(syscall.RLIMIT_CPU, uint64(cfg.CPUSeconds)); err != nil {
			note("rlimit-cpu", err, "")
		} else {
			rlDetail = append(rlDetail, fmt.Sprintf("cpu=%ds", cfg.CPUSeconds))
		}
	}
	if cfg.MaxProcesses > 0 {
		if err := setRlimit(6 /* RLIMIT_NPROC */, uint64(cfg.MaxProcesses)); err != nil {
			note("rlimit-nproc", err, "")
		} else {
			rlDetail = append(rlDetail, fmt.Sprintf("nproc=%d", cfg.MaxProcesses))
		}
	}
	if len(rlDetail) > 0 {
		entries = append(entries, IsolationEntry{"rlimits", "enforced", strings.Join(rlDetail, " ")})
	} else {
		entries = append(entries, IsolationEntry{"rlimits", "not-requested", "no rlimit values configured"})
	}
	// Landlock: read-only paths + writable data dir/paths. The binary
	// itself is added read-only so re-exec/upgrade paths keep working
	// read access (exec of a NEW binary still needs its path granted).
	if cfg.DataDir != "" {
		_ = os.MkdirAll(cfg.DataDir, 0o755) // must exist to grant it
	}
	paths := []LandlockPath{}
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, LandlockPath{Path: exe})
	}
	for _, p := range cfg.ReadOnlyPaths {
		paths = append(paths, LandlockPath{Path: p})
	}
	if cfg.DataDir != "" {
		paths = append(paths, LandlockPath{Path: cfg.DataDir, Writable: true})
	}
	for _, p := range cfg.ReadWritePaths {
		paths = append(paths, LandlockPath{Path: p, Writable: true})
	}
	abi, err := applyLandlock(paths)
	if err != nil {
		note("landlock", err, "")
	} else {
		entries = append(entries, IsolationEntry{"landlock", "enforced",
			fmt.Sprintf("ABI v%d; %d path(s): binary+config read-only, data dir writable; everything else denied", abi, len(paths))})
	}
	if cfg.Seccomp {
		note("seccomp", applySeccomp(serverSyscalls()),
			"server allowlist BPF (experimental; test your reactor/protocol mix)")
	} else {
		entries = append(entries, IsolationEntry{"seccomp", "not-requested",
			"SelfSandboxConfig.Seccomp not set (server profile is opt-in)"})
	}
	return entries, firstErr
}
