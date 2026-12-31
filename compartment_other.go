//go:build !linux

package vayu

import (
	"fmt"
	"net"
	"runtime"
	"syscall"
)

// Non-Linux platform hooks: process compartments still run (pipe IPC,
// host-cap callbacks, budgets), but OS isolation mechanisms are
// labelled unavailable — never claimed. StartWorker fails closed
// unless AllowDegradedIsolation is set (and EgressProxy always fails:
// no netns, no egress-proxy claim).

func platformProbeEntries() []IsolationEntry {
	na := "unavailable"
	detail := "not Linux (" + runtime.GOOS + "); no Landlock/seccomp/namespaces/cgroup"
	return []IsolationEntry{
		{"landlock", na, detail},
		{"seccomp", na, detail},
		{"namespaces", na, detail},
		{"no-new-privs", na, detail},
		{"cgroup-v2", na, detail},
	}
}

func platformSpawnAttr(c *Compartment) (*syscall.SysProcAttr, []IsolationEntry, error) {
	entries := []IsolationEntry{}
	ns := c.cfg.Namespaces
	if ns.Net || ns.Mount || ns.PID || ns.User || ns.IPC || ns.UTS {
		entries = append(entries, IsolationEntry{"namespaces", "unavailable",
			"namespaces requested but not available on " + runtime.GOOS})
	} else {
		entries = append(entries, IsolationEntry{"namespaces", "not-requested", ""})
	}
	if c.cfg.WorkerUID != 0 || c.cfg.WorkerGID != 0 {
		entries = append(entries, IsolationEntry{"worker-uid", "unavailable",
			"uid/gid drop not wired on " + runtime.GOOS})
	}
	return &syscall.SysProcAttr{}, entries, nil
}

func platformApplyWorkerSandbox(init workerInit) []IsolationEntry {
	return []IsolationEntry{
		{"no-new-privs", "unavailable", "not Linux (" + runtime.GOOS + ")"},
		{"rlimits", "unavailable", "not wired on " + runtime.GOOS},
		{"landlock", "unavailable", "not Linux (" + runtime.GOOS + ")"},
		{"seccomp", "unavailable", "not Linux (" + runtime.GOOS + ")"},
	}
}

func platformCgroupApply(c *Compartment, pid int) (func(), []IsolationEntry) {
	if c.cfg.MemoryBytes <= 0 && c.cfg.CPUMaxPercent <= 0 {
		return nil, []IsolationEntry{{"cgroup-v2", "not-requested", "no memory/cpu limit configured"}}
	}
	return nil, []IsolationEntry{{"cgroup-memory", "unavailable", "cgroup v2 is Linux-only"}}
}

func platformNetInterfaces() []string {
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

func platformSelfSandbox(cfg SelfSandboxConfig) ([]IsolationEntry, error) {
	return []IsolationEntry{
		{"no-new-privs", "unavailable", "not Linux (" + runtime.GOOS + ")"},
		{"landlock", "unavailable", "not Linux (" + runtime.GOOS + ")"},
		{"rlimits", "unavailable", "not wired on " + runtime.GOOS},
	}, fmt.Errorf("vayu: self-sandbox enforce unavailable on %s", runtime.GOOS)
}
