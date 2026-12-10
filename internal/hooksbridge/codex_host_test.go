package hooksbridge

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"github.com/byteyellow/agentprovenance/internal/correlation"
)

func TestPartialHostRegistrationCannotFallBackToManualObserver(t *testing.T) {
	reg := CodexExecutorRegistration{
		Run: "example", Session: "session", Host: "registered-host", Cgroup: "31",
		Path: "/bin/codex", SHA256: strings.Repeat("a", 64),
		Observer:    "12345678-1234-4234-9234-123456789abc:10:1234",
		HostReceipt: codexexec.HostReceipt{Host: "registered-host"},
	}
	if _, err := ReadCodexExecutor(nil, reg, bytes.NewReader(nil)); err == nil || !strings.Contains(err.Error(), "host registration schema") {
		t.Fatalf("partially present host receipt: %v", err)
	}
}

func TestHostObserverRequiresBothKernelGenerations(t *testing.T) {
	boot := "12345678-1234-4234-9234-123456789abc"
	bin := strings.Repeat("a", 64)
	c := codexexec.HostProcess{PID: 12, Ticks: 5, Cgroup: 31, Namespace: "pid:[123]", SHA256: bin}
	o := codexexec.HostProcess{PID: 13, Parent: 12, Ticks: 6, Cgroup: 31, Namespace: c.Namespace, SHA256: strings.Repeat("b", 64)}
	reg := CodexExecutorRegistration{Host: "h", Path: "/client/codex", SHA256: bin, Cgroup: "31", HostReceipt: codexexec.HostReceipt{
		Schema: codexexec.HostSchema, Host: "h", Boot: boot, ClockHz: 100, Client: c, Observer: o, Digest: strings.Repeat("c", 64)}}
	origin, _ := correlation.CaptureOrigin([]map[string]any{{"host_id": "h", "boot_id": boot}}, 0)
	a := correlationEvent{typ: "execve", nativeTick: 1, imageWithoutArgs: reg.Path, scope: processScope{origin: origin, source: "agentprov_ebpf", cgroup: "31", pid: 12, instance: boot + ":12:51000000"}}
	b := correlationEvent{typ: "execve", nativeTick: 2, imageWithoutArgs: "/bin/observer", scope: processScope{origin: origin, source: "agentprov_ebpf", cgroup: "31", pid: 13, instance: boot + ":13:67000000"},
		ppid: 12, parentInstance: a.scope.instance}
	ok := []correlationEvent{a, b}
	if id, e := resolveHostObserver(reg, ok); e != nil || id != b.scope.instance {
		t.Fatalf("valid host receipt: %q %v", id, e)
	}
	for name, change := range map[string]func([]correlationEvent) []correlationEvent{
		"missing-client":          func(x []correlationEvent) []correlationEvent { return x[1:] },
		"other-parent-generation": func(x []correlationEvent) []correlationEvent { x[1].parentInstance = boot + ":12:51000001"; return x },
		"same-tick-reuse": func(x []correlationEvent) []correlationEvent {
			other := x[1]
			other.scope.instance = boot + ":13:67000001"
			return append(x, other)
		},
		"other-cgroup":         func(x []correlationEvent) []correlationEvent { x[0].scope.cgroup = "32"; return x },
		"other-boot":           func(x []correlationEvent) []correlationEvent { x[1].scope.origin = "other"; return x },
		"wrong-image":          func(x []correlationEvent) []correlationEvent { x[0].imageWithoutArgs = "/other"; return x },
		"reversed-event-order": func(x []correlationEvent) []correlationEvent { x[1].nativeTick = 1; return x },
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := resolveHostObserver(reg, change(slices.Clone(ok))); e == nil {
				t.Fatal("unsupported host registration")
			}
		})
	}
}
