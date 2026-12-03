package hooksbridge

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/codexexec"
)

const workerTestBoot = "b87f67aa-5232-4ab1-adba-2647bd3d3af3"

func TestDedicatedWorkerRequiresNativeForkAndScopedDispatch(t *testing.T) {
	observer := workerTestBoot + ":20:100"
	worker := workerTestBoot + ":21:200"
	root := workerTestBoot + ":22:300"
	host := "registered-origin"
	reg := CodexExecutorRegistration{Run: "run", Session: "thread", Cgroup: "10", Observer: observer, Path: "/opt/codex", Event: "effect"}
	record := codexexec.Receipt{State: "start_accepted", Terminal: "34", Handle: "34", Marker: "mark"}
	route := agentcontext.CodexExecutionRoute{Call: "call-A", StartRef: "ref-start", EndRef: "ref-end"}
	event := func(id, typ, gen, parent string, tick uint64) correlationEvent {
		return correlationEvent{id: id, typ: typ, parentInstance: parent, nativeTick: tick,
			scope: processScope{source: "agentprov_ebpf", origin: host, cgroup: "10", instance: gen}}
	}
	fixture := func() []correlationEvent {
		es := []correlationEvent{event("observer", "execve", observer, "", 150),
			event("worker-fork", "process_observed", worker, observer, 201), event("worker", "execve", worker, observer, 210),
			event("child-fork", "process_observed", root, worker, 301), event("shell", "execve", root, worker, 310),
			event("python", "execve", root, worker, 311), event("effect", "file_open", root, worker, 320)}
		es[0].image = &nativeImage{path: "/opt/agentprov-codex-observer", argv: []string{"agentprov-codex-observer"}}
		es[1].kernelFork = true
		es[3].kernelFork = true
		es[4].oneShot = true
		es[2].image = &nativeImage{path: "/opt/codex", argv: []string{"mark/codex", "exec-server", "--listen", "stdio"}, complete: true}
		return es
	}
	for _, tc := range []struct {
		name   string
		change func([]correlationEvent) []correlationEvent
		accept bool
	}{
		{"intact", func(e []correlationEvent) []correlationEvent { return e }, true},
		{"lost birth", func(e []correlationEvent) []correlationEvent { e[3].kernelFork = false; return e }, false},
		{"wrong host", func(e []correlationEvent) []correlationEvent { e[6].scope.origin = "other"; return e }, false},
		{"outside run scope", func(e []correlationEvent) []correlationEvent { e[6].scope.cgroup = "20"; return e }, false},
		{"old generation", func(e []correlationEvent) []correlationEvent {
			e[6].scope.instance = workerTestBoot + ":22:91"
			return e
		}, false},
		{"existing owner", func(e []correlationEvent) []correlationEvent { e[6].assignedCall = "call-B"; return e }, false},
		{"exit", func(e []correlationEvent) []correlationEvent {
			return append(e, event("exit", "process_exit", root, worker, 319))
		}, false},
		{"additional child without fork", func(e []correlationEvent) []correlationEvent {
			return append(e, event("other", "execve", workerTestBoot+":24:305", worker, 312))
		}, false},
		{"truncated marker", func(e []correlationEvent) []correlationEvent { e[2].image.complete = false; return e }, false},
		{"start before shell", func(e []correlationEvent) []correlationEvent { e[6].syscallStart = 301; return e }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := matchCodexExecutor(reg, host, []codexexec.Receipt{record}, map[string]agentcontext.CodexExecutionRoute{"34": route}, tc.change(fixture()), CodexExecutorReport{})
			if (len(r.Launches) == 1) != tc.accept {
				t.Fatalf("unexpected attribution: %+v", r)
			}
			if tc.accept {
				l := r.Launches[0]
				if l.Root != root || l.Call != "call-A" || len(l.Effects) != 1 || l.Effects[0].ID != "effect" || len(l.KernelRefs) != 5 {
					t.Fatalf("missing independent support: %+v", l)
				}
			}
		})
	}
	r := matchCodexExecutor(reg, host, []codexexec.Receipt{record, record}, map[string]agentcontext.CodexExecutionRoute{"34": route}, fixture(), CodexExecutorReport{})
	if len(r.Launches) > 0 {
		t.Fatal("reused handle produced ownership")
	}
}

func TestCodexExecutorRejectsPartialAndChangedSequences(t *testing.T) {
	reg := CodexExecutorRegistration{Run: "r", Session: "s", Host: "h", Cgroup: "9", Observer: workerTestBoot + ":20:100", Path: "/opt/codex", SHA256: strings.Repeat("a", 64)}
	r := codexexec.Receipt{Schema: codexexec.Schema, State: "start_accepted", Handle: "17", Terminal: "17", Connection: "AAAAAAAAAAAAAAAAAAAAAA", Boot: workerTestBoot, Binary: reg.SHA256, PID: 22, Ticks: 45, PIDNamespace: "pid:[123]"}
	r.Marker = codexexec.Marker(r.Connection, r.Handle)
	row := func(r codexexec.Receipt) string { b, _ := json.Marshal(r); return string(b) + "\n" }
	line := row(r)
	s := codexexec.Receipt{Schema: codexexec.Schema, State: "connection_closed", Connection: r.Connection, Boot: r.Boot, Binary: r.Binary, Records: 1, RecordsHash: fmt.Sprintf("%x", sha256.Sum256([]byte(line)))}
	out, err := ReadCodexExecutor(nil, reg, strings.NewReader(line))
	if err != nil || out.Status != "unresolved" || !slices.Contains(out.Issues, "executor_connection_not_sealed") {
		t.Fatalf("incomplete connection was accepted: %+v %v", out, err)
	}
	bad := r
	bad.Handle = "17-11111111-1111-4111-8111-111111111111"
	for _, data := range []string{row(bad) + row(s), line + line + row(s), row(s), strings.ReplaceAll(line+row(s), workerTestBoot, "ff")} {
		if _, err := ReadCodexExecutor(nil, reg, strings.NewReader(data)); err == nil {
			t.Fatal("changed or truncated sequence accepted")
		}
	}
}
