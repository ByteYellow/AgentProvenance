package hooksbridge

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestPortableExecutorReceiptsRejectExtraData(t *testing.T) {
	for _, schema := range []string{codexexec.SchemaV1, codexexec.Schema} {
		t.Run(schema, func(t *testing.T) {
			r := codexexec.Receipt{Schema: schema, State: "start_accepted", Handle: "17", Terminal: "17", PID: 75, Ticks: 11, PIDNamespace: "pid:[4026533000]"}
			line := func(r codexexec.Receipt) []byte {
				b, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				return append(b, '\n')
			}
			canonical := line(r)
			if err := portableReceipts(canonical); err != nil {
				t.Fatal(err)
			}
			r.State = "connection_closed"
			for name, in := range map[string][]byte{
				"extra field":       bytes.Replace(canonical, []byte("{"), []byte(`{"unrelated":"extra",`), 1),
				"duplicate key":     bytes.Replace(canonical, []byte("{"), []byte(`{"schema":"other",`), 1),
				"invalid namespace": bytes.Replace(canonical, []byte("4026533000"), []byte("unrelated"), 1),
				"invalid footer":    line(r),
				"unframed":          canonical[:len(canonical)-1],
			} {
				if portableReceipts(in) == nil {
					t.Errorf("%s was admitted", name)
				}
			}
		})
	}
}

func TestRegisteredExecutorRequiresSourceAndCurrentSupport(t *testing.T) {
	a := CodexExecutorLaunch{Call: "call-a", Root: "root-a", Handle: "1", NativeRefs: []string{"start", "end"}, KernelRefs: []string{"observer", "worker-fork", "worker", "fork", "root"}}
	b := a
	b.Call = "call-b"
	b.Root = "root-b"
	b.Handle = "2"
	report := func(ls ...CodexExecutorLaunch) CodexExecutorReport {
		return CodexExecutorReport{Status: "supported", Launches: ls}
	}
	aNew := a
	aNew.Effects = []CodexExecutorEffect{{ID: "late-read", Type: "file_open"}}
	got := limitExecutorToSource(report(aNew, b), sourceCommitments(report(a)))
	if len(got.Launches) != 1 || got.Launches[0].Effects[0].ID != "late-read" || got.Status != "partial" || !slices.Contains(got.Issues, "launch_not_supported_by_registered_snapshot") {
		t.Fatalf("unexpected gain or missing effect: %+v", got)
	}
	rewritten := a
	rewritten.NativeRefs = []string{"other-start", "end"}
	for _, l := range []CodexExecutorLaunch{b, rewritten} {
		got = limitExecutorToSource(report(l), sourceCommitments(report(a)))
		if len(got.Launches) != 0 || got.Status != "unresolved" || !slices.Contains(got.Issues, "registered_launch_support_missing") {
			t.Fatalf("accepted changed support: %+v", got)
		}
	}
}

func TestRegisteredExecutorDoesNotPickConflictingPhysicalLaunch(t *testing.T) {
	reg := CodexExecutorRegistration{Session: "s", Host: "h", Cgroup: "c"}
	l := CodexExecutorLaunch{Call: "call", Root: "boot:121:10", Worker: "w", Handle: "17", NativeRefs: []string{"start", "end"}, KernelRefs: []string{"observer", "wf", "we", "cf", "root"}}
	r := CodexExecutorReport{Session: "s", Rule: codexexec.Rule}
	e := telemetry.EventRecord{ID: "e", SessionID: "s", ToolCallID: "call", PID: 121}
	current := map[string]*telemetry.NativeLaunchEvidence{}
	mergeExecutorLaunch(current, e, r, reg, l, "ref")
	if current["e"].Status != "inferred" {
		t.Fatal(current["e"])
	}
	l.Handle = "18"
	mergeExecutorLaunch(current, e, r, reg, l, "ref")
	mergeExecutorLaunch(current, e, r, reg, l, "ref")
	if current["e"].Status != "ambiguous" || current["e"].Executor != nil || current["e"].Rule != codexexec.Rule || !slices.Contains(current["e"].ConflictRefs, "ref") {
		t.Fatalf("conflicting attempts were collapsed: %+v", current["e"])
	}
}
