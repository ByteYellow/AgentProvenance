package provenance

import (
	"fmt"
	"slices"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

func TestNativeTerminalLensCountsOnlyIndexedReceipts(t *testing.T) {
	db := newLensTestDB(t)
	if _, err := db.Exec("INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES (?,'run-lens','call','runtime_event/effect','agent_syscall','root','now')", correlation.TerminalEdgePrefix+"4-fixture"); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 4; n++ {
		ref := fmt.Sprintf("sha256:%064x", n+1)
		if _, err := db.Exec("INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES (?,'run-lens','call',?,?,'root','now')", correlation.TerminalEdgePrefix+"ref-"+ref, ref, correlation.TerminalProofType); err != nil {
			t.Fatal(err)
		}
	}
	for n := 0; n <= 4; n++ {
		if n > 0 {
			if _, err := db.Exec("INSERT INTO provenance_objects(hash,object_type,source_id,run_id,path,size_bytes,created_at) VALUES (?,'agent_context','entry','run-lens','unused',1,'now')", fmt.Sprintf("sha256:%064x", n)); err != nil {
				t.Fatal(err)
			}
		}
		edges, err := graphLensEdges(db, "run-lens")
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(edges, func(e GraphLensEdge) bool { return e.ToID == "runtime_event/effect" })
		if i < 0 {
			t.Fatal("call edge missing")
		}
		e := edges[i]
		want := "receipt_chain_incomplete"
		if n == 4 {
			want = "receipt_chain_indexed"
		}
		if !e.Derived || e.DerivationRule != correlation.TerminalMethod || e.Data["support_status"] != want || e.Data["indexed_receipt_records"] != n {
			t.Fatal(e)
		}
	}
}

func TestClaudeSequenceLensRequiresBothSteps(t *testing.T) {
	db := newLensTestDB(t)
	add := func(id, from, to, kind, source string) {
		t.Helper()
		if _, err := db.Exec("INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES (?,'run-lens',?,?,?,?, 'now')",
			correlation.ClaudeSequenceEdgePrefix+id, from, to, kind, source); err != nil {
			t.Fatal(err)
		}
	}
	add("association", "call", "runtime_event/shell", "agent_syscall", "second")
	add("proof-last", "runtime_event/first", "runtime_event/second", correlation.NativeShellProofType, "exit")
	for _, id := range []string{"client", "shell", "first", "second"} {
		insertLensEvent(t, db, id, "execve", "{}", "now")
	}
	for _, stage := range []string{"missing first", "missing exit", "complete"} {
		switch stage {
		case "missing exit":
			add("proof-first", "runtime_event/shell", "runtime_event/first", correlation.NativeShellProofType, "client")
		case "complete":
			insertLensEvent(t, db, "exit", "process_exit", "{}", "now")
		}
		edges, err := graphLensEdges(db, "run-lens")
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(edges, func(e GraphLensEdge) bool { return e.EdgeType == "agent_syscall" })
		if i < 0 {
			t.Fatal("missing shell link")
		}
		e := edges[i]
		if stage != "complete" {
			if e.Data["support_status"] != "launcher_proof_missing_or_ambiguous" {
				t.Fatalf("partial sequence presented as complete: %s", stage)
			}
		} else if !slices.Equal(e.EvidenceRefs, []string{"call", "runtime_event/shell", "runtime_event/second", "runtime_event/first", "runtime_event/exit", "runtime_event/client"}) {
			t.Fatal(e.EvidenceRefs)
		}
	}
}

func TestClaudeShellLensRequiresPersistedSupport(t *testing.T) {
	for prefix, rule := range map[string]string{
		correlation.ClaudeShellEdgePrefix:     correlation.ClaudeShellMethod,
		correlation.ClaudeCommittedEdgePrefix: correlation.ClaudeCommittedMethod,
		correlation.ClaudeParallelEdgePrefix:  correlation.ClaudeParallelMethod,
		correlation.ClaudeSearchEdgePrefix:    correlation.ClaudeSearchMethod,
		correlation.ClaudeScriptEdgePrefix:    correlation.ClaudeScriptMethod,
		correlation.ClaudeInstalledEdgePrefix: correlation.ClaudeInstalledMethod,
	} {
		t.Run(rule, func(t *testing.T) { checkShellLens(t, prefix, rule) })
	}
}

func checkShellLens(t *testing.T, prefix, rule string) {
	db := newLensTestDB(t)
	fn := func(id, from, to, kind, source string) {
		t.Helper()
		if _, err := db.Exec("INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES (?,'run-lens',?,?,?,?, 'now')", prefix+id, from, to, kind, source); err != nil {
			t.Fatal(err)
		}
	}
	fn("association", "call", "runtime_event/effect", "agent_syscall", "child")
	for _, present := range []bool{false, true} {
		if present {
			fn("proof-chain", "runtime_event/shell", "runtime_event/child", correlation.NativeShellProofType, "client")
		}
		edges, err := graphLensEdges(db, "run-lens")
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(edges, func(e GraphLensEdge) bool { return e.ToID == "runtime_event/effect" })
		if i < 0 {
			t.Fatal("association missing")
		}
		e := edges[i]
		if !e.Derived || e.DerivationRule != rule {
			t.Fatal(e)
		}
		if present {
			if !slices.Equal(e.EvidenceRefs, []string{"call", "runtime_event/effect", "runtime_event/child", "runtime_event/shell", "runtime_event/client"}) {
				t.Fatal(e.EvidenceRefs)
			}
		} else if e.Data["support_status"] != "launcher_proof_missing_or_ambiguous" {
			t.Fatal("partial delivery silently claimed full support")
		}
	}
}
