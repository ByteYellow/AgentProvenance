package provenance

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/store"
)

func TestGraphLensCheckedRuntimeHandoffEdges(t *testing.T) {
	paths, err := store.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const run = "run-lens-t2"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rcpt := correlation.RuntimeHandoffReceipt{
		Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
		RunID: run, CallID: "call-1", Generation: 1, ProcessID: "boot:5100:1", PID: 5100,
		WorkerTID: 5101, Operation: "open_write", Target: "/ws/out.py",
		SubmitNS: 100, WorkerEnterNS: 110, WorkerExitNS: 200,
	}
	rcptRaw, err := json.Marshal(rcpt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events(id,run_id,pid,tgid,process_id,source,event_type,payload,created_at) VALUES('rcpt-1',?,5100,5100,'boot:5100:1','runtime_t2_handoff',?,?,?)`,
		run, correlation.RuntimeHandoffEventType, string(rcptRaw), now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events(id,run_id,pid,tgid,process_id,source,event_type,payload,created_at) VALUES('ev-1',?,5100,5100,'boot:5100:1','agentprov_ebpf','file_open',?,?)`,
		run, `{"tid":5101,"path":"/ws/out.py","monotonic_ns":150}`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES(? , ?, 'call-1', 'runtime_event/ev-1', 'agent_syscall', 'rcpt-1', ?)`,
		correlation.RuntimeHandoffEdgePrefix+"1", run, now); err != nil {
		t.Fatal(err)
	}

	// Unpinned external receipt -> kept in lens at grade=inferred.
	edges, err := graphLensEdges(db, run)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 || edges[0].DerivationRule != correlation.RuntimeHandoffMethod || edges[0].Data["grade"] != correlation.Inferred {
		t.Fatalf("expected 1 inferred runtime_t2 edge, got %+v", edges)
	}

	// Pin locally -> promoted to grade=bound.
	if _, err := db.Exec(correlation.RuntimeHandoffPinDDL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO local_runtime_t2_pins(run_id,event_id,sha256) VALUES(?,?,?)`,
		run, "rcpt-1", correlation.RuntimeHandoffDigest(rcptRaw)); err != nil {
		t.Fatal(err)
	}
	edges, err = graphLensEdges(db, run)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 1 || edges[0].Data["grade"] != correlation.Bound {
		t.Fatalf("expected 1 bound runtime_t2 edge when pinned, got %+v", edges)
	}

	// Drop receipt -> edge must be stripped (fail closed).
	if _, err := db.Exec(`DELETE FROM events WHERE id='rcpt-1'`); err != nil {
		t.Fatal(err)
	}
	edges, err = graphLensEdges(db, run)
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 0 {
		t.Fatalf("expected stripped edge when receipt removed, got %+v", edges)
	}
}
