package hooksbridge

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestRuntimeT2HandoffEndToEndAndSelectiveExportDowngrade(t *testing.T) {
	db, err := store.Open(store.ResolvePaths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	// Persist two concurrent Python ThreadPoolExecutor receipts + one unbound Go receipt.
	rcptIDs, err := IngestRuntimeHandoffReceipts(tx, []correlation.RuntimeHandoffReceipt{
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
			RunID: "run-t2-e2e", SessionID: "sess-1", CallID: "call-py-A", Generation: 1,
			ProcessID: "boot:9000:1", PID: 9000, WorkerTID: 9001,
			Operation: "open_write", Target: "/ws/shared.txt",
			SubmitNS: 100, WorkerEnterNS: 110, WorkerExitNS: 200,
		},
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
			RunID: "run-t2-e2e", SessionID: "sess-1", CallID: "call-py-B", Generation: 2,
			ProcessID: "boot:9000:1", PID: 9000, WorkerTID: 9002,
			Operation: "open_write", Target: "/ws/shared.txt",
			SubmitNS: 101, WorkerEnterNS: 112, WorkerExitNS: 205,
		},
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "go", Mode: "go_unbound",
			RunID: "run-t2-e2e", SessionID: "sess-1", CallID: "call-go-unbound", Generation: 3,
			ProcessID: "boot:9100:1", PID: 9100, WorkerTID: 9101, LockedOSThread: false,
			Operation: "open_read", Target: "/ws/secret.txt",
			SubmitNS: 300, WorkerEnterNS: 310, WorkerExitNS: 400,
		},
	})
	if err != nil || len(rcptIDs) != 3 {
		t.Fatalf("ingest receipts: %v (ids=%v)", err, rcptIDs)
	}

	// Insert matching OS file_open events on the exact same shared file for both Python workers + Go unbound.
	for _, ev := range []struct {
		id, proc, payload string
		pid               int
	}{
		{"ev-py-A", "boot:9000:1", `{"origin":"local","cgroup_id":"cg-t2","tid":9001,"path":"/ws/shared.txt","monotonic_ns":150}`, 9000},
		{"ev-py-B", "boot:9000:1", `{"origin":"local","cgroup_id":"cg-t2","tid":9002,"path":"/ws/shared.txt","monotonic_ns":151}`, 9000},
		{"ev-go-u", "boot:9100:1", `{"origin":"local","cgroup_id":"cg-t2","tid":9101,"path":"/ws/secret.txt","monotonic_ns":350}`, 9100},
	} {
		if _, err := tx.Exec(
			`INSERT INTO events(id,run_id,session_id,pid,tgid,process_id,cgroup_id,source,event_type,payload,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			ev.id, "run-t2-e2e", "sess-1", ev.pid, ev.pid, ev.proc, "cg-t2", "agentprov_ebpf", "file_open", ev.payload, now,
		); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	rep, err := CorrelateSyscallsWithReport(db, "run-t2-e2e")
	if err != nil {
		t.Fatal(err)
	}
	if rep.RuntimeT2Edges != 2 {
		t.Fatalf("expected 2 bound runtime T2 edges (unbound Go excluded), got %+v", rep)
	}

	// Verify telemetry readback preserves Bound + Verified for ev-py-A and ev-py-B.
	cr, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run-t2-e2e"})
	if err != nil {
		t.Fatal(err)
	}
	grades := map[string]correlation.Grade{}
	for _, item := range cr.Items {
		if item.Attribution.Grade != "" {
			grades[item.Event.ID] = item.Attribution.Grade
		}
	}
	if grades["ev-py-A"] != correlation.Bound || grades["ev-py-B"] != correlation.Bound {
		t.Fatalf("expected Bound for ev-py-A and ev-py-B, got %+v", grades)
	}
	if grades["ev-go-u"] == correlation.Bound || grades["ev-go-u"] == correlation.Verified {
		t.Fatalf("unbound Go event must never be Bound/Verified, got %s", grades["ev-go-u"])
	}

	// Simulate selective export stripping rcptIDs[0] -> ev-py-A must automatically downgrade to Unknown.
	if _, err := db.Exec(`DELETE FROM events WHERE id=?`, rcptIDs[0]); err != nil {
		t.Fatal(err)
	}
	cr2, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run-t2-e2e"})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range cr2.Items {
		if item.Event.ID == "ev-py-A" && item.Attribution.Grade != correlation.Unknown {
			t.Fatalf("expected ev-py-A to downgrade to Unknown after receipt removal, got %+v", item.Attribution)
		}
	}
}

func TestRuntimeT2UnpinnedExternalImportCapsAtInferred(t *testing.T) {
	db, err := store.Open(store.ResolvePaths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := IngestRuntimeHandoffReceiptsWithPin(tx, []correlation.RuntimeHandoffReceipt{
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
			RunID: "run-t2-ext", SessionID: "sess-ext", CallID: "call-ext", Generation: 1,
			ProcessID: "boot:9200:1", PID: 9200, WorkerTID: 9201,
			Operation: "open_read", Target: "/ws/ext.txt",
			SubmitNS: 100, WorkerEnterNS: 110, WorkerExitNS: 200,
		},
	}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(
		`INSERT INTO events(id,run_id,session_id,pid,tgid,process_id,cgroup_id,source,event_type,payload,created_at)
		 VALUES('ev-ext','run-t2-ext','sess-ext',9200,9200,'boot:9200:1','cg-ext','agentprov_ebpf','file_open',?,?)`,
		`{"origin":"local","cgroup_id":"cg-ext","tid":9201,"path":"/ws/ext.txt","monotonic_ns":150}`, now,
	); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rep, err := CorrelateSyscallsWithReport(db, "run-t2-ext"); err != nil || rep.RuntimeT2Edges != 1 {
		t.Fatalf("correlate external import: %+v %v", rep, err)
	}
	cr, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run-t2-ext"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range cr.Items {
		if item.Event.ID == "ev-ext" {
			found = true
			if item.Attribution.Grade != correlation.Inferred {
				t.Fatalf("unpinned external import must cap at Inferred, got %+v", item.Attribution)
			}
			if len(item.Attribution.Hops) < 1 || item.Attribution.Hops[0].Origin != correlation.Harness {
				t.Fatalf("expected Harness origin on unpinned hop 0, got %+v", item.Attribution.Hops)
			}
		}
	}
	if !found {
		t.Fatal("missing ev-ext in correlation report")
	}
}

func TestRuntimeT2MatchesWrappedNativeEBPFFileWriteAndStringMonotonicNS(t *testing.T) {
	db, err := store.Open(store.ResolvePaths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := store.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	if _, err := IngestRuntimeHandoffReceipts(tx, []correlation.RuntimeHandoffReceipt{
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
			RunID: "run-t2-real", SessionID: "sess-real", CallID: "call-real-1", Generation: 7,
			ProcessID: "boot:9500:1", PID: 9500, WorkerTID: 9501,
			Operation: "open_write", Target: "/ws/out.txt",
			SubmitNS: 235816962000, WorkerEnterNS: 235816962100, WorkerExitNS: 235816962900,
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Real Linux eBPF sensor payloads are wrapped under {"raw": ...} with string monotonic_ns
	// and write opens are classified as event_type = "file_write".
	wrappedPayload := `{"raw":{"origin":"local","cgroup_id":"cg-real","tid":"9501","path":"/ws/out.txt","monotonic_ns":"235816962379"},"correlation":{"status":"unresolved"}}`
	if _, err := tx.Exec(
		`INSERT INTO events(id,run_id,session_id,pid,tgid,process_id,cgroup_id,source,event_type,payload,created_at)
		 VALUES('ev-real-write','run-t2-real','sess-real',9500,9500,'boot:9500:1','cg-real','agentprov_ebpf','file_write',?,?)`,
		wrappedPayload, now,
	); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rep, err := CorrelateSyscallsWithReport(db, "run-t2-real")
	if err != nil || rep.RuntimeT2Edges != 1 {
		t.Fatalf("expected 1 bound runtime T2 edge for wrapped eBPF file_write, got %+v err=%v", rep, err)
	}
	cr, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run-t2-real"})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range cr.Items {
		if item.Event.ID == "ev-real-write" {
			if item.Attribution.Grade != correlation.Bound {
				t.Fatalf("expected Bound for wrapped eBPF file_write, got %+v", item.Attribution)
			}
			return
		}
	}
	t.Fatal("missing ev-real-write in correlation report")
}

func TestRuntimeT2RealIngestJSONLEndToEndParity(t *testing.T) {
	root := t.TempDir()
	paths, err := store.Init(filepath.Join(root, ".agentprov"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const runID = "run-t2-pipeline"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(
		`INSERT INTO tool_calls(id,run_id,session_id,command,status,created_at,started_at,ended_at) VALUES(?,?,?,?,?,?,?,?)`,
		"call-pipe-1", runID, "sess-pipe", "python_worker", "completed", now, now, now,
	); err != nil {
		t.Fatal(err)
	}

	// Simulate real Linux eBPF sensor wire JSONL (wrapped on ingest into {"raw":...},
	// write open -> event_type="file_write", string monotonic_ns).
	wirePath := filepath.Join(root, "sensor.jsonl")
	wireLine := `{"event_type":"file_open","source":"agentprov_ebpf","pid":9600,"tgid":9600,"tid":9601,"process_id":"boot:9600:1","cgroup_id":"cg-pipe","path":"/ws/report.md","mode":"write","comm":"python3","monotonic_ns":"444555666777","timestamp":"` + now + `"}` + "\n"
	if err := os.WriteFile(wirePath, []byte(wireLine), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := telemetry.IngestJSONL(db, telemetry.JSONLIngestOptions{
		Format: "native",
		Path:   wirePath,
		RunID:  runID,
	})
	if err != nil || res.Ingested != 1 {
		t.Fatalf("IngestJSONL: %+v err=%v", res, err)
	}

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := IngestRuntimeHandoffReceiptsWithPin(tx, []correlation.RuntimeHandoffReceipt{
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
			RunID: runID, SessionID: "sess-pipe", CallID: "call-pipe-1", Generation: 11,
			ProcessID: "boot:9600:1", PID: 9600, WorkerTID: 9601,
			Operation: "open_write", Target: "/ws/report.md",
			SubmitNS: 444555666000, WorkerEnterNS: 444555666100, WorkerExitNS: 444555666999,
		},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	rep, err := CorrelateSyscallsWithReport(db, runID)
	if err != nil || rep.RuntimeT2Edges != 1 {
		t.Fatalf("CorrelateSyscallsWithReport: %+v err=%v", rep, err)
	}

	crTel, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: runID})
	if err != nil {
		t.Fatal(err)
	}
	crHB, err := BuildEventCorrelationReport(t.Context(), db, telemetry.CorrelationReportOptions{RunID: runID})
	if err != nil {
		t.Fatal(err)
	}
	page, err := telemetry.ListEventsPage(db, telemetry.ListOptions{Filter: telemetry.Filter{RunID: runID, Type: "file_write"}, Limit: 10})
	if err != nil || len(page.Events) != 1 {
		t.Fatalf("ListEventsPage: %+v err=%v", page, err)
	}
	if err := telemetry.AttachAttribution(db, page.Events); err != nil {
		t.Fatal(err)
	}

	var telItem, hbItem *telemetry.CorrelationEvidence
	for i := range crTel.Items {
		if crTel.Items[i].Event.Type == "file_write" {
			telItem = &crTel.Items[i]
		}
	}
	for i := range crHB.Items {
		if crHB.Items[i].Event.Type == "file_write" {
			hbItem = &crHB.Items[i]
		}
	}
	if telItem == nil || hbItem == nil || page.Events[0].Attribution == nil {
		t.Fatalf("missing file_write across readback layers: tel=%v hb=%v attach=%v", telItem, hbItem, page.Events[0].Attribution)
	}
	if telItem.Attribution.Grade != correlation.Bound || telItem.Attribution.Mechanism != correlation.MechanismInProcess || telItem.Match.Status != "resolved" || telItem.ResolvedContext.ToolCallID != "call-pipe-1" {
		t.Fatalf("telemetry readback mismatch: grade=%s mech=%s match=%+v ctx=%+v", telItem.Attribution.Grade, telItem.Attribution.Mechanism, telItem.Match, telItem.ResolvedContext)
	}
	if hbItem.Attribution.Grade != telItem.Attribution.Grade || hbItem.Match.Status != telItem.Match.Status || page.Events[0].Attribution.Grade != telItem.Attribution.Grade || page.Events[0].Attribution.Mechanism != telItem.Attribution.Mechanism {
		t.Fatalf("cross-layer parity mismatch: tel=%+v hb=%+v attach=%+v", telItem.Attribution, hbItem.Attribution, page.Events[0].Attribution)
	}
}
