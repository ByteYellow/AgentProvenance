package correlation

import (
	"database/sql"
	"encoding/json"
	"testing"

	_ "modernc.org/sqlite"
)

func TestResolveRuntimeHandoffPythonAndGo(t *testing.T) {
	// Two concurrent Python ThreadPoolExecutor workers open the EXACT same file.
	rA := RuntimeHandoffReceipt{
		Schema: RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
		RunID: "run-1", CallID: "call-A", Generation: 1, PID: 4200, WorkerTID: 4201,
		Operation: "open_read", Target: "/ws/config.json",
		SubmitNS: 100, WorkerEnterNS: 110, WorkerExitNS: 190, ReceiptID: "rcpt-A",
	}
	rB := RuntimeHandoffReceipt{
		Schema: RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
		RunID: "run-1", CallID: "call-B", Generation: 2, PID: 4200, WorkerTID: 4202,
		Operation: "open_read", Target: "/ws/config.json",
		SubmitNS: 102, WorkerEnterNS: 112, WorkerExitNS: 195, ReceiptID: "rcpt-B",
	}

	evA := RuntimeHandoffEvent{
		EventID: "ev-A", RunID: "run-1", PID: 4200, TID: 4201,
		Operation: "file_open", Target: "/ws/config.json", MonotonicNS: 150,
	}
	decA := ResolveRuntimeHandoff(evA, []RuntimeHandoffReceipt{rA, rB})
	if !decA.Matched || decA.Receipt.CallID != "call-A" || decA.Attribution.Grade != Bound {
		t.Fatalf("expected Bound to call-A, got %+v", decA)
	}

	evB := RuntimeHandoffEvent{
		EventID: "ev-B", RunID: "run-1", PID: 4200, TID: 4202,
		Operation: "file_open", Target: "/ws/config.json", MonotonicNS: 151,
	}
	decB := ResolveRuntimeHandoff(evB, []RuntimeHandoffReceipt{rA, rB})
	if !decB.Matched || decB.Receipt.CallID != "call-B" || decB.Attribution.Grade != Bound {
		t.Fatalf("expected Bound to call-B, got %+v", decB)
	}

	// Overlapping ambiguous receipts on the SAME worker TID must fail-closed to Ambiguous.
	rConflict := rA
	rConflict.CallID = "call-C"
	rConflict.Generation = 3
	decAmb := ResolveRuntimeHandoff(evA, []RuntimeHandoffReceipt{rA, rConflict})
	if decAmb.Matched || decAmb.Attribution.Grade != Ambiguous {
		t.Fatalf("expected Ambiguous on overlapping same-TID receipts, got %+v", decAmb)
	}

	// Go locked OS thread succeeds; unlocked Go goroutine (M:N migration risk) fails closed.
	goLocked := RuntimeHandoffReceipt{
		Schema: RuntimeHandoffSchema, Runtime: "go", Mode: "go_locked_thread",
		RunID: "run-1", CallID: "call-go-1", Generation: 10, PID: 5000, WorkerTID: 5005,
		LockedOSThread: true, Operation: "open_write", Target: "/ws/out.txt",
		WorkerEnterNS: 300, WorkerExitNS: 400, ReceiptID: "rcpt-go-1",
	}
	evGo := RuntimeHandoffEvent{
		EventID: "ev-go", RunID: "run-1", PID: 5000, TID: 5005,
		Operation: "file_open", Target: "/ws/out.txt", MonotonicNS: 350,
	}
	decGo := ResolveRuntimeHandoff(evGo, []RuntimeHandoffReceipt{goLocked})
	if !decGo.Matched || decGo.Attribution.Grade != Bound || decGo.Receipt.CallID != "call-go-1" {
		t.Fatalf("expected Bound for locked Go thread, got %+v", decGo)
	}

	goUnbound := goLocked
	goUnbound.LockedOSThread = false
	goUnbound.Mode = "go_unbound"
	decUnbound := ResolveRuntimeHandoff(evGo, []RuntimeHandoffReceipt{goUnbound})
	if decUnbound.Matched || decUnbound.Attribution.Grade != Unknown {
		t.Fatalf("expected Unknown fail-closed for unbound Go goroutine, got %+v", decUnbound)
	}
}

func TestVerifyRuntimeHandoffDowngradesWhenReceiptRemoved(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(`CREATE TABLE events (id TEXT PRIMARY KEY, run_id TEXT, process_id TEXT, pid INTEGER, event_type TEXT, payload TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	rcpt := RuntimeHandoffReceipt{
		Schema: RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
		RunID: "r1", CallID: "c1", Generation: 1, PID: 700, WorkerTID: 701,
		Operation: "open_write", Target: "/ws/a.py", WorkerEnterNS: 1000, WorkerExitNS: 2000,
	}
	rcptJSON, _ := json.Marshal(rcpt)
	evJSON := `{"tid":701,"path":"/ws/a.py","monotonic_ns":1500}`
	_, err = db.Exec(`INSERT INTO events VALUES ('rcpt-1','r1','boot:700:1',700,?,?)`, RuntimeHandoffEventType, string(rcptJSON))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO events VALUES ('ev-1','r1','boot:700:1',700,'file_open',?)`, evJSON)
	if err != nil {
		t.Fatal(err)
	}

	got := VerifyRuntimeHandoff(db, "r1", "ev-1", "c1", "rcpt-1")
	if got.Grade != Inferred || len(got.Hops) != 2 || got.Hops[0].Origin != Harness || got.Hops[1].Grade != Verified {
		t.Fatalf("expected Inferred/Harness for unpinned external receipt, got %+v", got)
	}

	// Recording a trusted local pin promotes hop 1 to Bound / Executor.
	if _, err = db.Exec(RuntimeHandoffPinDDL); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO local_runtime_t2_pins(run_id,event_id,sha256) VALUES ('r1','rcpt-1',?)`, RuntimeHandoffDigest(rcptJSON)); err != nil {
		t.Fatal(err)
	}
	got = VerifyRuntimeHandoff(db, "r1", "ev-1", "c1", "rcpt-1")
	if got.Grade != Bound || len(got.Hops) != 2 || got.Hops[0].Origin != Executor || got.Hops[1].Grade != Verified {
		t.Fatalf("expected Bound+Verified with valid local pin, got %+v", got)
	}

	// Tampering with pin digest must fail closed to Unknown.
	if _, err = db.Exec(`UPDATE local_runtime_t2_pins SET sha256='0000' WHERE event_id='rcpt-1'`); err != nil {
		t.Fatal(err)
	}
	got = VerifyRuntimeHandoff(db, "r1", "ev-1", "c1", "rcpt-1")
	if got.Grade != Unknown {
		t.Fatalf("expected Unknown on tampered pin digest, got %+v", got)
	}

	// Selective export drops receipt event -> must downgrade to Unknown.
	if _, err = db.Exec(`DELETE FROM events WHERE id='rcpt-1'`); err != nil {
		t.Fatal(err)
	}
	got = VerifyRuntimeHandoff(db, "r1", "ev-1", "c1", "rcpt-1")
	if got.Grade != Unknown {
		t.Fatalf("expected Unknown after stripping receipt, got %+v", got)
	}
}
