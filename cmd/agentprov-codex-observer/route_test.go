package main

import (
	"encoding/json"
	"testing"
)

func TestCleanupOnlyAfterConfirmedNativeExit(t *testing.T) {
	w := &worker{receipt: observation{Handle: "21"}}
	for _, input := range []string{`{"method":"process/exited","params":{"processId":"22","seq":5,"exitCode":0}}`, `{"method":"process/exited","params":{"processId":"21","seq":5}}`, `{"method":"process/exited","id":2,"params":{"processId":"21","seq":3,"exitCode":0}}`} {
		if exit, closed := terminalNotice(w, []byte(input)); exit != 0 || closed != 0 {
			t.Fatal("unconfirmed exit")
		}
	}
	exit, closed := terminalNotice(w, []byte(`{"method":"process/exited","params":{"processId":"21","seq":4,"exitCode":0}}`))
	done := exit == 4 && closed == 0
	if !done || invalidation("process/terminate", false, done) != "" || invalidation("process/write", false, false) != "execution_modified" ||
		invalidation("process/start", true, done) != "handle_reused" || invalidation("process/read", false, false) != "" {
		t.Fatal("lost execution boundary")
	}
}

func TestClosedSlotsPreserveLateReadsAndSharedRoutes(t *testing.T) {
	r := routes{workers: map[string]*worker{}, limit: 1, ready: true}
	send := func(method, h string) *worker {
		w, _, _ := r.pick(method, h, json.RawMessage("1"), func(string, json.RawMessage) (*worker, error) {
			return &worker{receipt: observation{Handle: h}}, nil
		})
		return w
	}
	first := send("process/start", "10")
	first.exited.Store(true)
	if send("process/start", "11") != nil {
		t.Fatal("exit with pending output prematurely released the slot")
	}
	if a, b := terminalNotice(first, []byte(`{"method":"process/closed","params":{"processId":"11","seq":3}}`)); a != 0 || b != 0 {
		t.Fatal("other handle closed the slot")
	}
	first.finished.Store(true)
	if send("process/start", "11") != nil {
		t.Fatal("a previously shared handle switched owners")
	}
	next := send("process/start", "12")
	if next == nil || next == first || send("process/read", "10") != first || send("process/read", "12") != next {
		t.Fatal("a late read lost its original owner")
	}
}

func TestStockRequestsKeepTheirOwner(t *testing.T) {
	r := routes{workers: map[string]*worker{}, limit: 2, ready: true}
	spawn := func(string, json.RawMessage) (*worker, error) { return &worker{}, nil }
	send := func(method, handle string) (*worker, bool) {
		t.Helper()
		w, newStart, _ := r.pick(method, handle, json.RawMessage("1"), spawn)
		return w, newStart
	}
	a, fa := send("process/start", "123-1f86cb11-dc07-49d6-b703-84d4bc56c405")
	b, fb := send("process/start", "987")
	if a == nil || b == nil || a == b || !fa || !fb {
		t.Fatal("different native starts must get dedicated stock peers")
	}
	for _, method := range []string{"process/read", "process/write", "process/signal", "process/terminate"} {
		if w, _ := send(method, "987"); w != b {
			t.Fatalf("misrouted %s", method)
		}
	}
	if w, newStart := send("process/start", "987"); w != b || newStart {
		t.Fatal("duplicate start received a second execution route")
	}
	if w, _ := send("process/start", "999"); w != nil {
		t.Fatal("budget should preserve the shared stock route")
	}
	if w, _ := send("fs/getMetadata", "987"); w != nil {
		t.Fatal("filesystem request escaped the original session")
	}
}

func TestObserverDoesNotCreateOwnersForUnusableHandles(t *testing.T) {
	for _, s := range []string{"", "0", "012", "12-wrong", "12-1f86cb11-dc07-09d6-b703-84d4bc56c405", "2147483648"} {
		if _, ok := logicalHandle(s); ok {
			t.Errorf("accepted %q", s)
		}
	}
	r := routes{workers: map[string]*worker{}, limit: 1}
	w, _, _ := r.pick("process/start", "123", json.RawMessage("1"), func(string, json.RawMessage) (*worker, error) { t.Fatal("uninitialized session"); return nil, nil })
	if w != nil {
		t.Fatal("changed stock routing")
	}
}

func TestExcessFinishedWorkersAreEvictedAndMarkedReaped(t *testing.T) {
	r := routes{workers: map[string]*worker{}, limit: 1, ready: true}
	spawn := func(h string, _ json.RawMessage) (*worker, error) {
		return &worker{receipt: observation{Handle: h}}, nil
	}
	var made []*worker
	for _, h := range []string{"10", "11", "12", "13"} {
		w, ok, _ := r.pick("process/start", h, json.RawMessage("1"), spawn)
		if !ok || w == nil {
			t.Fatalf("failed to allocate worker for %s", h)
		}
		w.finished.Store(true)
		made = append(made, w)
	}
	if !made[0].reaped.Load() {
		t.Fatal("expected oldest finished worker beyond 2*limit to be evicted and marked reaped")
	}
	if r.workers["10"] != nil {
		t.Fatal("expected evicted handle 10 to be removed from active worker map")
	}
	if len(r.workers) > 3 {
		t.Fatalf("expected bounded retained finished workers, got %d", len(r.workers))
	}
}
