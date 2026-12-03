package main

import (
	"encoding/json"
	"testing"
)

func TestCleanupOnlyAfterConfirmedNativeExit(t *testing.T) {
	w := &worker{receipt: observation{Handle: "21"}}
	for _, input := range []string{`{"method":"process/exited","params":{"processId":"22","seq":5,"exitCode":0}}`, `{"method":"process/exited","params":{"processId":"21","seq":5}}`, `{"method":"process/exited","id":2,"params":{"processId":"21","seq":3,"exitCode":0}}`} {
		if observedExit(w, []byte(input)) {
			t.Fatal("unconfirmed exit")
		}
	}
	done := observedExit(w, []byte(`{"method":"process/exited","params":{"processId":"21","seq":4,"exitCode":0}}`))
	if !done || invalidation("process/terminate", false, done) != "" || invalidation("process/write", false, false) != "execution_modified" ||
		invalidation("process/start", true, done) != "handle_reused" || invalidation("process/read", false, false) != "" {
		t.Fatal("lost execution boundary")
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
