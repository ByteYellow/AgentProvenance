package runtimehandoff

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

func TestConcurrentGoBoundDisambiguatesAndUnboundFailsClosed(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared.txt")
	if err := os.WriteFile(shared, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}

	sink := &MemorySink{}
	// Unmarked call emits nothing.
	if err := ExecuteBound(context.Background(), sink, "open_read", shared, func(context.Context) error {
		_, err := os.ReadFile(shared)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(sink.Receipts()) != 0 {
		t.Fatalf("expected 0 receipts for unmarked call, got %d", len(sink.Receipts()))
	}

	type observedOp struct {
		callID string
		tid    uint64
		atNS   uint64
	}
	obs := make([]observedOp, 2)
	ready := make(chan struct{})
	var wg sync.WaitGroup
	var startGate sync.WaitGroup
	startGate.Add(2)

	for idx, callID := range []string{"go-call-A", "go-call-B"} {
		wg.Add(1)
		go func(i int, cid string) {
			defer wg.Done()
			ctx := WithToolCall(context.Background(), ToolCallContext{
				RunID: "run-go-t2", SessionID: "s-go", CallID: cid,
			})
			err := ExecuteBound(ctx, sink, "open_read", shared, func(context.Context) error {
				startGate.Done()
				<-ready
				obs[i] = observedOp{callID: cid, tid: currentNativeTID(), atNS: monotonicNowNS()}
				_, err := os.ReadFile(shared)
				return err
			})
			if err != nil {
				t.Errorf("call %s failed: %v", cid, err)
			}
		}(idx, callID)
	}
	startGate.Wait()
	close(ready)
	wg.Wait()

	receipts := sink.Receipts()
	if len(receipts) != 2 {
		t.Fatalf("expected 2 receipts, got %d", len(receipts))
	}
	if obs[0].tid == 0 || obs[1].tid == 0 || obs[0].tid == obs[1].tid {
		t.Fatalf("expected two distinct pinned OS threads, got %+v", obs)
	}
	for i, o := range obs {
		dec := c.ResolveRuntimeHandoff(c.RuntimeHandoffEvent{
			EventID: "ev-" + o.callID, RunID: "run-go-t2", PID: os.Getpid(),
			TID: o.tid, Operation: "file_open", Target: shared, MonotonicNS: o.atNS,
		}, receipts)
		if !dec.Matched || dec.Attribution.Grade != c.Bound || dec.Receipt.CallID != o.callID {
			t.Fatalf("op %d (%s): expected Bound to %s, got %+v", i, o.callID, o.callID, dec)
		}
	}

	// Negative control: ExecuteUnbound must fail-closed (never Bound).
	unboundSink := &MemorySink{}
	var uTID, uNS uint64
	ctxU := WithToolCall(context.Background(), ToolCallContext{RunID: "run-go-t2", CallID: "go-unbound"})
	if err := ExecuteUnbound(ctxU, unboundSink, "open_read", shared, func(context.Context) error {
		uTID = currentNativeTID()
		uNS = monotonicNowNS()
		_, err := os.ReadFile(shared)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	decU := c.ResolveRuntimeHandoff(c.RuntimeHandoffEvent{
		EventID: "ev-unbound", RunID: "run-go-t2", PID: os.Getpid(),
		TID: uTID, Operation: "file_open", Target: shared, MonotonicNS: uNS,
	}, unboundSink.Receipts())
	if decU.Matched || decU.Attribution.Grade != c.Unknown {
		t.Fatalf("expected Unknown fail-closed for ExecuteUnbound, got %+v", decU)
	}
}
