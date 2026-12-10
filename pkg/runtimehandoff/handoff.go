// Package runtimehandoff provides public in-process T2 execution handoff
// receipts for Go runtimes. ExecuteBound pins the goroutine to a single OS
// thread via runtime.LockOSThread and records the native OS TID, monotonic
// bracket, and unique generation so downstream eBPF/OS events bind fail-closed
// without guessing across Go M:N goroutine thread migration.
package runtimehandoff

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"runtime/pprof"
	"sync"
	"sync/atomic"
)

// Schema is the wire schema identifier for Go/Python in-process T2 handoff receipts.
const Schema = "agentprov.runtime_t2_handoff/v1"

// Receipt captures an in-process T2 dispatch handoff from a Go runtime.
type Receipt struct {
	Schema         string `json:"schema"`
	Runtime        string `json:"runtime"` // "go"
	Mode           string `json:"mode"`    // "go_locked_thread" | "go_unbound"
	RunID          string `json:"run_id"`
	SessionID      string `json:"session_id,omitempty"`
	CallID         string `json:"call_id"`
	RequestID      string `json:"request_id,omitempty"`
	Generation     uint64 `json:"generation"`
	ProcessID      string `json:"process_id,omitempty"`
	PID            int    `json:"pid"`
	SubmitTID      uint64 `json:"submit_tid,omitempty"`
	WorkerTID      uint64 `json:"worker_tid"`
	LockedOSThread bool   `json:"locked_os_thread,omitempty"`
	GoroutineLabel string `json:"goroutine_label,omitempty"`
	Operation      string `json:"operation,omitempty"`
	Target         string `json:"target,omitempty"`
	SubmitNS       uint64 `json:"submit_ns,omitempty"`
	WorkerEnterNS  uint64 `json:"worker_enter_ns"`
	WorkerExitNS   uint64 `json:"worker_exit_ns"`
	ReceiptID      string `json:"receipt_id,omitempty"`
}

type ctxKey struct{}

// ToolCallContext carries logical tool-call identity through Go context.Context.
type ToolCallContext struct {
	RunID     string
	SessionID string
	CallID    string
	RequestID string
	ProcessID string
}

// WithToolCall attaches logical tool-call identity to ctx.
func WithToolCall(ctx context.Context, tc ToolCallContext) context.Context {
	return context.WithValue(ctx, ctxKey{}, tc)
}

// ToolCallFromContext extracts logical tool-call identity if present.
func ToolCallFromContext(ctx context.Context) (ToolCallContext, bool) {
	if ctx == nil {
		return ToolCallContext{}, false
	}
	tc, ok := ctx.Value(ctxKey{}).(ToolCallContext)
	return tc, ok && tc.CallID != ""
}

// Sink receives emitted Go runtime T2 handoff receipts.
type Sink interface {
	Emit(Receipt) error
}

// MemorySink collects receipts in memory (concurrency-safe, useful for tests).
type MemorySink struct {
	mu       sync.Mutex
	receipts []Receipt
}

func (m *MemorySink) Emit(r Receipt) error {
	m.mu.Lock()
	m.receipts = append(m.receipts, r)
	m.mu.Unlock()
	return nil
}

func (m *MemorySink) Receipts() []Receipt {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Receipt, len(m.receipts))
	copy(out, m.receipts)
	return out
}

// JSONLSink appends receipts to a JSONL file (concurrency-safe, mode 0600, O_NOFOLLOW).
type JSONLSink struct {
	mu   sync.Mutex
	path string
}

func NewJSONLSink(path string) *JSONLSink { return &JSONLSink{path: path} }

func (j *JSONLSink) Emit(r Receipt) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := openAppendNoFollow(j.path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(raw)
	return err
}

var genCounter atomic.Uint64

// ExecuteBound runs fn pinned to a single OS thread (runtime.LockOSThread) with
// pprof goroutine labels and emits an agentprov.runtime_t2_handoff/v1 receipt
// if ctx carries a ToolCallContext. If ctx has no tool call, fn runs normally
// and no receipt is emitted (fail-closed).
func ExecuteBound(ctx context.Context, sink Sink, operation, target string, fn func(context.Context) error) error {
	tc, ok := ToolCallFromContext(ctx)
	if !ok || sink == nil {
		return fn(ctx)
	}
	submitTID := currentNativeTID()
	submitNS := monotonicNowNS()
	gen := genCounter.Add(1)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	workerTID := currentNativeTID()
	enterNS := monotonicNowNS()
	var fnErr error
	pprof.Do(ctx, pprof.Labels("agentprov_call", tc.CallID, "agentprov_run", tc.RunID), func(labeled context.Context) {
		fnErr = fn(labeled)
	})
	exitNS := monotonicNowNS()
	if exitNS < enterNS {
		exitNS = enterNS
	}
	reqID := tc.RequestID
	if reqID == "" {
		reqID = tc.CallID
	}
	_ = sink.Emit(Receipt{
		Schema:         Schema,
		Runtime:        "go",
		Mode:           "go_locked_thread",
		RunID:          tc.RunID,
		SessionID:      tc.SessionID,
		CallID:         tc.CallID,
		RequestID:      reqID,
		Generation:     gen,
		ProcessID:      tc.ProcessID,
		PID:            os.Getpid(),
		SubmitTID:      submitTID,
		WorkerTID:      workerTID,
		LockedOSThread: true,
		GoroutineLabel: "agentprov_call=" + tc.CallID,
		Operation:      operation,
		Target:         target,
		SubmitNS:       submitNS,
		WorkerEnterNS:  enterNS,
		WorkerExitNS:   exitNS,
	})
	return fnErr
}

// ExecuteUnbound runs fn WITHOUT pinning the OS thread, explicitly marking
// locked_os_thread=false so correlation fails closed on M:N migration risk.
func ExecuteUnbound(ctx context.Context, sink Sink, operation, target string, fn func(context.Context) error) error {
	tc, ok := ToolCallFromContext(ctx)
	if !ok || sink == nil {
		return fn(ctx)
	}
	submitTID := currentNativeTID()
	submitNS := monotonicNowNS()
	gen := genCounter.Add(1)
	enterNS := monotonicNowNS()
	fnErr := fn(ctx)
	exitNS := monotonicNowNS()
	if exitNS < enterNS {
		exitNS = enterNS
	}
	_ = sink.Emit(Receipt{
		Schema:         Schema,
		Runtime:        "go",
		Mode:           "go_unbound",
		RunID:          tc.RunID,
		SessionID:      tc.SessionID,
		CallID:         tc.CallID,
		RequestID:      tc.CallID,
		Generation:     gen,
		ProcessID:      tc.ProcessID,
		PID:            os.Getpid(),
		SubmitTID:      submitTID,
		WorkerTID:      currentNativeTID(),
		LockedOSThread: false,
		Operation:      operation,
		Target:         target,
		SubmitNS:       submitNS,
		WorkerEnterNS:  enterNS,
		WorkerExitNS:   exitNS,
	})
	return fnErr
}
