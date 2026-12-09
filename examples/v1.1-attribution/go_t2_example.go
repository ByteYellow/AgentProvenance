//go:build ignore

// Example: Go T2 locked-OS-thread handoff receipt emission vs. fail-closed unbound goroutine.
//
// Run:
//
//	go run examples/v1.1-attribution/go_t2_example.go /tmp/go-t2.jsonl
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/byteyellow/agentprovenance/internal/runtimehandoff"
)

func main() {
	outPath := "/tmp/go-t2.jsonl"
	if len(os.Args) > 1 {
		outPath = os.Args[1]
	}
	_ = os.Remove(outPath)
	sink := runtimehandoff.NewJSONLSink(outPath)

	dir, err := os.MkdirTemp("", "go-t2-example-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdirtemp: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	target := filepath.Join(dir, "output.txt")

	// 1. Locked OS thread: eligible for Bound / Executor + Verified / Independent attribution.
	ctxBound := runtimehandoff.WithToolCall(context.Background(), runtimehandoff.ToolCallContext{
		RunID:     "run-demo",
		SessionID: "sess-go",
		CallID:    "call-go-locked",
	})
	if err := runtimehandoff.ExecuteBound(ctxBound, sink, "open_write", target, func(_ context.Context) error {
		return os.WriteFile(target, []byte("locked-thread write\n"), 0o600)
	}); err != nil {
		fmt.Fprintf(os.Stderr, "locked handoff: %v\n", err)
		os.Exit(1)
	}

	// 2. Unlocked M:N goroutine: explicitly recorded as go_unbound (fails closed to Unknown).
	ctxUnbound := runtimehandoff.WithToolCall(context.Background(), runtimehandoff.ToolCallContext{
		RunID:     "run-demo",
		SessionID: "sess-go",
		CallID:    "call-go-unbound",
	})
	if err := runtimehandoff.ExecuteUnbound(ctxUnbound, sink, "open_read", target, func(_ context.Context) error {
		_, rerr := os.ReadFile(target)
		return rerr
	}); err != nil {
		fmt.Fprintf(os.Stderr, "unbound handoff: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("wrote Go T2 handoff receipts (locked + fail-closed unbound) to %s\n", outPath)
}
