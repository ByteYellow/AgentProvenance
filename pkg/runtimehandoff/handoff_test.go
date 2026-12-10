package runtimehandoff_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/byteyellow/agentprovenance/pkg/runtimehandoff"
)

func TestPublicRuntimeHandoffExecuteBoundAndJSONLSink(t *testing.T) {
	dir := t.TempDir()
	sinkPath := filepath.Join(dir, "t2.jsonl")
	sink := runtimehandoff.NewJSONLSink(sinkPath)

	ctx := runtimehandoff.WithToolCall(context.Background(), runtimehandoff.ToolCallContext{
		RunID:     "run-pub",
		SessionID: "sess-pub",
		CallID:    "call-pub-1",
	})
	if err := runtimehandoff.ExecuteBound(ctx, sink, "open_write", "/tmp/a.txt", func(context.Context) error {
		return nil
	}); err != nil {
		t.Fatalf("ExecuteBound: %v", err)
	}
	info, err := os.Stat(sinkPath)
	if err != nil {
		t.Fatalf("stat sink: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}

	// Symlink sink must be rejected by O_NOFOLLOW on unix.
	linkPath := filepath.Join(dir, "evil-link.jsonl")
	target := filepath.Join(dir, "victim.txt")
	_ = os.WriteFile(target, []byte("keep"), 0o600)
	if err := os.Symlink(target, linkPath); err == nil {
		if err := runtimehandoff.NewJSONLSink(linkPath).Emit(runtimehandoff.Receipt{Schema: runtimehandoff.Schema}); err == nil {
			t.Fatalf("expected symlink sink emit to fail with O_NOFOLLOW")
		}
	}
}
