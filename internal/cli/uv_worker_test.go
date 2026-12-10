package cli

import "testing"

func TestUVWorkerCmdExposesPreloadFlag(t *testing.T) {
	dataDir := ".agentprov"
	cmd := uvWorkerCmd(&dataDir)
	f := cmd.Flags().Lookup("preload")
	if f == nil {
		t.Fatal("expected --preload flag on telemetry node-worker")
	}
	if f.DefValue != "false" {
		t.Fatalf("expected --preload default false, got %q", f.DefValue)
	}
}
