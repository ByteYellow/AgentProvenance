package telemetry

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/sensor"
	"github.com/byteyellow/agentprovenance/internal/store"
)

// The writer is a separate process: neither Close nor test cleanups can seal
// its last batch. Recovery must not require the original profile or a live lock.
func TestCompactSpoolWriterKilled(t *testing.T) {
	const key = "AGENTPROV_TEST_SPOOL_CHILD"
	if dir := os.Getenv(key); dir != "" {
		paths, err := store.Init(dir)
		if err != nil {
			t.Fatal(err)
		}
		db, err := store.Open(paths)
		if err != nil {
			t.Fatal(err)
		}
		n := nativeTestStream(t, db, paths, NativeStreamOptions{
			WorkspaceReadProfile: sensor.WorkspaceCompact,
			Ingest:               JSONLIngestOptions{WorkspaceReadRunID: "run-scope"},
		})
		row := workspaceTestFrame(t)
		if _, err = n.Write(row); err != nil {
			t.Fatal(err)
		}
		nativeWrite(t, n, "17", "/work/protected")
		if _, err = n.file.Write(row[:len(row)/2]); err != nil {
			t.Fatal(err)
		}
		if err = n.file.Sync(); err != nil {
			t.Fatal(err)
		}
		fmt.Println("durable")
		time.Sleep(time.Minute)
		t.Fatal("writer not interrupted")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCompactSpoolWriterKilled$")
	cmd.Env = append(os.Environ(), key+"="+dir)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(pipe)
	ready := scanner.Scan() && scanner.Text() == "durable"
	killErr := cmd.Process.Kill()
	err = cmd.Wait()
	if !ready || killErr != nil || err == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("writer ready=%v: %s, kill=%v wait=%v", ready, scanner.Text(), killErr, err)
	}
	paths, err := store.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 0; i < 2; i++ {
		n := nativeTestStream(t, db, paths, NativeStreamOptions{})
		if err = n.Process(32); err != nil {
			t.Fatal(err)
		}
		if err = n.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var total, protected, scoped int
	err = db.QueryRow("SELECT count(*), sum(payload LIKE '%/work/protected%'), sum(run_id='run-scope') FROM events").Scan(&total, &protected, &scoped)
	if err != nil || total != 2 || protected != 1 || scoped != 1 {
		t.Fatalf("total=%d protected=%d scoped=%d: %v", total, protected, scoped, err)
	}
	status, err := ReadNativeStreamStatus(db)
	if err != nil || status.Counters["dropped_partial_recovery"] != 1 || status.Counters["ingested"] != 2 {
		t.Fatalf("receipts: %+v %v", status, err)
	}
}
