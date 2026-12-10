//go:build linux && (amd64 || arm64)

package sensor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWorkspaceScopeWorker(t *testing.T) {
	name := os.Getenv("AGENTPROV_TEST_WORKSPACE_FILE")
	if name == "" {
		return
	}
	if _, err := io.ReadFull(os.Stdin, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != "witness\n" {
		t.Fatalf("read %q: %q, %v", name, b, err)
	}
	if _, err := os.Open(name + ".absent"); !os.IsNotExist(err) {
		t.Fatalf("missing fixture: %v", err)
	}
}

func TestManagedWorkspaceScopeLifecycle(t *testing.T) {
	if os.Getenv("AGENTPROV_TEST_WORKSPACE_SCOPES") != "1" {
		t.Skip("set AGENTPROV_TEST_WORKSPACE_SCOPES=1 with Linux BPF and cgroup permissions")
	}
	parent, err := os.MkdirTemp("/sys/fs/cgroup", "agentprov-read-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(parent) })
	group := func(name string) (*os.File, string) {
		t.Helper()
		dir := filepath.Join(parent, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(dir) })
		f, cs, err := pinWorkspaceDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f, strconv.FormatUint(cs.Ino, 10)
	}
	ga, a := group("a")
	gb, b := group("b")
	gc, _ := group("unselected")
	rootA, rootB := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	for _, root := range []string{rootA, rootB} {
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fixtures := map[string]string{
		"a.first": rootA, "a.retired": rootA, "a.next": rootA, "a.unselected": rootA,
		"b.first": rootB, "b.wrong_mount_root": rootB,
	}
	for name, root := range fixtures {
		if err := os.WriteFile(filepath.Join(root, name), []byte("witness\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	var out bytes.Buffer
	scopes, cp := &WorkspaceReadScopes{}, NewCheckpointer()
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- RunWithOptions(&out, Options{WorkspaceScopes: scopes, Checkpointer: cp, Context: ctx,
			ContextOnly: true, Diagnostics: io.Discard, RingBufferMiB: 4, OnReady: func() { close(ready) }})
	}()
	finished := false
	t.Cleanup(func() {
		cancel()
		if !finished {
			<-done
		}
	})
	select {
	case <-ready:
	case err := <-done:
		finished = true
		t.Fatalf("sensor startup: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, _, err := scopes.Enroll(ctx, "wrong", rootA, b, ga); err == nil {
		t.Fatal("mismatched cgroup identity was accepted")
	}
	enroll := func(run, root, id string, f *os.File) (WorkspaceReadCapability, func() (map[string]any, error)) {
		t.Helper()
		cap, closeScope, err := scopes.Enroll(ctx, run, root, id, f)
		if err != nil {
			t.Fatal(err)
		}
		if cap.CgroupID != id || cap.BatchMaxRows != WorkspaceBatchLimit || cap.MaxBytes != 16<<20 || cap.MissingMaxBytes != 4<<20 {
			t.Fatalf("unexpected enrollment: %+v", cap)
		}
		return cap, closeScope
	}
	capA, closeA := enroll("run-a", rootA, a, ga)
	capB, closeB := enroll("run-b", rootB, b, gb)
	if _, _, err := scopes.Enroll(ctx, "duplicate", rootB, a, ga); err == nil {
		t.Fatal("enrollment replaced a live scope")
	}
	child := func(f *os.File, name string) *exec.Cmd {
		t.Helper()
		c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorkspaceScopeWorker$")
		c.Env = []string{"AGENTPROV_TEST_WORKSPACE_FILE=" + filepath.Join(fixtures[name], name)}
		c.Stdin = strings.NewReader("1")
		c.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(f.Fd())}
		return c
	}
	aRead, bRead := child(ga, "a.first"), child(gb, "b.first")
	gateRead, gateWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gateRead.Close()
	defer gateWrite.Close()
	aRead.Stdin, bRead.Stdin = gateRead, gateRead
	if err := aRead.Start(); err != nil {
		t.Fatal(err)
	}
	if err := bRead.Start(); err != nil {
		gateWrite.Close()
		_ = aRead.Wait()
		t.Fatal(err)
	}
	_, gateErr := gateWrite.WriteString("11")
	gateWrite.Close()
	if err := errors.Join(gateErr, aRead.Wait(), bRead.Wait()); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []*exec.Cmd{child(ga, "b.wrong_mount_root"), child(gc, "a.unselected")} {
		if log, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("independent worker: %v: %s", err, log)
		}
	}
	checkpoint := func() {
		t.Helper()
		if _, err := cp.Checkpoint(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	account := func(run string, closeScope func() (map[string]any, error)) {
		t.Helper()
		a, err := closeScope()
		if err != nil || a["workspace_capture_run_id"] != run || a["records_emitted"] != uint64(1) ||
			a["missing_lookup_records"] != uint64(1) || a["unfinished_at_shutdown"] != uint64(0) {
			t.Fatalf("%s accounting: %+v %v", run, a, err)
		}
	}
	checkpoint()
	account("run-a", closeA)
	if log, err := child(ga, "a.retired").CombinedOutput(); err != nil {
		t.Fatalf("retired worker: %v: %s", err, log)
	}
	capNext, closeNext := enroll("run-a-next", rootA, a, ga)
	account("run-a", closeA) // Releasing the old attempt again must leave the next enrollment intact.
	if log, err := child(ga, "a.next").CombinedOutput(); err != nil {
		t.Fatalf("next worker: %v: %s", err, log)
	}
	checkpoint()
	account("run-a-next", closeNext)
	account("run-b", closeB)
	cancel()
	err = <-done
	finished = true
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]WorkspaceReadCapability{"a.first": capA, "b.first": capB, "a.next": capNext}
	seen := map[string]int{}
	for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte{'\n'}) {
		row, err := UnpackWorkspaceRow(line)
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Capture string `json:"workspace_capture"`
			Run     string `json:"workspace_capture_run_id"`
			Cgroup  string `json:"cgroup_id"`
			Inode   string `json:"workspace_root_inode"`
			Path    string `json:"workspace_relative_path"`
		}
		if err := json.Unmarshal(row, &m); err != nil {
			t.Fatal(err)
		}
		if m.Capture == "" {
			continue
		}
		name := m.Path
		if m.Capture == WorkspaceMissingSchema {
			name = strings.TrimSuffix(name, ".absent")
		}
		if cap, ok := want[name]; !ok || cap.RunID != m.Run || cap.CgroupID != m.Cgroup || cap.RootInode != m.Inode {
			t.Fatalf("crossed or unselected observation: %+v", m)
		}
		seen[name]++
	}
	for name := range want {
		if seen[name] != 2 {
			t.Fatalf("%s: want one open and one ENOENT, got %d observations", name, seen[name])
		}
	}
}

func TestWorkspaceDecoderFencesRetiredGeneration(t *testing.T) {
	p := newBudgetProbe(t)
	e, rel := budgetEvent(0, false)
	p.s.generation = 2
	m := workspaceReadManager{active: map[uint64]*workspaceReadCapture{e.CgroupId: p.s}}
	e.ConnEpoch = 1
	m.receive(e, p.r, procTaskIDs{}, p.emit)
	if p.s.kept != 0 || p.s.malformed != 0 {
		t.Fatal("retired row touched the new scope")
	}
	e.ConnEpoch = 2
	m.receive(e, p.r, procTaskIDs{}, func(v any) {
		var row budgetRead
		if err := json.Unmarshal(v.(json.RawMessage), &row); err != nil || row.Relative != rel {
			t.Fatalf("new generation: %+v, %v", row, err)
		}
	})
	if p.s.kept != 1 {
		t.Fatal("expected one current-generation read")
	}
}
