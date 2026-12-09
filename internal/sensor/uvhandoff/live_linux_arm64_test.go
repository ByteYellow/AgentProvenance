package uvhandoff

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// Run under the authorized lab's observer privileges. Node itself always runs
// as the unprivileged invoking user. No environment or credentials are forwarded.
func TestHeldFDLive(t *testing.T) {
	node, marker := os.Getenv("A4_NODE"), os.Getenv("A4_MARKER")
	if node == "" {
		t.Skip("explicit A4_NODE required")
	}
	uid, e := strconv.Atoi(os.Getenv("SUDO_UID"))
	if e != nil || uid <= 0 {
		t.Fatal("non-root workload uid required")
	}
	gid, e := strconv.Atoi(os.Getenv("SUDO_GID"))
	if e != nil || gid <= 0 {
		t.Fatal("non-root workload gid required")
	}
	for _, mode := range []string{"normal", "swap", "duplicate", "unsealed"} {
		t.Run(mode, func(t *testing.T) {
			dir, e := os.MkdirTemp("", "uvhandoff-witness-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(dir)
			if e = os.Chmod(dir, 0755); e != nil {
				t.Fatal(e)
			}
			root := filepath.Join(dir, "work")
			if e = os.Mkdir(root, 0755); e != nil {
				t.Fatal(e)
			}
			file := filepath.Join(root, "only")
			if e = os.WriteFile(file, []byte("A4 fixture"), 0444); e != nil {
				t.Fatal(e)
			}
			// Same inode through a different parent, not just a different filename.
			other := filepath.Join(dir, "alias")
			if e = os.Link(file, other); e != nil {
				t.Fatal(e)
			}
			script, e := filepath.Abs("testdata/held.cjs")
			if e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(node, script, marker, file, other, mode)
			cmd.Env = []string{"UV_THREADPOOL_SIZE=2"}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
			cmd.Stderr = os.Stderr
			in, e := cmd.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				in.Close()
				if cmd.ProcessState == nil {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			lines := bufio.NewReader(out)
			line := func() string {
				t.Helper()
				v, err := lines.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				return strings.TrimSpace(v)
			}
			if line() != "ready" {
				t.Fatal("workload did not enter barrier")
			}
			id := cmd.Process.Pid
			birth, e := ticks(fmt.Sprintf("/proc/%d", id))
			if e != nil {
				t.Fatal(e)
			}
			sc := Scope{RunID: "a4-held-fd", PID: id, StartTicks: birth, Workspace: root, File: "only", Marker: marker}
			boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if e != nil {
				t.Fatal(e)
			}
			sc.BootID = strings.TrimSpace(string(boot))
			for i := 1; i <= 32; i++ {
				sc.Dispatches = append(sc.Dispatches, Dispatch{uint32(i), fmt.Sprintf("call-%d", i)})
			}
			stale := sc
			stale.StartTicks++
			if bad, err := Start(stale); bad != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatal("accepted stale generation", err)
			}
			var probe Capture
			if exe := os.Getenv("A4_COMMAND"); exe != "" && (mode == "normal" || mode == "swap") {
				probe, e = startCommand(exe, sc)
			} else {
				probe, e = Start(sc)
			}
			if os.Getenv("A4_EXPECT_UNSUPPORTED") == "1" {
				if probe != nil || !errors.Is(e, ErrUnsupported) {
					t.Fatalf("unknown image: %v", e)
				}
				t.Log(e)
				return
			}
			if e != nil {
				t.Fatalf("attach: %+v", e)
			}
			defer probe.Close()
			fmt.Fprintln(in, "run")
			if line() != "sealed" {
				t.Fatal("not sealed")
			}
			b, e := probe.Finish()
			if mode == "duplicate" || mode == "unsealed" {
				if !errors.Is(e, ErrIncomplete) || len(b.Rows) != 0 {
					t.Fatalf("duplicate returned %+v %v", b, e)
				}
				t.Logf("%s rejected: %v", mode, e)
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			pred, _ := json.Marshal(b)
			// No witness has left the Node process before this point.
			seal := sha256.Sum256(pred)
			if os.Getenv("A4_TRANSCRIPT") == "1" {
				t.Logf("prediction %x %s", seal, pred)
			}
			fmt.Fprintln(in, "witness")
			raw := line()
			if os.Getenv("A4_TRANSCRIPT") == "1" {
				t.Logf("witness %x %s", sha256.Sum256([]byte(raw)), raw)
			}
			if e = cmd.Wait(); e != nil {
				t.Fatal(e)
			}
			if b.PID != id || b.StartTicks != birth || b.BootID != sc.BootID {
				t.Fatal("wrong process generation")
			}
			mismatch := score(t, b, []byte(raw))
			want := 0
			if mode == "swap" && os.Getenv("A4_STRICT") != "1" {
				want = 2
			}
			if mismatch != want {
				t.Fatalf("held-FD oracle: mismatches=%d want=%d", mismatch, want)
			}
			t.Logf("node=%s ELF=%s pid=%d start=%d rows=%d same_file=32 mismatches=%d unknown=1 outside=0 external=0 submit/queue/take/return=%d/%d/%d/%d address_reuses=%d prediction_sha256=%x witness_sha256=%x",
				b.NodeVersion, b.ImageSHA256, id, birth, len(b.Rows), mismatch, b.Submissions, b.QueueBridge, b.Takes, b.Returns, b.AddressReuses, seal, sha256.Sum256([]byte(raw)))
		})
	}
}

// TestWriteIntentOpenLive verifies on a live ARM64 Linux kernel that the rebuilt
// uvhandoff BPF object captures real openat(O_WRONLY|O_CREAT|O_TRUNC) and
// openat(O_WRONLY|O_CREAT|O_APPEND) flags and distinguishes them from O_RDONLY
// while keeping unmarked writes unattributed.
func TestWriteIntentOpenLive(t *testing.T) {
	node, marker := os.Getenv("A4_NODE"), os.Getenv("A4_MARKER")
	if node == "" {
		t.Skip("explicit A4_NODE required")
	}
	uid, e := strconv.Atoi(os.Getenv("SUDO_UID"))
	if e != nil || uid <= 0 {
		t.Fatal("non-root workload uid required")
	}
	gid, e := strconv.Atoi(os.Getenv("SUDO_GID"))
	if e != nil || gid <= 0 {
		t.Fatal("non-root workload gid required")
	}
	dir, e := os.MkdirTemp("", "uvhandoff-write-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	if e = os.Chmod(dir, 0755); e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(dir, "work")
	if e = os.Mkdir(root, 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(root, uid, gid); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(root, "only")
	if e = os.WriteFile(file, []byte("seed"), 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(file, uid, gid); e != nil {
		t.Fatal(e)
	}
	script, e := filepath.Abs("testdata/write_intent.cjs")
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(node, script, marker, file)
	cmd.Env = []string{"UV_THREADPOOL_SIZE=2"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Stderr = os.Stderr
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		in.Close()
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	lines := bufio.NewReader(out)
	line := func() string {
		t.Helper()
		v, err := lines.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(v)
	}
	if line() != "ready" {
		t.Fatal("write_intent workload did not enter barrier")
	}
	id := cmd.Process.Pid
	birth, e := ticks(fmt.Sprintf("/proc/%d", id))
	if e != nil {
		t.Fatal(e)
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Fatal(e)
	}
	sc := Scope{
		RunID:      "a6-write-intent",
		PID:        id,
		StartTicks: birth,
		BootID:     strings.TrimSpace(string(boot)),
		Workspace:  root,
		File:       "only",
		Marker:     marker,
		Dispatches: []Dispatch{
			{1, "call-read"},
			{2, "call-write-trunc"},
			{3, "call-write-append"},
		},
	}
	probe, e := Start(sc)
	if e != nil {
		t.Fatalf("attach: %+v", e)
	}
	defer probe.Close()
	fmt.Fprintln(in, "run")
	if line() != "sealed" {
		t.Fatal("write_intent workload not sealed")
	}
	b, e := probe.Finish()
	if e != nil {
		t.Fatalf("finish: %v", e)
	}
	fmt.Fprintln(in, "done")
	if e = cmd.Wait(); e != nil {
		t.Fatal(e)
	}

	byCall := map[string]Row{}
	unmarkedWrites := 0
	for _, row := range b.Rows {
		if row.ToolCallID == "" {
			if row.WriteIntent() && row.Flags != 0 {
				unmarkedWrites++
			}
			continue
		}
		byCall[row.ToolCallID] = row
	}
	rRead, ok1 := byCall["call-read"]
	rWrite, ok2 := byCall["call-write-trunc"]
	rAppend, ok3 := byCall["call-write-append"]
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("missing expected attributed rows (have=%d): %+v", len(b.Rows), b.Rows)
	}
	if rRead.WriteIntent() {
		t.Fatalf("call-read should have WriteIntent()==false, got flags=0x%x", rRead.Flags)
	}
	if !rWrite.WriteIntent() || (rWrite.Flags&syscall.O_WRONLY) == 0 || (rWrite.Flags&syscall.O_TRUNC) == 0 {
		t.Fatalf("call-write-trunc expected WriteIntent()+O_WRONLY|O_TRUNC, got flags=0x%x", rWrite.Flags)
	}
	if !rAppend.WriteIntent() || (rAppend.Flags&syscall.O_WRONLY) == 0 || (rAppend.Flags&syscall.O_APPEND) == 0 {
		t.Fatalf("call-write-append expected WriteIntent()+O_WRONLY|O_APPEND, got flags=0x%x", rAppend.Flags)
	}
	if unmarkedWrites != 1 {
		t.Fatalf("expected 1 unattributed write-intent row, got %d (all rows=%+v)", unmarkedWrites, b.Rows)
	}
	t.Logf("live A6 write-intent verified: node=%s read_flags=0x%x trunc_flags=0x%x append_flags=0x%x unmarked_writes=%d",
		b.NodeVersion, rRead.Flags, rWrite.Flags, rAppend.Flags, unmarkedWrites)
}

type commandCapture struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *json.Decoder
}

func startCommand(exe string, s Scope) (Capture, error) {
	c := &commandCapture{cmd: exec.Command(exe)}
	c.cmd.Env = []string{}
	c.cmd.Stderr = os.Stderr
	var err error
	c.in, err = c.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	c.out = json.NewDecoder(out)
	if err = c.cmd.Start(); err != nil {
		return nil, err
	}
	var ready struct{ Status, Reason string }
	if err = json.NewEncoder(c.in).Encode(s); err == nil {
		err = c.out.Decode(&ready)
	}
	if err != nil || ready.Status != "ready" {
		c.Close()
		return nil, fmt.Errorf("observer readiness: %+v %v", ready, err)
	}
	return c, nil
}

func (c *commandCapture) Finish() (Batch, error) {
	if _, err := fmt.Fprintln(c.in, "finish"); err != nil {
		return Batch{}, err
	}
	var msg struct {
		Status, Reason string
		Batch          Batch
	}
	if err := c.out.Decode(&msg); err != nil {
		return Batch{}, err
	}
	if msg.Status != "sealed" {
		return Batch{}, fmt.Errorf("observer: %s: %s", msg.Status, msg.Reason)
	}
	if err := c.cmd.Wait(); err != nil {
		return Batch{}, err
	}
	return msg.Batch, nil
}
func (c *commandCapture) Close() {
	c.in.Close()
	if c.cmd.ProcessState == nil {
		c.cmd.Process.Kill()
		c.cmd.Wait()
	}
}
