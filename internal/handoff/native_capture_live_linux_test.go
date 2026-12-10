//go:build linux && (amd64 || arm64)

package handoff

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/observability"
	"github.com/byteyellow/agentprovenance/internal/producer"
	"github.com/byteyellow/agentprovenance/internal/record"
	"github.com/byteyellow/agentprovenance/internal/sensor"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestLiveExecutorSealsNativeCapture(t *testing.T) {
	if os.Getenv("AGENTPROV_TEST_EXECUTION_CAPTURE") != "1" {
		t.Skip("set AGENTPROV_TEST_EXECUTION_CAPTURE=1 with Linux BPF and delegated cgroup v2 permissions")
	}
	e, p, request := testExecutor(t)
	e.Options.AllowShell = true
	ingest := telemetry.JSONLIngestOptions{Format: "native", DropUncorrelated: true}
	if own := producer.SelfCgroupID(); own != "" {
		ingest.ExcludeCgroupIDs = []string{own}
	}
	stream, err := telemetry.NewNativeStream(e.Ledger.DB, e.Paths, telemetry.NativeStreamOptions{
		Ingest: ingest, BatchEvents: 128})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	cp := sensor.NewCheckpointer()
	var caps sensor.CapabilityReport
	var capsMu sync.Mutex
	e.Capture = &NativeCapture{Checkpointer: cp, Stream: stream, Timeout: 3 * time.Second, Capabilities: func() sensor.CapabilityReport {
		capsMu.Lock()
		defer capsMu.Unlock()
		return caps
	}}
	e.Capture.SaveHistory = func(ctx context.Context, run string, first, last sensor.CapabilityReport, start, end time.Time) (sensor.CapabilityHistoryRange, error) {
		return observability.SaveCapabilityHistory(ctx, e.Ledger.DB, e.Paths, run, first, last, start, end)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- sensor.RunWithOptions(stream, sensor.Options{
			Context: ctx, Checkpointer: cp, Placement: "guest_kernel", Diagnostics: io.Discard, OnReady: func() { close(ready) },
			OnCapabilities: func(report sensor.CapabilityReport) {
				if err := sensor.SaveCapabilityChange(e.Paths.Logs, report); err != nil {
					t.Error(err)
					cancel()
					return
				}
				capsMu.Lock()
				caps = report
				capsMu.Unlock()
			},
		})
	}()
	stopped := false
	defer func() {
		cancel()
		if !stopped {
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Error("sensor shutdown timeout")
			}
		}
	}()
	select {
	case <-ready:
	case err := <-done:
		stopped = true
		t.Fatalf("sensor start: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("sensor readiness timeout")
	}
	// A separate recorder creates real node events without publishing bindings
	// into this executor's store. Its backlog must remain visible throughout.
	foreign, _, _ := testExecutor(t)
	if _, err := (record.Service{DB: foreign.Ledger.DB, Paths: foreign.Paths}).Run(record.Request{
		RunID: "unrelated-node-work", Command: []string{"touch", "unrelated.txt"}, DisableSnapshot: true, PostRootGraceMS: 1,
	}); err != nil {
		t.Fatal(err)
	}
	stopExecutor := startExecutor(t, e)
	defer func() {
		if err := stopExecutor(); err != nil {
			t.Error(err)
		}
	}()
	ids := []string{}
	for i := 0; i < 2; i++ {
		r := request
		r.DispatchID, r.OperationID = fmt.Sprintf("capture-%d", i), fmt.Sprintf("capture-op-%d", i)
		r.Source.ToolCallID = fmt.Sprintf("capture-tool-%d", i)
		r.Command.Workdir = filepath.Join(e.Paths.Workspaces, fmt.Sprintf("capture-%d", i))
		if err := os.MkdirAll(r.Command.Workdir, 0o700); err != nil {
			t.Fatal(err)
		}
		r.Command.Argv = []string{"/bin/bash", "-c", "printf '%s\\n' \"$$\" > root.pid; " +
			"until test -s ../capture-0/root.pid && test -s ../capture-1/root.pid; do sleep 0.01; done; " +
			"printf 'native execution capture\\n' > result.txt"}
		a, _, err := e.Ledger.Admit(context.Background(), p, r)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, a.ID)
	}
	groups := map[string]bool{}
	for _, id := range ids {
		r := waitCapture(t, e, p, id)
		writeCaptureReport(t, r)
		c := r.Checkpoint.Capture
		if r.Attempt.State.Execution != Succeeded || r.Attempt.State.Capture != Sealed || c == nil || c.State != Sealed ||
			c.Start.Sensor.KernelTimeNS == 0 || c.End.Sensor.Sequence <= c.Start.Sensor.Sequence || c.ScopeProgress == nil || c.ScopeProgress.State != "settled" ||
			c.Progress == nil || c.Progress.Pending == 0 || c.Progress.State != "pending" ||
			c.Scope.Empty == nil || !*c.Scope.Empty || groups[r.Checkpoint.Scope.CgroupID] {
			t.Fatalf("native execution not sealed independently: %+v capture=%+v", r, c)
		}
		groups[r.Checkpoint.Scope.CgroupID] = true
		root, err := os.ReadFile(filepath.Join(r.Checkpoint.Scope.Workdir, "root.pid"))
		if err != nil {
			t.Fatal(err)
		}
		// The shell's self-reported PID is an independent test witness only.
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		var saved struct {
			Launch *struct {
				PID      int64  `json:"pid"`
				Host     string `json:"host_id"`
				Boot     string `json:"boot_id"`
				Birth    string `json:"process_start_ns"`
				Instance string `json:"process_instance_id"`
				Fork     string `json:"fork_event_id"`
				Start    string `json:"start_event_id"`
			} `json:"root_launch"`
		}
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
		l := saved.Launch
		if l == nil || fmt.Sprint(l.PID) != strings.TrimSpace(string(root)) || l.PID != r.Checkpoint.Scope.RootPID ||
			l.Host == "" || l.Boot != c.Start.Capabilities.Producer.BootID || l.Birth == "" ||
			l.Instance != fmt.Sprintf("%s:%d:%s", l.Boot, l.PID, l.Birth) || l.Fork == "" || l.Start != r.Checkpoint.Scope.StartEventID {
			t.Fatalf("controlled Bash lacks its independently observed kernel birth: launch=%+v", l)
		}
		if c.CapabilityHistory == nil || c.CapabilityHistory.Status != "recorded" || c.CapabilityHistory.Saved == 0 || c.Start.Capabilities.CollectorID != c.Start.Sensor.CollectorID || c.Start.Capabilities.Producer == nil || c.Start.Capabilities.Producer.Kernel == "" || c.Start.Capabilities.Producer.BootID == "" || c.Start.Capabilities.Producer.Placement != "guest_kernel" {
			t.Fatalf("native capability history missing: %+v", c)
		}
		var changes int
		if err := e.Ledger.DB.QueryRow(`SELECT COUNT(*) FROM provenance_objects WHERE run_id=? AND object_type='sensor_capability_interval'`, r.Attempt.LocalRunID).Scan(&changes); err != nil || uint64(changes) != c.CapabilityHistory.Saved {
			t.Fatalf("history index mismatch: %d %+v %v", changes, c.CapabilityHistory, err)
		}
		t.Logf("producer=%+v history=%+v", c.Start.Capabilities.Producer, c.CapabilityHistory)
		t.Logf("attempt=%s run=%s cgroup=%s boundaries=%d..%d scope=%+v shared_prefix=%+v", id, r.Attempt.LocalRunID,
			r.Checkpoint.Scope.CgroupID, c.Start.Sensor.Sequence, c.End.Sensor.Sequence, c.ScopeProgress, c.Progress)
		var count int
		if err := e.Ledger.DB.QueryRow(`SELECT COUNT(*) FROM events WHERE run_id=? AND cgroup_id=? AND source='agentprov_ebpf' AND event_type='file_write' AND json_extract(payload,'$.payload.raw.path')='result.txt'`, r.Attempt.LocalRunID, r.Checkpoint.Scope.CgroupID).Scan(&count); err != nil || count == 0 {
			rows, queryErr := e.Ledger.DB.Query(`SELECT run_id,event_type,source,payload FROM events WHERE event_type='file_write' LIMIT 20`)
			if queryErr == nil {
				for rows.Next() {
					var run, kind, source, payload string
					if scanErr := rows.Scan(&run, &kind, &source, &payload); scanErr != nil {
						t.Error(scanErr)
						break
					}
					t.Logf("file event: run=%s kind=%s source=%s payload=%s", run, kind, source, payload)
				}
				rows.Close()
			}
			t.Fatalf("sealed execution lacks actual file-write event: count=%d err=%v", count, err)
		}
		t.Logf("native file writes=%d; checking signed delivery and receiver restart", count)
		f := deliveryFromReport(t, e, p, r, r.Checkpoint.Scope.Workdir)
		anchorDelivery(t, f)
		checkCaptureDelivery(t, f)
		read := func() ExecutionLink { return oneExecutionLink(t, f.receiver.DB, r.Attempt.LocalRunID, "incoming") }
		before := read()
		if before.LaunchAttribution == nil || before.LaunchAttribution.Grade != "bound" ||
			before.LaunchAttribution.Hops[0].From != "tool/"+r.Checkpoint.Source.ToolCallID {
			t.Fatalf("recipient lost authenticated attempt-to-birth chain: %+v", before.LaunchAttribution)
		}
		// Remove only the fork from this disposable recipient. The Run remains
		// anchored by its signed delivery; the more specific launch loses support.
		if _, err := f.receiver.DB.Exec("DELETE FROM events WHERE id=?", l.Fork); err != nil {
			t.Fatal(err)
		}
		after := read()
		if after.Attribution.Grade != "bound" || after.LaunchAttribution == nil || after.LaunchAttribution.Grade != "unknown" {
			t.Fatalf("clipped fork changed the wrong grade: run=%s launch=%+v", after.Attribution.Grade, after.LaunchAttribution)
		}
	}

	retry := request
	retry.DispatchID, retry.OperationID, retry.Source.ToolCallID = "retry", "retry-1", "retry-tool"
	retry.Command.Workdir = filepath.Join(e.Paths.Workspaces, "retry")
	if err := os.MkdirAll(retry.Command.Workdir, 0o700); err != nil {
		t.Fatal(err)
	}
	retry.Command.Argv = []string{"/bin/bash", "-c", "printf '%s\\n' \"$$\" > root.pid; if test -e marker; then exit 0; fi; : > marker; exit 7"}
	var lastInstance string
	for i, want := range []ExecutionState{Failed, Succeeded} {
		a, reused, err := e.Ledger.Admit(context.Background(), p, retry)
		if err != nil || reused {
			t.Fatalf("retry %d admission: reused=%v err=%v", i, reused, err)
		}
		got := waitCapture(t, e, p, a.ID)
		writeCaptureReport(t, got)
		c := got.Checkpoint
		witness, err := os.ReadFile(filepath.Join(retry.Command.Workdir, "root.pid"))
		if err != nil {
			t.Fatal(err)
		}
		if c.Capture == nil || c.Capture.RootLaunch == nil {
			t.Fatalf("attempt %d lost its launch receipt", i+1)
		}
		launch := c.Capture.RootLaunch
		if c.State.Execution != want || a.Number != i+1 || c.AttemptID != a.ID || c.Source.ToolCallID != "retry-tool" ||
			fmt.Sprint(launch.PID) != strings.TrimSpace(string(witness)) || launch.Instance == lastInstance || launch.StartEventID != c.Scope.StartEventID {
			t.Fatalf("retry %d mixed physical launches: state=%s launch=%+v", i+1, c.State.Execution, launch)
		}
		lastInstance = launch.Instance
		retry.PreviousAttemptID, retry.OperationID = a.ID, "retry-2"
	}

	background := request
	background.DispatchID, background.OperationID = "background", "background-operation"
	background.Command.Argv = []string{"/bin/sh", "-c", "sleep 60 >/dev/null 2>&1 &"}
	a, _, err := e.Ledger.Admit(context.Background(), p, background)
	if err != nil {
		t.Fatal(err)
	}
	r := waitCapture(t, e, p, a.ID)
	writeCaptureReport(t, r)
	if r.Checkpoint != nil && r.Checkpoint.Scope != nil {
		scope := r.Checkpoint.Scope
		t.Cleanup(func() {
			parent := os.Getenv("AGENTPROV_CGROUP_PARENT")
			if parent == "" {
				parent = "/sys/fs/cgroup/agentprov"
			}
			dir := filepath.Join(parent, scope.AttemptID)
			_ = os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o600)
			for i := 0; i < 100; i++ {
				if err := os.Remove(dir); err == nil || os.IsNotExist(err) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Error("background fixture scope cleanup failed")
		})
	}
	if r.Attempt.State.Execution != Succeeded || r.Attempt.State.Capture != Incomplete ||
		r.Checkpoint.Capture.Scope.Empty == nil || *r.Checkpoint.Capture.Scope.Empty ||
		!strings.Contains(strings.Join(r.Checkpoint.Capture.Issues, ","), "scope_still_populated") {
		t.Fatalf("background process became sealed: %+v capture=%+v", r, r.Checkpoint.Capture)
	}
	t.Logf("background root=%s capture=%s issues=%v", r.Attempt.State.Execution, r.Attempt.State.Capture, r.Checkpoint.Capture.Issues)
}

func writeCaptureReport(t *testing.T, report Report) {
	t.Helper()
	dir := os.Getenv("AGENTPROV_TEST_CAPTURE_REPORT_DIR")
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, report.Attempt.ID+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func waitCapture(t *testing.T, e *Executor, p Principal, id string) Report {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	var report Report
	for time.Now().Before(deadline) {
		var err error
		report, err = e.Ledger.Report(context.Background(), p, id)
		if err != nil {
			t.Fatal(err)
		}
		if report.Attempt.State.Capture == Sealed || report.Attempt.State.Capture == Incomplete {
			return report
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("capture did not finish: %+v", report)
	return report
}
