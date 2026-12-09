package handoff

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/record"
	"github.com/byteyellow/agentprovenance/internal/sensor"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

type fixtureWorkspaceEnroller func(context.Context, string, string, string, *os.File) (sensor.WorkspaceReadCapability, func() (map[string]any, error), error)

func (f fixtureWorkspaceEnroller) Enroll(ctx context.Context, run, root, cgroup string, dir *os.File) (sensor.WorkspaceReadCapability, func() (map[string]any, error), error) {
	return f(ctx, run, root, cgroup, dir)
}

func fixtureWorkspaceCoverage(cap sensor.WorkspaceReadCapability) map[string]any {
	return map[string]any{"schema_version": sensor.WorkspaceExecutionCoverageSchema, "workspace_capture_run_id": cap.RunID,
		"cgroup_id": cap.CgroupID, "workspace_root_inode": cap.RootInode, "workspace_mount_id": cap.MountID,
		"records_emitted": uint64(1), "privacy_excluded": uint64(3), "repeat_budget_excluded": uint64(5), "ring_loss": uint64(0),
		"submitted": uint64(9007199254740993)}
}

func workspaceCaptureFixture(t *testing.T) (*Executor, *NativeCapture, record.ExecutionScope, record.Result) {
	t.Helper()
	e, _, _ := testExecutor(t)
	stream, err := telemetry.NewNativeStream(e.Ledger.DB, e.Paths, telemetry.NativeStreamOptions{
		Ingest: telemetry.JSONLIngestOptions{DropUncorrelated: true}, WorkspaceReadProfile: sensor.WorkspaceBalanced})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stream.Close() })
	scope := record.ExecutionScope{RunID: "owned-run", CgroupID: "42", ScopeKind: "cgroup", Workdir: t.TempDir(), StartedAt: "2026-09-19T00:00:00Z"}
	scope.BindingID, err = correlation.RecordBinding(e.Ledger.DB, correlation.Binding{RunID: scope.RunID, SessionID: "owned-session",
		ToolCallID: "owned-tool", ProcessID: "owned-process", CgroupID: scope.CgroupID, StartedAt: scope.StartedAt})
	if err != nil {
		t.Fatal(err)
	}
	n := &NativeCapture{Checkpointer: &fixtureBoundary{}, Stream: stream,
		Capabilities: func() sensor.CapabilityReport { return sensor.CapabilityReport{Ready: true} }}
	empty := true
	return e, n, scope, record.Result{Scope: &scope, RootPID: 42, EndEventID: "end",
		ScopeObservation: &record.ScopeObservation{ScopeKind: scope.ScopeKind, CgroupID: scope.CgroupID, Empty: &empty}}
}

func TestNativeWorkspaceReadsDrainBeforeClose(t *testing.T) {
	e, n, scope, result := workspaceCaptureFixture(t)
	ctx := context.Background()
	var enrolled bool
	var closes int
	var opened *os.File
	n.Checkpointer = &fixtureBoundary{observe: func(sensor.CaptureBoundary) {
		if !enrolled || closes != 0 {
			t.Fatalf("checkpoint outside workspace enrollment: enrolled=%t closes=%d", enrolled, closes)
		}
	}}
	capability := sensor.WorkspaceReadCapability{Mode: "scoped_open_metadata", Profile: sensor.WorkspaceBalanced,
		RunID: scope.RunID, CgroupID: scope.CgroupID, RootInode: "18", MountID: 5}
	n.WorkspaceScopes = fixtureWorkspaceEnroller(func(_ context.Context, run, root, cgroup string, dir *os.File) (sensor.WorkspaceReadCapability, func() (map[string]any, error), error) {
		if run != scope.RunID || root != scope.Workdir || cgroup != scope.CgroupID || dir != opened {
			t.Fatalf("incorrect workspace enrollment: %q %q %q %v", run, root, cgroup, dir)
		}
		enrolled = true
		return capability, func() (map[string]any, error) {
			closes++
			var count int
			if err := e.Ledger.DB.QueryRow(`SELECT COUNT(*) FROM events WHERE run_id=? AND event_type='file_write'`, run).Scan(&count); err != nil || count != 1 {
				t.Fatalf("workspace closed before scope spool drained: %d %v", count, err)
			}
			return fixtureWorkspaceCoverage(capability), nil
		}, nil
	})
	start, err := n.begin(ctx, scope, func(s record.ExecutionScope) (*os.File, error) {
		if s != scope {
			t.Fatalf("opened unrelated scope: %+v", s)
		}
		var err error
		opened, err = os.Open(s.Workdir)
		return opened, err
	})
	if err != nil || start.WorkspaceReads == nil || *start.WorkspaceReads != capability || start.Capabilities.WorkspaceReads != nil {
		t.Fatalf("workspace begin: %+v %v", start, err)
	}
	defer start.releaseWorkspaceReads()
	if _, err := n.Stream.Write([]byte(`{"event_type":"file_write","cgroup_id":"42","path":"/tmp/owned","time":"2026-09-19T00:00:00.250Z"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	report := n.Finish(ctx, *start, result)
	start.releaseWorkspaceReads()
	if report.State != Sealed || len(report.Issues) != 0 || closes != 1 || report.End.WorkspaceReads == nil ||
		*report.End.WorkspaceReads != capability || report.End.Capabilities.WorkspaceReads != nil ||
		!bytes.Contains(report.WorkspaceReadCoverage, []byte(`"submitted":9007199254740993`)) {
		t.Fatalf("workspace end: %+v closes=%d", report, closes)
	}
	if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("owned FD still open after finish: %v", err)
	}
}

func TestNativeWorkspaceReadsOptional(t *testing.T) {
	_, n, scope, result := workspaceCaptureFixture(t)
	n.WorkspaceScopes = &sensor.WorkspaceReadScopes{} // A live core collector without workspace probes.
	var opened *os.File
	start, err := n.begin(context.Background(), scope, func(record.ExecutionScope) (*os.File, error) {
		var err error
		opened, err = os.Open(scope.Workdir)
		return opened, err
	})
	if err != nil || start.WorkspaceReads != nil || !slices.Equal(start.workspaceReadStartIssues(), []string{workspaceReadsUnavailable}) {
		t.Fatalf("unavailable workspace enrollment changed core begin: %+v %v", start, err)
	}
	if _, err := opened.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("unavailable enrollment leaked FD: %v", err)
	}
	report := n.Finish(context.Background(), *start, result)
	if report.State != Incomplete || report.End == nil || report.ScopeProgress == nil || report.ScopeProgress.State != "settled" ||
		len(report.WorkspaceReadCoverage) != 0 || !slices.Equal(report.Issues, []string{workspaceReadsUnavailable}) {
		t.Fatalf("unavailable workspace enrollment did not report incomplete capture with a settled core drain: %+v", report)
	}
}

func TestNativeWorkspaceReadsFailureCleanup(t *testing.T) {
	for _, name := range []string{"begin cancelled", "spawn failed", "collector stopped", "scope loss", "fallback cleanup"} {
		t.Run(name, func(t *testing.T) {
			_, n, scope, result := workspaceCaptureFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var closes int
			var opened *os.File
			n.WorkspaceScopes = fixtureWorkspaceEnroller(func(_ context.Context, run, _ string, cgroup string, _ *os.File) (sensor.WorkspaceReadCapability, func() (map[string]any, error), error) {
				cap := sensor.WorkspaceReadCapability{RunID: run, CgroupID: cgroup, RootInode: "18"}
				if name == "begin cancelled" {
					cancel()
				}
				return cap, func() (map[string]any, error) {
					closes++
					if name == "collector stopped" {
						return nil, errors.New("collector stopped")
					}
					coverage := fixtureWorkspaceCoverage(cap)
					if name == "scope loss" {
						coverage["ring_loss"] = uint64(1)
					}
					return coverage, nil
				}, nil
			})
			start, err := n.begin(ctx, scope, func(record.ExecutionScope) (*os.File, error) {
				var err error
				opened, err = os.Open(scope.Workdir)
				return opened, err
			})
			if name == "begin cancelled" {
				if start != nil || !errors.Is(err, context.Canceled) {
					t.Fatalf("cancelled begin: %+v %v", start, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if name != "fallback cleanup" {
					if name == "spawn failed" {
						result.RootPID = 0
					}
					report := n.Finish(ctx, *start, result)
					issue, hasCoverage := workspaceReadAccountingMissing, name == "scope loss"
					if hasCoverage {
						issue = workspaceReadLoss
					}
					if report.State != Incomplete || !slices.Contains(report.Issues, issue) || (len(report.WorkspaceReadCoverage) != 0) != hasCoverage {
						t.Fatalf("workspace issue %q did not prevent sealing: %+v", issue, report)
					}
				}
				start.releaseWorkspaceReads()
				start.releaseWorkspaceReads()
			}
			if _, err := opened.Stat(); closes != 1 || !errors.Is(err, os.ErrClosed) {
				t.Fatalf("workspace cleanup: closes=%d fd state=%v", closes, err)
			}
		})
	}
}

func TestWorkspaceCoverageDistinguishesLossFromExclusions(t *testing.T) {
	capability := sensor.WorkspaceReadCapability{RunID: "run", CgroupID: "42", RootInode: "18"}
	for _, tc := range []struct {
		field string
		value any
		issue string
	}{
		{"privacy_excluded", uint64(1), ""},
		{"event_budget_excluded", uint64(1), ""},
		{"kernel_budget_excluded", uint64(1), ""},
		{"repeat_budget_excluded", uint64(1), ""},
		{"ring_loss", uint64(1), workspaceReadLoss},
		{"missing_lookup_ring_loss", uint64(1), workspaceReadLoss},
		{"invalid_record", uint64(1), workspaceReadLoss},
		{"cgroup_id", "43", workspaceReadAccountingMissing},
		{"workspace_mount_id", uint32(99), workspaceReadAccountingMissing},
		{"records_emitted", nil, workspaceReadAccountingMissing},
		{"ring_loss", "wrong type", workspaceReadAccountingMissing},
	} {
		t.Run(tc.field, func(t *testing.T) {
			coverage := fixtureWorkspaceCoverage(capability)
			coverage[tc.field] = tc.value
			raw, issue := workspaceCoverage(coverage, capability)
			if issue != tc.issue || (raw == nil) != (issue == workspaceReadAccountingMissing) {
				t.Fatalf("unexpected coverage: issue=%q want=%q raw=%s", issue, tc.issue, raw)
			}
		})
	}
}
