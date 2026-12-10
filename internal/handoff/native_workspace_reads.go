package handoff

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"sync"

	"github.com/byteyellow/agentprovenance/internal/record"
	"github.com/byteyellow/agentprovenance/internal/sensor"
)

const (
	workspaceReadsUnavailable      = "workspace_reads_unavailable"
	workspaceReadAccountingMissing = "workspace_read_accounting_missing"
	workspaceReadLoss              = "workspace_read_loss"
)

type workspaceReadEnroller interface {
	Enroll(ctx context.Context, runID, root, cgroupID string, cgroup *os.File) (sensor.WorkspaceReadCapability, func() (map[string]any, error), error)
}

func (n *NativeCapture) enrollWorkspaceReads(ctx context.Context, scope record.ExecutionScope, openScope func(record.ExecutionScope) (*os.File, error)) (*sensor.WorkspaceReadCapability, func() (map[string]any, error)) {
	if ctx.Err() != nil {
		return nil, nil
	}
	cgroup, err := openScope(scope)
	if err != nil {
		return nil, nil
	}
	capability, closeScope, err := n.WorkspaceScopes.Enroll(ctx, scope.RunID, scope.Workdir, scope.CgroupID, cgroup)
	if err != nil || closeScope == nil || capability.RunID != scope.RunID || capability.CgroupID != scope.CgroupID {
		if closeScope != nil {
			_, _ = closeScope()
		}
		_ = cgroup.Close()
		return nil, nil
	}
	return &capability, sync.OnceValues(func() (map[string]any, error) {
		defer cgroup.Close()
		return closeScope()
	})
}

func (p *NativeCapturePoint) releaseWorkspaceReads() {
	if p != nil && p.closeWorkspaceReads != nil {
		_, _ = p.closeWorkspaceReads()
	}
}

func (p NativeCapturePoint) workspaceReadStartIssues() []string {
	if p.workspaceReadsRequested && p.WorkspaceReads == nil {
		return []string{workspaceReadsUnavailable}
	}
	return []string{}
}

func (r *NativeCaptureReport) finishWorkspaceReads(start NativeCapturePoint) {
	if start.WorkspaceReads == nil {
		r.Issues = append(r.Issues, start.workspaceReadStartIssues()...)
		return
	}
	if start.closeWorkspaceReads == nil {
		r.Issues = append(r.Issues, workspaceReadAccountingMissing)
		return
	}
	coverage, err := start.closeWorkspaceReads()
	if err != nil || r.End == nil {
		r.Issues = append(r.Issues, workspaceReadAccountingMissing)
		return
	}
	raw, issue := workspaceCoverage(coverage, *start.WorkspaceReads)
	r.WorkspaceReadCoverage = raw
	if issue != "" {
		r.Issues = append(r.Issues, issue)
	}
}

func workspaceCoverage(coverage map[string]any, capability sensor.WorkspaceReadCapability) (json.RawMessage, string) {
	if coverage["workspace_capture_run_id"] != capability.RunID || coverage["cgroup_id"] != capability.CgroupID ||
		coverage["workspace_root_inode"] != capability.RootInode || coverage["schema_version"] != sensor.WorkspaceExecutionCoverageSchema {
		return nil, workspaceReadAccountingMissing
	}
	raw, err := json.Marshal(coverage)
	if err != nil {
		return nil, workspaceReadAccountingMissing
	}
	var counters struct {
		MountID              uint32  `json:"workspace_mount_id"`
		RecordsEmitted       *uint64 `json:"records_emitted"`
		ContextLoss          uint64  `json:"context_loss"`
		RingLoss             *uint64 `json:"ring_loss"`
		FDResultMismatch     uint64  `json:"fd_result_mismatch"`
		UnfinishedAtTaskExit uint64  `json:"unfinished_at_task_exit"`
		ScopeChanged         uint64  `json:"scope_changed"`
		UnfinishedAtShutdown uint64  `json:"unfinished_at_shutdown"`
		InvalidRecord        uint64  `json:"invalid_record"`
		MissingRingLoss      *uint64 `json:"missing_lookup_ring_loss"`
		CodecErrors          uint64  `json:"codec_errors"`
	}
	if err := json.Unmarshal(raw, &counters); err != nil || counters.MountID != capability.MountID ||
		counters.RecordsEmitted == nil || counters.RingLoss == nil || (capability.MissingMaxBytes != 0 && counters.MissingRingLoss == nil) {
		return nil, workspaceReadAccountingMissing
	}
	// Budget, privacy, and policy exclusions are intentional, not lost records.
	if counters.ContextLoss != 0 || *counters.RingLoss != 0 || counters.FDResultMismatch != 0 ||
		counters.UnfinishedAtTaskExit != 0 || counters.ScopeChanged != 0 || counters.UnfinishedAtShutdown != 0 ||
		counters.InvalidRecord != 0 || (counters.MissingRingLoss != nil && *counters.MissingRingLoss != 0) || counters.CodecErrors != 0 {
		return raw, workspaceReadLoss
	}
	return raw, ""
}

// Recovery cannot finalize an enrollment from a departed collector.
func interruptedWorkspaceCapture(report *NativeCaptureReport, reason string) *NativeCaptureReport {
	if report == nil || report.Start == nil || report.Start.WorkspaceReads == nil || len(report.WorkspaceReadCoverage) != 0 ||
		slices.Contains(report.Issues, workspaceReadAccountingMissing) {
		return nil // Keep the usual inherited checkpoint report.
	}
	copy := *report
	copy.Issues = append(slices.Clone(report.Issues), reason, workspaceReadAccountingMissing)
	return &copy
}
