package handoff

import (
	"context"
	"database/sql"
	"slices"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func checkRootLaunch(ctx context.Context, tx *sql.Tx, run string, c Checkpoint) (bool, error) {
	if c.Capture == nil || c.Capture.RootLaunch == nil || c.Scope == nil || c.Scope.ScopeKind != "cgroup" ||
		c.Scope.RunID != run || c.Scope.SpawnWindow == nil || c.Scope.RecoveryAnchor == nil {
		return false, nil
	}
	s, w := c.Scope, c.Scope.SpawnWindow
	return c.Capture.RootLaunch.MatchesSavedEvents(ctx, tx, s.CgroupID, telemetry.SpawnIdentity{
		RunID: s.RunID, StartEventID: s.StartEventID, PID: s.RootPID,
		HostID: w.HostID, BootID: s.RecoveryAnchor.BootID, Before: w.Before, After: w.After,
	})
}

func (l *ExecutionLink) refreshLaunchAttribution() {
	l.LaunchAttribution = nil
	if l.Checkpoint == nil || l.Checkpoint.Capture == nil || l.Checkpoint.Capture.RootLaunch == nil || l.Manifest == nil {
		return
	}
	birth := l.Checkpoint.Capture.RootLaunch
	h := correlation.Hop{From: "run/" + l.Identity.LocalRunID, To: "root_launch", Origin: correlation.Independent,
		Rule: "agentprov.controlled_root_launch/v1", Grade: correlation.Unknown, Reasons: []correlation.Diagnostic{correlation.MissingIdentity}}
	h.Mechanism = correlation.MechanismSubprocess
	if l.launchChecked {
		h.To, h.Grade, h.Verification, h.Reasons = "process/"+birth.HostID+"/"+birth.Instance, correlation.Verified, "checked", nil
		h.Refs = []string{l.Manifest.CheckpointRef, "event/" + birth.StartEventID, "event/" + birth.ForkEventID}
	}
	a := correlation.Compose(append(slices.Clone(l.Attribution.Hops), h)...)
	l.LaunchAttribution = &a
}
