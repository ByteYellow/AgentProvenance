package telemetry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

// RootLaunch identifies only the process created by the controlled launcher,
// not later execs within it or processes it subsequently forked.
type RootLaunch struct {
	StartEventID string `json:"start_event_id"`
	ForkEventID  string `json:"fork_event_id"`
	HostID       string `json:"host_id"`
	BootID       string `json:"boot_id"`
	PID          int64  `json:"pid"`
	Birth        string `json:"process_start_ns"`
	Instance     string `json:"process_instance_id"`
}

type SpawnIdentity struct {
	RunID, StartEventID, HostID, BootID string
	PID                                 int64
	Before, After                       uint64
}

// ReadRootLaunch joins a saved successful Start to a birth in the owned
// cgroup and this collector's closed spool interval. Imported telemetry with
// the same source label has no membership in those batches.
func (n *NativeStream) ReadRootLaunch(ctx context.Context, prefix NativeScopePrefix, spawn SpawnIdentity) (*RootLaunch, error) {
	if prefix.CollectorID != n.producerID || prefix.CgroupID == "" || prefix.CgroupID == "0" ||
		spawn.HostID == "" || spawn.BootID == "" || spawn.Before == 0 || spawn.After < spawn.Before || spawn.PID <= 0 {
		return nil, nil
	}
	rows, err := n.service.DB.QueryContext(ctx, `SELECT e.id,e.payload FROM telemetry_spool_batches b
		JOIN telemetry_batches r ON r.native_spool_id=b.id AND r.native_spool_id!='' AND r.file_sha256=b.file_sha256 AND r.run_id=?
		JOIN json_each(r.event_ids_json) j
		JOIN events e ON e.id=j.value
		JOIN events s ON s.id=? AND s.run_id=e.run_id AND s.source='record' AND s.event_type='exec_start' AND s.pid=e.pid AND s.ppid=e.ppid
		WHERE b.format='native' AND b.native_collector_id=? AND b.native_first_sequence>? AND b.native_first_sequence<=?
		AND e.run_id=? AND e.cgroup_id=? AND e.source='agentprov_ebpf' AND e.event_type='process_observed' AND e.pid=?
		ORDER BY b.native_first_sequence,r.id,CAST(j.key AS INTEGER)`, spawn.RunID, spawn.StartEventID, prefix.CollectorID, prefix.After, prefix.Through, spawn.RunID, prefix.CgroupID, spawn.PID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found *RootLaunch
	for rows.Next() {
		var id, payload string
		if err := rows.Scan(&id, &payload); err != nil {
			return nil, err
		}
		body, err := decodePayloadObject(payload)
		if err != nil {
			return nil, err
		}
		r := spawn.matchBirth(id, unwrapStoredPayload(body))
		if r != nil {
			if found != nil && r.Instance != found.Instance {
				return nil, nil
			}
			if found == nil {
				found = r
			}
		}
	}
	return found, rows.Err()
}

func (s SpawnIdentity) matchBirth(id string, raw map[string]any) *RootLaunch {
	if raw["observation"] != "kernel_fork" || raw["host_id"] != s.HostID || raw["boot_id"] != s.BootID {
		return nil
	}
	birth := stringField(raw, "process_start_ns")
	ns, err := strconv.ParseUint(birth, 10, 64)
	fork, ferr := strconv.ParseUint(stringField(raw, "monotonic_ns"), 10, 64)
	instance := correlation.CanonicalProcessInstance(stringField(raw, "process_instance_id"), s.PID)
	if err != nil || ferr != nil || ns < s.Before || ns > fork || fork > s.After ||
		instance != fmt.Sprintf("%s:%d:%s", s.BootID, s.PID, birth) {
		return nil
	}
	return &RootLaunch{StartEventID: s.StartEventID, ForkEventID: id, HostID: s.HostID,
		BootID: s.BootID, PID: s.PID, Birth: birth, Instance: instance}
}

// MatchesSavedEvents rechecks the two references in a signed checkpoint
// against the receiver's own selection, without requiring its source spool.
func (r RootLaunch) MatchesSavedEvents(ctx context.Context, tx *sql.Tx, group string, s SpawnIdentity) (bool, error) {
	if group == "" || group == "0" || s.HostID == "" || s.BootID == "" || r.StartEventID != s.StartEventID || r.PID != s.PID || s.Before == 0 || s.After < s.Before {
		return false, nil
	}
	var payload string
	err := tx.QueryRowContext(ctx, `SELECT e.payload FROM events e JOIN events s ON s.id=? AND s.run_id=e.run_id
		AND s.source='record' AND s.event_type='exec_start' AND s.pid=e.pid AND s.ppid=e.ppid
		WHERE e.id=? AND e.run_id=? AND e.pid=? AND e.cgroup_id=? AND e.source='agentprov_ebpf' AND e.event_type='process_observed'`,
		s.StartEventID, r.ForkEventID, s.RunID, s.PID, group).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	body, err := decodePayloadObject(payload)
	if err != nil {
		return false, err
	}
	match := s.matchBirth(r.ForkEventID, unwrapStoredPayload(body))
	return match != nil && *match == r, nil
}
