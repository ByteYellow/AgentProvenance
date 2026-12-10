package telemetry

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/byteyellow/agentprovenance/internal/sensor"
)

const workspaceCoverageEvent = "workspace_read_coverage"
const workspaceAccountingSource = "agentprov_workspace_accounting"
const WorkspaceScopeMethod = "workspace_capture_scope"

var workspaceFileKeys = []string{"workspace_capture", "workspace_capture_run_id", "workspace_root_inode",
	"workspace_mount_id", "workspace_file_inode", "workspace_parent_inode", "workspace_relative_path", "workspace_object_type", "path_observation"}
var workspaceCoverageKeys = []string{"schema_version", "workspace_capture_run_id", "workspace_root_inode", "workspace_mount_id",
	"cgroup_id", "host_id", "boot_id"}
var workspaceSpreadKeys = []string{"budget_spread_ms", "spread_budget_excluded"}
var workspaceRateCounters = []string{"directory_budget_excluded", "lookup_budget_excluded", "repeat_budget_excluded"}
var workspaceBatchCounters = []string{"open_wire_records", "open_batches"}
var workspaceLaneCounters = []string{"protected_failures", "ordinary_failures", "protected_queue_peak", "ordinary_queue_peak", "codec_errors",
	"out_of_order_records", "uncompressed_bytes", "aggregate_suppressed", "aggregate_groups"}

func decodeNativeRow(line []byte, target any) error {
	row, err := sensor.UnpackWorkspaceRow(line)
	if err != nil {
		return err
	}
	return json.Unmarshal(row, target)
}

var workspaceMissingCounters = []string{"missing_lookup_records", "missing_lookup_bytes", "missing_lookup_max_bytes", "missing_lookup_max_events",
	"missing_lookup_event_budget_excluded", "missing_lookup_byte_budget_excluded", "missing_lookup_candidates",
	"missing_lookup_kernel_budget_excluded", "missing_lookup_ring_loss", "missing_lookup_submitted"}
var workspaceCoverageCounters = []string{"scoped_read_entries", "outside_workspace", "object_not_verified", "failed_without_verified_object",
	"context_loss", "kernel_candidates", "kernel_budget_excluded", "ring_loss", "fd_result_mismatch", "submitted",
	"unfinished_at_task_exit", "scope_changed", "unfinished_at_shutdown", "records_emitted", "data_bytes", "privacy_excluded", "event_budget_excluded", "byte_budget_excluded", "invalid_record"}

func copyWorkspaceFields(dst, src map[string]any, keys []string) {
	for _, k := range keys {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
}

func checkWorkspaceReceiver(receiverRun, scope string) error {
	if receiverRun != "" && receiverRun != scope {
		return fmt.Errorf("workspace capture Run does not match receiver Run")
	}
	return nil
}

func positiveDecimal(v any) bool {
	s, ok := v.(string)
	n, err := strconv.ParseUint(s, 10, 64)
	return ok && err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

func validateWorkspaceIdentity(body map[string]any) error {
	id, _ := body["workspace_capture_run_id"].(string)
	mount, ok := numberField(body, "workspace_mount_id")
	if !sensor.ValidWorkspaceRunID(id) || !positiveDecimal(body["workspace_root_inode"]) || !ok || mount < 1 || mount > math.MaxInt32 || mount != math.Trunc(mount) {
		return fmt.Errorf("workspace capture requires a Run, pinned root inode and mount ID")
	}
	return nil
}

func validateWorkspaceFlags(schema string, body map[string]any) error {
	// Linux syscall bits apply even when verifying a bundle on macOS.
	const incompatible = 0o3 | 0o100 | 0o1000 // access mode, O_CREAT, O_TRUNC
	const oPath = 0o10000000
	v, present := body["open_flags"]
	if !present && schema == sensor.WorkspaceOpenSchema {
		return nil // Legacy open receipts predate open_flags.
	}
	text, _ := v.(string)
	if n, ok := v.(float64); ok && schema != sensor.WorkspacePathSchema && n >= 0 && n <= 1<<53-1 && n == math.Trunc(n) {
		text = strconv.FormatUint(uint64(n), 10)
	}
	flags, err := strconv.ParseUint(text, 10, 64)
	if schema == sensor.WorkspacePathSchema {
		if err != nil || flags&(incompatible|oPath) != oPath {
			return fmt.Errorf("workspace metadata lookup requires string O_PATH flags without access, create or truncate")
		}
	} else if err != nil || flags&(incompatible|oPath) != 0 {
		return fmt.Errorf("workspace open flags must describe a read-only file open")
	}
	return nil
}

func validateWorkspaceOpen(eventType string, body map[string]any) error {
	if err := validateWorkspaceIdentity(body); err != nil {
		return err
	}
	schema, _ := body["workspace_capture"].(string)
	missing := schema == sensor.WorkspaceMissingSchema
	switch schema {
	case sensor.WorkspacePathSchema:
		if eventType != "syscall_result" || body["operation"] != "file_lookup" || body["mode"] != "metadata" || body["observation_stage"] != "result" {
			return fmt.Errorf("workspace O_PATH evidence requires a metadata lookup result")
		}
		missing = body["syscall_outcome"] == "failure"
		if !missing {
			_, parent := body["workspace_parent_inode"]
			if errno, present := body["errno"]; parent || (present && errno != float64(0)) {
				return fmt.Errorf("successful workspace lookup cannot claim a missing parent receipt or an error")
			}
		}
	case sensor.WorkspaceMissingSchema:
		if eventType != "syscall_result" || body["operation"] != "file_open" || body["mode"] != "read" || body["observation_stage"] != "result" {
			return fmt.Errorf("workspace missing lookup requires a read-only open result")
		}
	case sensor.WorkspaceOpenSchema:
		if (eventType != "file_open" && eventType != "secret_path") || body["mode"] != "read" {
			return fmt.Errorf("workspace open requires a read-only file event")
		}
	default:
		return fmt.Errorf("unknown workspace file schema")
	}
	if err := validateWorkspaceFlags(schema, body); err != nil {
		return err
	}
	fd, ok := numberField(body, "syscall_result")
	if missing {
		errno, number := numberField(body, "errno")
		_, file := body["workspace_file_inode"]
		_, typ := body["workspace_object_type"]
		if body["path_observation"] != "failed_final_lookup_verified_parent" ||
			body["syscall_outcome"] != "failure" || !ok || fd != -2 || !number || errno != 2 || file || typ || !positiveDecimal(body["workspace_parent_inode"]) {
			return fmt.Errorf("workspace missing lookup requires ENOENT at a verified parent, without an opened file")
		}
	} else if body["path_observation"] != "installed_file_verified_ancestry" ||
		body["syscall_outcome"] != "success" || !ok || fd < 0 || fd > math.MaxInt32 || fd != math.Trunc(fd) ||
		body["workspace_parent_inode"] != nil || !positiveDecimal(body["workspace_file_inode"]) || (body["workspace_object_type"] != "regular_file" && body["workspace_object_type"] != "directory") {
		return fmt.Errorf("workspace open requires a verified installed file and successful descriptor result")
	}
	rel, _ := body["workspace_relative_path"].(string)
	name, _ := body["path"].(string)
	if rel == "" || len(rel) > 512 || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") ||
		!path.IsAbs(name) || path.Clean(name) != name || !utf8.ValidString(name) || strings.IndexFunc(name, func(r rune) bool { return r < 32 || r == 127 }) >= 0 ||
		(rel != "." && !strings.HasSuffix(name, "/"+rel)) || (rel == "." && body["workspace_object_type"] != "directory") {
		return fmt.Errorf("workspace open requires the verified relative path under the display root")
	}
	return nil
}

func validateWorkspaceCoverage(body map[string]any) error {
	if err := validateWorkspaceIdentity(body); err != nil {
		return err
	}
	schema, _ := body["schema_version"].(string)
	batched := schema == sensor.WorkspaceBatchCoverageSchema
	balanced := batched || schema == sensor.WorkspaceBalancedCoverageSchema
	split := schema == sensor.WorkspaceLaneCoverageSchema || balanced
	_, hasMissing := body["missing_lookup_max_bytes"]
	missing := schema == sensor.WorkspaceMissingCoverageSchema || split && hasMissing
	_, hasSpread := body["budget_spread_ms"]
	spread := schema == sensor.WorkspaceSpreadCoverageSchema || (missing || split) && hasSpread
	if (!split && !missing && !spread && schema != sensor.WorkspaceOpenCoverageSchema) || !positiveDecimal(body["cgroup_id"]) {
		return fmt.Errorf("workspace read coverage requires its schema and pinned cgroup ID")
	}
	if split {
		profile, _ := body["capture_profile"].(string)
		if !(sensor.WorkspaceReadOptions{Profile: profile}).Split() || (profile == sensor.WorkspaceBalanced) != balanced {
			return fmt.Errorf("invalid workspace capture profile")
		}
		counters := workspaceLaneCounters
		if balanced {
			counters = slices.Concat(counters, workspaceRateCounters)
		}
		if batched {
			counters = slices.Concat(counters, workspaceBatchCounters)
		}
		for _, k := range counters {
			v, ok := numberField(body, k)
			if !ok || v < 0 || v > 1<<53-1 || math.Trunc(v) != v {
				return fmt.Errorf("invalid workspace lane counter %q", k)
			}
		}
		groups, _ := numberField(body, "aggregate_groups")
		suppressed, _ := numberField(body, "aggregate_suppressed")
		if groups > suppressed || (suppressed > 0 && (profile != sensor.WorkspaceAggregate || groups == 0)) {
			return fmt.Errorf("invalid workspace aggregation counts")
		}
	}
	for k := range body {
		if split && (k == "capture_profile" || slices.Contains(workspaceLaneCounters, k)) || balanced && slices.Contains(workspaceRateCounters, k) || batched && slices.Contains(workspaceBatchCounters, k) {
			continue
		}
		if !slices.Contains(workspaceCoverageKeys, k) && !slices.Contains(workspaceCoverageCounters, k) && !(spread && slices.Contains(workspaceSpreadKeys, k)) && !(missing && slices.Contains(workspaceMissingCounters, k)) {
			return fmt.Errorf("unexpected workspace read coverage field %q", k)
		}
	}
	if spread {
		ms, okMS := numberField(body, "budget_spread_ms")
		n, okCount := numberField(body, "spread_budget_excluded")
		if !okMS || ms != math.Trunc(ms) || ms < 1000 || ms > 86400000 || !okCount || n != math.Trunc(n) || n < 0 || n > 1<<53-1 {
			return fmt.Errorf("workspace budget spread requires its duration and excluded count")
		}
	}
	for _, k := range workspaceCoverageCounters {
		v, ok := numberField(body, k)
		if !ok || v < 0 || v > 1<<53-1 || v != math.Trunc(v) {
			return fmt.Errorf("workspace read coverage field %q must be a nonnegative integer", k)
		}
	}
	if batched {
		n, _ := numberField(body, "records_emitted")
		frames, _ := numberField(body, "open_wire_records")
		batches, _ := numberField(body, "open_batches")
		submitted, _ := numberField(body, "submitted")
		if batches < 1 || batches > frames || n > submitted || n < frames+batches || n > frames+batches*(sensor.WorkspaceBatchLimit-1) {
			return fmt.Errorf("invalid workspace batch accounting")
		}
	}
	if missing {
		for _, k := range workspaceMissingCounters {
			v, ok := numberField(body, k)
			if !ok || v != math.Trunc(v) || v < 0 || v > 1<<53-1 {
				return fmt.Errorf("invalid workspace missing lookup counter %q", k)
			}
		}
		bytes, _ := numberField(body, "missing_lookup_bytes")
		maxBytes, _ := numberField(body, "missing_lookup_max_bytes")
		n, _ := numberField(body, "missing_lookup_records")
		maxN, _ := numberField(body, "missing_lookup_max_events")
		submitted, _ := numberField(body, "missing_lookup_submitted")
		if maxBytes < 1 || maxBytes > 16<<20 || bytes > maxBytes || maxN < 1 || maxN > 1000000 || n > maxN || n > submitted {
			return fmt.Errorf("invalid workspace missing lookup budget accounting")
		}
	}
	return nil
}

// ValidateWorkspaceScope verifies a Run assignment, not a Tool Call join.
// An execution binding remains mandatory for a claim below this boundary.
func ValidateWorkspaceScope(e EventRecord) error {
	if e.CorrelationMethod != WorkspaceScopeMethod || e.CorrelationConfidence != 1 || e.RunID == "" ||
		e.ToolCallID != "" || e.SessionID != "" || e.ProcessID != "" || e.SnapshotID != "" || !positiveDecimal(e.CgroupID) {
		return fmt.Errorf("workspace scope requires only a Run and captured cgroup")
	}
	raw, err := decodePayloadObject(e.Payload)
	if err != nil {
		return err
	}
	if e.EventType == workspaceCoverageEvent {
		if e.Source != workspaceAccountingSource || e.PID != 0 || e.TGID != 0 || e.PPID != 0 || raw["cgroup_id"] != e.CgroupID || raw["workspace_capture_run_id"] != e.RunID {
			return fmt.Errorf("workspace accounting Run or cgroup mismatch")
		}
		return validateWorkspaceCoverage(raw)
	}
	body, ok := raw["raw"].(map[string]any)
	meta, _ := raw["correlation"].(map[string]any)
	if e.Source != "agentprov_ebpf" || !ok || body["workspace_capture_run_id"] != e.RunID || meta["method"] != WorkspaceScopeMethod ||
		meta["scope_only"] != true || meta["confidence"] != float64(1) || meta["binding_id"] != nil || len(meta) != 3 {
		return fmt.Errorf("workspace file evidence requires its matching Run scope receipt")
	}
	for k := range raw {
		if k != "raw" && k != "correlation" && k != "runtime_process_identity" {
			return fmt.Errorf("unexpected workspace scope field %q", k)
		}
	}
	if _, present := body["workspace_capture"]; !present {
		return fmt.Errorf("workspace file schema is missing")
	}
	return validateRawBody(e.EventType, body)
}
