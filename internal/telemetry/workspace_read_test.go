package telemetry

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

func workspaceFileFixture() map[string]any {
	return map[string]any{"source": "agentprov_ebpf", "event_type": "file_open", "workspace_capture": "agentprov.workspace_open/v1",
		"workspace_capture_run_id": "run-scope", "workspace_root_inode": "7", "workspace_mount_id": float64(42), "workspace_file_inode": "11",
		"workspace_relative_path": "lib/data", "workspace_object_type": "regular_file", "path_observation": "installed_file_verified_ancestry",
		"path": "/work/lib/data", "mode": "read", "syscall_outcome": "success", "syscall_result": float64(3), "operation_id": "syscall-v1:xyz",
		"cgroup_id": "17", "body": "unrelated data must not be copied"}
}

func TestWorkspaceCaptureSurvivesMappingWithoutGrantingCallAuthority(t *testing.T) {
	raw := workspaceFileFixture()
	ev, ok, err := mapJSONLEvent(JSONLIngestOptions{Format: "native"}, raw, 1)
	if err != nil || !ok || ev.RunID != "" || ev.ToolCallID != "" || !strings.Contains(ev.Payload, "workspace_relative_path") || strings.Contains(ev.Payload, "unrelated data") {
		t.Fatalf("evidence scope or retention: %+v %v %v", ev, ok, err)
	}
	if _, _, err = mapJSONLEvent(JSONLIngestOptions{Format: "native", RunID: "different"}, raw, 1); err == nil {
		t.Fatal("accepted conflicting receiver Run")
	}
	db, _ := nativeTestStore(t)
	if _, err = correlation.RecordBinding(db, correlation.Binding{RunID: "other", SessionID: "s", ToolCallID: "t", ProcessID: "p", CgroupID: "17", PID: 11,
		StartedAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), BindingSource: "test"}); err != nil {
		t.Fatal(err)
	}
	ev.PID = 11
	id, err := IngestFiltered(db, ev)
	if err != nil {
		t.Fatal(err)
	}
	var run, call, method string
	if err = db.QueryRow("SELECT COALESCE(run_id,''),COALESCE(tool_call_id,''),correlation_method FROM events WHERE id=?", id).Scan(&run, &call, &method); err != nil || run != "" || call != "" || method != "unresolved" {
		t.Fatalf("conflicting binding %s %s %s: %v", run, call, method, err)
	}
}

func TestWorkspaceCoverageIsOnlyAboutTheRun(t *testing.T) {
	raw := map[string]any{"source": "agentprov_ebpf", "event_type": "workspace_read_coverage", "schema_version": "agentprov.workspace_open_coverage/v1",
		"workspace_capture_run_id": "run-scope", "workspace_root_inode": "7", "workspace_mount_id": float64(42), "cgroup_id": "17"}
	for _, k := range strings.Fields("scoped_read_entries outside_workspace object_not_verified failed_without_verified_object context_loss kernel_candidates kernel_budget_excluded ring_loss fd_result_mismatch submitted unfinished_at_task_exit scope_changed unfinished_at_shutdown records_emitted data_bytes privacy_excluded event_budget_excluded byte_budget_excluded invalid_record") {
		raw[k] = float64(0)
	}
	raw["scoped_read_entries"] = float64(4)
	raw["failed_without_verified_object"] = float64(2)
	raw["ring_loss"] = float64(1)
	raw["byte_budget_excluded"] = float64(1)
	raw["private_debug_path"] = "do not store"
	ev, ok, err := mapJSONLEvent(JSONLIngestOptions{Format: "native", RunID: "run-scope", ToolCallID: "wrong", AttemptID: "wrong"}, raw, 1)
	if err != nil || !ok || ev.RunID != "run-scope" || ev.ToolCallID != "" || ev.AttemptID != "" || strings.Contains(ev.Payload, "private_debug") {
		t.Fatalf("bad coverage event: %+v %v %v", ev, ok, err)
	}
	var b map[string]any
	if err = json.Unmarshal([]byte(ev.Payload), &b); err != nil || b["ring_loss"] != float64(1) || b["failed_without_verified_object"] != float64(2) {
		t.Fatalf("missing counters: %s", ev.Payload)
	}
	db, _ := nativeTestStore(t)
	if _, err = correlation.RecordBinding(db, correlation.Binding{RunID: "run-scope", SessionID: "s", ToolCallID: "near", CgroupID: "17", StartedAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano), BindingSource: "test"}); err != nil {
		t.Fatal(err)
	}
	id, err := IngestFiltered(db, ev)
	if err != nil {
		t.Fatal(err)
	}
	var run, call, method string
	if err = db.QueryRow("SELECT COALESCE(run_id,''),COALESCE(tool_call_id,''),correlation_method FROM events WHERE id=?", id).Scan(&run, &call, &method); err != nil || run != "run-scope" || call != "" || method != "workspace_capture_scope" {
		t.Fatalf("wrong coverage owner %s %s %s %v", run, call, method, err)
	}
	report, err := BuildCorrelationReport(db, CorrelationReportOptions{EventID: id})
	if err != nil || len(report.Items) != 1 || len(report.Items[0].Attribution.Reasons) != 2 ||
		report.Items[0].Attribution.Reasons[0] != correlation.BudgetExhausted || report.Items[0].Attribution.Reasons[1] != correlation.Degraded {
		t.Fatalf("missing coverage reasons: %+v %v", report, err)
	}
	delete(raw, "ring_loss")
	if _, _, err = mapJSONLEvent(JSONLIngestOptions{Format: "native"}, raw, 2); err == nil {
		t.Fatal("missing loss count became zero")
	}
}

func TestWorkspaceScopePersistsAfterPendingBindingsExpire(t *testing.T) {
	db, paths := nativeTestStore(t)
	n := nativeTestStream(t, db, paths, NativeStreamOptions{Ingest: JSONLIngestOptions{WorkspaceReadRunID: "run-scope", DropUncorrelated: true}, BatchEvents: 2})
	row, _ := json.Marshal(workspaceFileFixture())
	if _, err := n.Write(append(row, '\n')); err != nil {
		t.Fatal(err)
	}
	nativeWrite(t, n, "external", "/work/lib/data")
	if _, err := db.Exec("UPDATE telemetry_spool_batches SET expires_at=0, retry_at=0"); err != nil {
		t.Fatal(err)
	}
	if err := n.Process(16); err != nil {
		t.Fatal(err)
	}
	var count int
	var run, call, method, payload string
	if err := db.QueryRow("SELECT COUNT(*) FROM events").Scan(&count); err != nil || count != 1 {
		t.Fatalf("events %d: %v", count, err)
	}
	if err := db.QueryRow("SELECT run_id,tool_call_id,correlation_method,payload FROM events").Scan(&run, &call, &method, &payload); err != nil || run != "run-scope" || call != "" || method != "workspace_capture_scope" || !strings.Contains(payload, `"scope_only":true`) {
		t.Fatalf("invalid run-only event: %s %s %s %s: %v", run, call, method, payload, err)
	}
	if err := ValidateStoredPayload("file_open", payload); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceSpreadCoverageIsVersionedAndScoped(t *testing.T) {
	base := map[string]any{"source": "agentprov_ebpf", "event_type": "workspace_read_coverage",
		"schema_version": "agentprov.workspace_open_coverage/v2", "workspace_capture_run_id": "run-spread",
		"workspace_root_inode": "41", "workspace_mount_id": 7, "cgroup_id": "17",
		"spread_budget_excluded": 5, "budget_spread_ms": 2000, "private_debug_path": "/never-export"}
	for _, key := range workspaceCoverageCounters {
		base[key] = 0
	}
	mapped := func(row map[string]any) (IngestEvent, error) {
		b, _ := json.Marshal(row)
		var decoded map[string]any
		if err := json.Unmarshal(b, &decoded); err != nil {
			t.Fatal(err)
		}
		e, _, err := mapJSONLEvent(JSONLIngestOptions{Format: "native", RunID: "run-spread", ToolCallID: "not-an-owner"}, decoded, 1)
		return e, err
	}
	ev, err := mapped(base)
	if err != nil || ev.ToolCallID != "" || !strings.Contains(ev.Payload, `"spread_budget_excluded":5`) ||
		strings.Contains(ev.Payload, "never-export") {
		t.Fatalf("spread receipt: %+v %v", ev, err)
	}
	db, _ := nativeTestStore(t)
	id, err := IngestFiltered(db, ev)
	if err != nil {
		t.Fatal(err)
	}
	var run, method, call, payload string
	if err := db.QueryRow("SELECT run_id,correlation_method,COALESCE(tool_call_id,''),payload FROM events WHERE id=?", id).Scan(&run, &method, &call, &payload); err != nil ||
		run != "run-spread" || method != WorkspaceScopeMethod || call != "" || !strings.Contains(payload, `"budget_spread_ms":2000`) {
		t.Fatalf("stored spread coverage: %v %s %s %s", err, run, method, call)
	}
	for _, bad := range []map[string]any{{"budget_spread_ms": 0}, {"spread_budget_excluded": nil}, {"budget_spread_ms": 86400001},
		{"spread_budget_excluded": -1}, {"schema_version": "agentprov.workspace_open_coverage/v1"}} {
		row := maps.Clone(base)
		maps.Copy(row, bad)
		if _, err := mapped(row); err == nil {
			t.Fatalf("accepted invalid spread metadata: %v", bad)
		}
	}
}

func TestWorkspaceOpenSchemaRejectsUnsupportedClaims(t *testing.T) {
	unrelated := map[string]any{"source": "agentprov_ebpf", "event_type": "execve", "command": "true",
		"workspace_capture": "unrelated", "workspace_capture_run_id": "run-scope"}
	e, ok, err := mapJSONLEvent(JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}, unrelated, 1)
	if err != nil || !ok || e.RunID != "" || e.WorkspaceCaptureRun != "" {
		t.Fatalf("node traffic inherited workspace Run: %+v %v", e, err)
	}
	for _, mutation := range []map[string]any{
		{"workspace_capture": "future"}, {"workspace_mount_id": 0}, {"workspace_root_inode": "0"},
		{"workspace_relative_path": "../outside"}, {"workspace_relative_path": "elsewhere"}, {"syscall_result": -2},
		{"syscall_outcome": "failure"}, {"workspace_object_type": "socket"}, {"mode": "write"}, {"path_observation": "estimated"},
	} {
		row := workspaceFileFixture()
		maps.Copy(row, mutation)
		if _, _, err := mapJSONLEvent(JSONLIngestOptions{Format: "native"}, row, 1); err == nil {
			t.Fatalf("accepted %+v", mutation)
		}
	}
}

func TestWorkspaceOpenFlagsMatchTheClaim(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags any
		valid bool
	}{
		{"legacy_flags_absent", nil, true}, {"read_only", "0", true}, {"close_on_exec", "524288", true},
		{"path_handle", "2097152", false}, {"path_handle_with_close_on_exec", "2621440", false},
		{"write_only", "1", false}, {"read_write", "2", false}, {"create", "64", false},
		{"truncate", "512", false}, {"unparseable", "read", false}, {"negative", "-1", false},
		{"numeric_read_only", float64(0), true}, {"numeric_path_handle", float64(2097152), false},
		{"fractional", 0.25, false}, {"inexact_integer", float64(1 << 54), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := workspaceFileFixture()
			if tc.flags != nil {
				raw["open_flags"] = tc.flags
			}
			_, _, importErr := mapJSONLEvent(JSONLIngestOptions{Format: "native"}, raw, 1)
			stored, err := json.Marshal(map[string]any{"raw": raw})
			if err != nil {
				t.Fatal(err)
			}
			verifyErr := ValidateStoredPayload("file_open", string(stored))
			if (importErr == nil) != tc.valid || (verifyErr == nil) != tc.valid {
				t.Fatalf("valid=%t: import=%v stored=%v", tc.valid, importErr, verifyErr)
			}
		})
	}
}

func TestWorkspaceMissingLookupIsAFailedResultNotAFile(t *testing.T) {
	raw := workspaceFileFixture()
	delete(raw, "workspace_object_type")
	delete(raw, "workspace_file_inode")
	maps.Copy(raw, map[string]any{"event_type": "syscall_result", "operation": "file_open", "observation_stage": "result",
		"workspace_capture": "agentprov.workspace_missing_lookup/v1", "workspace_parent_inode": "33", "path_observation": "failed_final_lookup_verified_parent",
		"syscall_outcome": "failure", "syscall_result": float64(-2), "errno": float64(2), "open_flags": "0"})
	opts := JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}
	ev, ok, err := mapJSONLEvent(opts, raw, 1)
	if err != nil || !ok || ev.EventType != "syscall_result" || ev.WorkspaceCaptureRun != "run-scope" || !strings.Contains(ev.Payload, "workspace_parent_inode") {
		t.Fatalf("missing failed lookup scope: %+v %v", ev, err)
	}
	db, _ := nativeTestStore(t)
	id, err := IngestFiltered(db, ev)
	if err != nil {
		t.Fatal(err)
	}
	var run, method, payload string
	if err = db.QueryRow("SELECT run_id,correlation_method,payload FROM events WHERE id=? AND COALESCE(tool_call_id,'')=''", id).Scan(&run, &method, &payload); err != nil ||
		run != "run-scope" || method != WorkspaceScopeMethod || strings.Contains(payload, "workspace_file_inode") {
		t.Fatalf("stored failure: %v %s %s %s", err, run, method, payload)
	}
	if err = ValidateWorkspaceScope(EventRecord{EventType: ev.EventType, Source: ev.Source, CgroupID: ev.CgroupID, RunID: run, CorrelationMethod: method, CorrelationConfidence: 1, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	for _, change := range []map[string]any{{"syscall_result": float64(0)}, {"errno": float64(13)}, {"event_type": "file_open"}, {"operation": "network_connect"},
		{"workspace_file_inode": "44"}, {"workspace_object_type": "regular_file"}, {"workspace_parent_inode": "0"}, {"observation_stage": "attempt"},
		{"workspace_relative_path": "."}, {"workspace_relative_path": "../outside"}, {"open_flags": "1"}, {"open_flags": nil}} {
		bad := maps.Clone(raw)
		maps.Copy(bad, change)
		if _, _, err := mapJSONLEvent(opts, bad, 1); err == nil {
			t.Errorf("accepted false claim: %v", change)
		}
	}
}

func workspacePathFixture(missing bool) map[string]any {
	raw := workspaceFileFixture()
	maps.Copy(raw, map[string]any{
		"workspace_capture": "agentprov.workspace_path/v1", "event_type": "syscall_result",
		"operation": "file_lookup", "mode": "metadata", "observation_stage": "result",
		"open_flags": "2621440", "syscall_result": float64(0), // O_PATH | O_CLOEXEC, fd 0
		"path": "/work/lib/.env", "workspace_relative_path": "lib/.env",
	})
	if missing {
		delete(raw, "workspace_file_inode")
		delete(raw, "workspace_object_type")
		maps.Copy(raw, map[string]any{"workspace_parent_inode": "33", "path_observation": "failed_final_lookup_verified_parent",
			"syscall_outcome": "failure", "syscall_result": float64(-2), "errno": float64(2)})
	}
	return raw
}

func TestWorkspacePathIsOnlyAMetadataResult(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  map[string]any
	}{
		{"regular_file", workspacePathFixture(false)},
		{"root_directory", workspacePathFixture(false)},
		{"missing", workspacePathFixture(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw
			if tc.name == "root_directory" {
				maps.Copy(raw, map[string]any{"path": "/work", "workspace_relative_path": ".", "workspace_object_type": "directory",
					"workspace_file_inode": "7", "open_flags": "2097152", "syscall_result": float64(9)})
			}
			opts := JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}
			ev, ok, err := mapJSONLEvent(opts, raw, 1)
			if err != nil || !ok || ev.EventType != "syscall_result" || ev.WorkspaceCaptureRun != "run-scope" || ev.RunID != "run-scope" {
				t.Fatalf("metadata mapping: %+v %v %v", ev, ok, err)
			}
			body, err := decodePayloadObject(ev.Payload)
			if err != nil || body["body"] != nil {
				t.Fatalf("unexpected metadata payload: %s %v", ev.Payload, err)
			}
			for _, k := range append([]string{"path", "operation", "mode", "observation_stage", "open_flags", "operation_id",
				"syscall_outcome", "syscall_result", "errno"}, workspaceFileKeys...) {
				if body[k] != raw[k] {
					t.Errorf("lost %s: got %v, want %v", k, body[k], raw[k])
				}
			}
			db, _ := nativeTestStore(t)
			id, err := IngestFiltered(db, ev)
			if err != nil {
				t.Fatal(err)
			}
			var stored EventRecord
			err = db.QueryRow("SELECT event_type,source,run_id,cgroup_id,COALESCE(tool_call_id,''),correlation_method,correlation_confidence,payload FROM events WHERE id=?", id).
				Scan(&stored.EventType, &stored.Source, &stored.RunID, &stored.CgroupID, &stored.ToolCallID, &stored.CorrelationMethod, &stored.CorrelationConfidence, &stored.Payload)
			if err != nil || stored.EventType != "syscall_result" || stored.RunID != "run-scope" || stored.CorrelationMethod != WorkspaceScopeMethod {
				t.Fatalf("stored lookup: %+v %v", stored, err)
			}
			if err := ValidateStoredPayload(stored.EventType, stored.Payload); err != nil {
				t.Fatal(err)
			}
			if err := ValidateWorkspaceScope(stored); err != nil {
				t.Fatal(err)
			}
			stored.RunID = "different"
			if err := ValidateWorkspaceScope(stored); err == nil {
				t.Fatal("stored lookup passed for a different Run")
			}
			for _, bad := range []JSONLIngestOptions{{Format: "native", RunID: "different"}, {Format: "native", WorkspaceReadRunID: "different"}} {
				if _, _, err := mapJSONLEvent(bad, raw, 1); err == nil {
					t.Fatal("accepted conflicting receiver Run")
				}
			}
		})
	}
}

func TestWorkspacePathRejectsInvalidClaims(t *testing.T) {
	reject := func(raw map[string]any) {
		t.Helper()
		_, _, importErr := mapJSONLEvent(JSONLIngestOptions{Format: "native"}, raw, 1)
		stored := mustJSON(map[string]any{"raw": raw})
		verifyErr := ValidateStoredPayload(raw["event_type"].(string), stored)
		if importErr == nil || verifyErr == nil {
			t.Errorf("invalid lookup: import=%v stored=%v row=%v", importErr, verifyErr, raw)
		}
	}
	for _, missing := range []bool{false, true} {
		base := workspacePathFixture(missing)
		delete(base, "open_flags")
		reject(base)
		for _, flags := range []any{nil, "0", float64(2097152), "O_PATH", "-1", "2097153", "2097154", "2097155", "2097216", "2097664"} {
			base["open_flags"] = flags
			reject(base)
		}
		for _, change := range []map[string]any{
			{"event_type": "file_open"}, {"event_type": "secret_path"}, {"event_type": "execve", "command": "true"},
			{"operation": "file_open"}, {"mode": "read"}, {"observation_stage": "attempt_and_result"},
			{"workspace_root_inode": "0"}, {"workspace_mount_id": 0}, {"workspace_capture_run_id": ""},
			{"workspace_relative_path": "../escape"}, {"path": "/work/unrelated"}, {"path_observation": "estimated"},
		} {
			row := workspacePathFixture(missing)
			maps.Copy(row, change)
			reject(row)
		}
	}
	for _, change := range []map[string]any{
		{"syscall_result": -1}, {"syscall_result": 0.5}, {"syscall_result": "3"}, {"syscall_outcome": "failure"},
		{"workspace_file_inode": "0"}, {"workspace_parent_inode": "33"}, {"workspace_object_type": "symlink"},
		{"path_observation": "failed_final_lookup_verified_parent"}, {"errno": 2},
	} {
		row := workspacePathFixture(false)
		maps.Copy(row, change)
		reject(row)
	}
	for _, change := range []map[string]any{
		{"syscall_result": -13}, {"syscall_result": 0}, {"errno": 13}, {"errno": nil}, {"syscall_outcome": "success"},
		{"workspace_parent_inode": "0"}, {"workspace_file_inode": "11"}, {"workspace_object_type": "directory"},
		{"path_observation": "installed_file_verified_ancestry"}, {"workspace_relative_path": ".", "path": "/work"},
	} {
		row := workspacePathFixture(true)
		maps.Copy(row, change)
		reject(row)
	}
	for _, flags := range []any{"2097152", float64(2621440)} {
		row := workspacePathFixture(true)
		maps.Copy(row, map[string]any{"workspace_capture": "agentprov.workspace_missing_lookup/v1",
			"operation": "file_open", "mode": "read", "open_flags": flags})
		reject(row)
	}
}

func TestWorkspaceMissingCoverageUsesSeparateBudget(t *testing.T) {
	base := map[string]any{"schema_version": "agentprov.workspace_open_coverage/v3", "workspace_capture_run_id": "run", "workspace_root_inode": "7", "workspace_mount_id": float64(3), "cgroup_id": "9"}
	for _, keys := range [][]string{workspaceCoverageCounters, workspaceMissingCounters} {
		for _, key := range keys {
			base[key] = float64(0)
		}
	}
	maps.Copy(base, map[string]any{"missing_lookup_max_events": float64(8), "missing_lookup_max_bytes": float64(8192), "missing_lookup_submitted": float64(2), "missing_lookup_records": float64(2), "missing_lookup_bytes": float64(3070)})
	if err := validateWorkspaceCoverage(base); err != nil {
		t.Fatal(err)
	}
	for _, change := range []map[string]any{{"missing_lookup_bytes": float64(8193)}, {"missing_lookup_records": float64(3)}, {"missing_lookup_submitted": nil}, {"missing_lookup_max_bytes": float64(0)}, {"schema_version": "agentprov.workspace_open_coverage/v2"}, {"spread_budget_excluded": float64(0)}} {
		row := maps.Clone(base)
		maps.Copy(row, change)
		if err := validateWorkspaceCoverage(row); err == nil {
			t.Errorf("accepted invalid accounting: %v", change)
		}
	}
	base["budget_spread_ms"], base["spread_budget_excluded"] = float64(1000), float64(3)
	if err := validateWorkspaceCoverage(base); err != nil {
		t.Fatal(err)
	}
}
