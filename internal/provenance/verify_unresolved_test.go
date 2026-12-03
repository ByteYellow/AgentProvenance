package provenance

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestVerifyBindingsDoesNotInventUnresolvedContext(t *testing.T) {
	paths, err := store.Init(filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := telemetry.IngestFiltered(db, telemetry.IngestEvent{
		RunID: "run", Source: "filtered_telemetry", EventType: "execve", Payload: `{"argv":["fixture"]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method     string
		confidence float64
		missing    bool
	}{
		{"", 0, false}, {"unresolved", 0, false}, {"ambiguous_binding", 0, false},
		{"pid_time_window", 0.8, true}, {"process_instance_id", 1, true},
	} {
		if _, err := db.Exec(`UPDATE events SET correlation_method=?, correlation_confidence=? WHERE id=?`, tc.method, tc.confidence, id); err != nil {
			t.Fatal(err)
		}
		missing := false
		err := verifyExecutionContextBindings(db, "run", func(severity, kind, id, format string, args ...any) {
			if kind == "missing_execution_context_binding" {
				missing = true
			}
		})
		if err != nil || missing != tc.missing {
			t.Fatalf("method=%q confidence=%g: missing=%v err=%v", tc.method, tc.confidence, missing, err)
		}
	}
}

func TestVerifyWorkspaceScopeRequiresEvidenceWithoutInventingATool(t *testing.T) {
	paths, err := store.Init(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const body = `{"workspace_capture":"agentprov.workspace_open/v1","workspace_capture_run_id":"run","workspace_root_inode":"81","workspace_mount_id":12,"workspace_file_inode":"184","workspace_relative_path":"task.txt","workspace_object_type":"regular_file","path_observation":"installed_file_verified_ancestry","path":"/work/task.txt","mode":"read","syscall_outcome":"success","syscall_result":5}`
	id, err := telemetry.IngestFiltered(db, telemetry.IngestEvent{RunID: "run", CgroupID: "9", Source: "agentprov_ebpf", EventType: "file_open", Payload: body})
	if err != nil {
		t.Fatal(err)
	}
	var saved string
	if err = db.QueryRow("SELECT payload FROM events WHERE id=?", id).Scan(&saved); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tool, payload string
		pass                bool
	}{
		{"run only", "", saved, true},
		{"extra call", "other", saved, false},
		{"other Run", "", strings.Replace(saved, `"workspace_capture_run_id":"run"`, `"workspace_capture_run_id":"different"`, 1), false},
		{"no capture receipt", "", `{"path":"/work/task.txt"}`, false},
		{"wrong boundary", "", strings.Replace(saved, `"scope_only":true`, `"scope_only":false`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec("UPDATE events SET payload=?,tool_call_id=? WHERE id=?", tc.payload, tc.tool, id); err != nil {
				t.Fatal(err)
			}
			result, err := Verify(db, "run")
			if err != nil {
				t.Fatal(err)
			}
			rejected := false
			for _, issue := range result.Issues {
				if issue.Kind == "invalid_workspace_capture_scope" {
					rejected = true
				}
			}
			if tc.pass && result.ErrorCount != 0 || !tc.pass && !rejected {
				t.Fatalf("verify: %+v", result.Issues)
			}
		})
	}
}
