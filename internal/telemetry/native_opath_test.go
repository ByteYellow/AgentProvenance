package telemetry

import (
	"maps"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/security"
)

func nativePathAttempt() map[string]any {
	return map[string]any{
		"source": "agentprov_ebpf", "event_type": "file_open", "path": "/work/.env",
		"mode": "metadata", "operation": "file_lookup", "open_flags": "2621440",
		"operation_id": "syscall-v1:lookup", "observation_stage": "attempt",
	}
}

func TestNativeOPathPreservesObservation(t *testing.T) {
	for _, tc := range []struct {
		stage string
		kind  string
	}{
		{"attempt", "file_open"},
		{"result", "syscall_result"},
		{"attempt_and_result", "file_open"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			raw := nativePathAttempt()
			raw["event_type"], raw["observation_stage"] = tc.kind, tc.stage
			switch tc.stage {
			case "result":
				raw["syscall_result"], raw["syscall_outcome"] = float64(0), "success"
			case "attempt_and_result":
				raw["path_observation"], raw["syscall_outcome"] = "syscall_exit_retry", "failure"
				raw["syscall_result"], raw["errno"] = float64(-2), float64(2)
			}
			ev, ok, err := mapJSONLEvent(JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}, raw, 1)
			if err != nil || !ok || ev.EventType != tc.kind || ev.WorkspaceCaptureRun != "" || ev.RunID != "" {
				t.Fatalf("lookup mapped as %q (ok=%v run=%q): %v", ev.EventType, ok, ev.RunID, err)
			}
			body, err := decodePayloadObject(ev.Payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"mode", "path", "operation", "open_flags", "operation_id", "observation_stage",
				"path_observation", "syscall_result", "syscall_outcome", "errno"} {
				if body[k] != raw[k] {
					t.Errorf("%s=%v, want %v", k, body[k], raw[k])
				}
			}
			db, _ := nativeTestStore(t)
			id, err := IngestFiltered(db, ev)
			if err != nil {
				t.Fatal(err)
			}
			// Classification and path-based policy are independent. Exercise both
			// without granting a policy exemption based on a user-supplied mode.
			rec, matched, err := security.EvaluateRuntimeEvent(db, id)
			if err != nil || (tc.kind == "syscall_result" && matched) {
				t.Fatalf("unexpected result policy: %+v %v", rec, err)
			}
			t.Logf("stored type=%s, path policy matched=%t rule=%q", ev.EventType, matched, rec.RuleID)
		})
	}
}

func TestNativeOPathRejectsFalseMetadata(t *testing.T) {
	for _, change := range []map[string]any{
		{"open_flags": nil}, {"open_flags": float64(2097152)}, {"open_flags": "0"},
		{"open_flags": "2097153"}, {"open_flags": "2097154"}, {"open_flags": "2097155"},
		{"open_flags": "2097216"}, {"open_flags": "2097664"}, {"open_flags": "O_PATH"},
		{"open_flags": "18446744073709551616"}, {"operation": "file_open"}, {"operation": nil},
		{"event_type": "file_write"}, {"type": "file_write"}, {"source": "other"},
		{"event_type": "open"}, {"event_type": "openat"},
		{"observation_stage": "attempt_and_result", "path_observation": "syscall_exit_retry"},
		{"observation_stage": "result", "event_type": "syscall_result"},
		{"observation_stage": "result", "syscall_result": float64(-2)},
		{"event_type": "syscall_result", "observation_stage": "result", "syscall_result": float64(3), "open_flags": "0"},
	} {
		row := nativePathAttempt()
		maps.Copy(row, change)
		if _, _, err := mapNative(row); err == nil {
			t.Errorf("accepted invalid metadata assertion %v", change)
		}
	}
}

func TestNativeOPathKeepsPathBytes(t *testing.T) {
	row := nativePathAttempt()
	row["path"] = " .env "
	ev, ok, err := mapNative(row)
	if err != nil || !ok {
		t.Fatalf("lookup: ok=%v err=%v", ok, err)
	}
	body, err := decodePayloadObject(ev.Payload)
	if err != nil || body["path"] != row["path"] {
		t.Fatalf("changed lookup path: %v %v", body["path"], err)
	}
}

func TestNativeOPathDoesNotDowngradeReadOrWrite(t *testing.T) {
	for mode, want := range map[string]string{"read": "secret_path", "write": "file_write"} {
		row := nativePathAttempt()
		row["mode"], row["operation"] = mode, "file_open"
		got, ok, err := mapNative(row)
		if err != nil || !ok || got.EventType != want {
			t.Errorf("flags alone changed %s into %q: %v", mode, got.EventType, err)
		}
	}
}
