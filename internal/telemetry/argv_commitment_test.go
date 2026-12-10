package telemetry

import (
	"strings"
	"testing"
)

func TestNativeArgvCommitmentIsBoundedAndPreserved(t *testing.T) {
	arg := strings.Repeat("x", 31)
	digest := "installed-v1:" + strings.Repeat("a", 64)
	raw := map[string]any{"path": "/bin/task", "event_type": "execve", "command": "task " + arg, "argv": []any{"task", arg}, "argv_truncated": true, "process_instance_id": "b:1:42", "argv_commitment": digest}
	if e, ok, err := mapNative(raw); err != nil || !ok || !strings.Contains(e.Payload, digest) {
		t.Fatalf("commitment lost: %v", err)
	}
	for key, value := range map[string]any{"argv_truncated": false, "argv_commitment": "secret", "command": "different", "process_instance_id": "", "argv": nil} {
		old := raw[key]
		raw[key] = value
		if _, ok, err := mapNative(raw); err == nil || ok {
			t.Errorf("%s: invalid field accepted", key)
		}
		raw[key] = old
	}
}

func TestNativeScriptOperandRequiresOriginalEntry(t *testing.T) {
	arg := strings.Repeat("y", 31)
	digest := "script-operand-v1:" + strings.Repeat("c", 64)
	raw := map[string]any{"path": "/bin/task", "event_type": "execve", "command": "task " + arg, "argv": []any{"task", arg}, "argv_truncated": true, "process_instance_id": "b:1:42", "argv_commitment": digest}
	if event, ok, err := mapNative(raw); err != nil || !ok || !strings.Contains(event.Payload, digest) {
		t.Fatalf("lost script entry: %v", err)
	}
	for key, value := range map[string]any{"argv": []any{}, "command": "", "argv_entry_incomplete": true, "exec_arguments_source": "installed_vector", "path": "/usr/bin/other", "argv_commitment": digest + "0"} {
		orig, had := raw[key]
		raw[key] = value
		if _, ok, err := mapNative(raw); ok || err == nil {
			t.Errorf("accepted inconsistent %s", key)
		}
		if had {
			raw[key] = orig
		} else {
			delete(raw, key)
		}
	}
}
