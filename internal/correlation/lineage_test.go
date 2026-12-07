package correlation

import (
	"fmt"
	"strings"
	"testing"
)

func TestNativeLifetimeScopeAndLineage(t *testing.T) {
	const boot = "12345678-1234-1234-1234-123456789abc"
	const at = "2026-10-17T00:00:02Z"
	raw := func(pid, ppid int64) RawIdentity {
		return RawIdentity{HostID: "h", PID: pid, PPID: ppid, CgroupID: "outer", ContainerID: "shared", Timestamp: at,
			ProcessInstanceID:       fmt.Sprintf("%s:%d:%d", boot, pid, pid*10),
			ParentProcessInstanceID: fmt.Sprintf("%s:%d:%d", boot, ppid, ppid*10)}
	}
	launch := Binding{ID: "a", RunID: "r", SessionID: "s", AttemptID: "t", ToolCallID: "call", ProcessID: "proc", PID: 10,
		CgroupID: "outer", ContainerID: "shared", StartedAt: "2026-10-17T00:00:00Z", BindingSource: "control_plane"}
	for _, variant := range []string{"valid", "external", "container", "reuse", "host", "boot", "parent newer", "other run", "new dispatch", "unbound process", "shared_worker", "ai_asserted", "closed parent"} {
		t.Run(variant, func(t *testing.T) {
			b := launch
			if variant == "shared_worker" || variant == "ai_asserted" {
				b.BindingSource = variant
			}
			db := resolutionDB(t, b)
			root := raw(10, 0)
			root.ProcessID = b.ProcessID
			if err := ObserveProcessInstance(db, root); err != nil {
				t.Fatal(err)
			}
			child := raw(11, 10)
			switch variant {
			case "external":
				child = raw(30, 0)
			case "container":
				child = raw(30, 0)
				child.CgroupID = ""
			case "reuse":
				child = raw(10, 0)
				child.ProcessInstanceID = boot + ":10:9999"
			case "host":
				child.HostID = "other"
			case "boot":
				child.ProcessInstanceID = "abcdef00-1234-1234-1234-123456789abc:11:110"
			case "parent newer":
				child.ProcessInstanceID = boot + ":11:50"
			case "other run":
				child.RunID = "other"
			case "unbound process":
				child.ProcessID = "unknown"
			case "closed parent":
				root.Timestamp = "2026-10-17T00:00:01Z"
				if err := CloseProcessInstance(db, root); err != nil {
					t.Fatal(err)
				}
			case "new dispatch":
				second := launch
				second.ID, second.ProcessID, second.ToolCallID, second.PID = "b", "other-process", "other-call", 11
				second.CgroupID, second.ContainerID = "", ""
				if _, err := RecordBinding(db, second); err != nil {
					t.Fatal(err)
				}
			}
			if err := ObserveProcessInstance(db, child); err != nil {
				t.Fatal(err)
			}
			m, ok, err := Resolve(db, child)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "valid" {
				if !ok || m.ToolCallID != b.ToolCallID || m.AttemptID != b.AttemptID || m.ScopeOnly || !strings.HasPrefix(m.Method, "kernel_process_instance:") {
					t.Fatalf("missing lifetime: %+v", m)
				}
				return
			}
			if m.ToolCallID != "" || m.AttemptID != "" || m.RunID != "" || ok {
				t.Fatalf("spurious owner: %+v", m)
			}
		})
	}
}

func TestConflictingExplicitPIDDoesNotAnchor(t *testing.T) {
	db := resolutionDB(t, Binding{ID: "a", ProcessID: "proc", PID: 10, AttemptID: "a", ToolCallID: "call", RunID: "r", StartedAt: "2026-10-17T00:00:00Z"})
	raw := RawIdentity{PID: 11, ProcessID: "proc", ProcessInstanceID: "12345678-1234-1234-1234-123456789abc:11:101", Timestamp: "2026-10-17T00:00:01Z"}
	if err := ObserveProcessInstance(db, raw); err != nil {
		t.Fatal(err)
	}
	for _, process := range []string{"proc", ""} {
		raw.ProcessID = process
		if m, ok, err := Resolve(db, raw); err != nil || ok || m.RunID != "" {
			t.Fatalf("conflicting PID: %+v %v", m, err)
		}
	}
}

func TestOwnedCgroupRemainsRunScoped(t *testing.T) {
	for _, source := range []string{"zero_sdk_record", BindingSourceK8sCgroup} {
		db := resolutionDB(t, Binding{ID: "root", RunID: "run", PID: 10, ToolCallID: "call", CgroupID: "cg", StartedAt: "2026-10-17T00:00:00Z", BindingSource: source})
		raw := RawIdentity{PID: 33, CgroupID: "cg", ProcessInstanceID: "12345678-1234-1234-1234-123456789abc:33:101", Timestamp: "2026-10-17T00:00:01Z"}
		if err := ObserveProcessInstance(db, raw); err != nil {
			t.Fatal(err)
		}
		m, ok, err := Resolve(db, raw)
		if err != nil || !ok || m.RunID != "run" || !m.ScopeOnly || m.ToolCallID != "" {
			t.Fatalf("%s: %+v %v", source, m, err)
		}
	}
}
