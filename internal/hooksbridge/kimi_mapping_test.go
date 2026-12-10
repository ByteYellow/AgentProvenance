package hooksbridge

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestKimiToolProjection(t *testing.T) {
	for _, tc := range []struct{ name, args, tool, command string }{
		{"Shell", `{"command":"printf ok"}`, "Bash", "printf ok"},
		{"ReadFile", `{"path":"/work/a"}`, "Read", "read a"},
		{"ReadMediaFile", `{"path":"/work/b.png"}`, "Read", "read b.png"},
		{"WriteFile", `{"path":"/work/a","content":"example"}`, "Write", "write a"},
		{"StrReplaceFile", `{"path":"/work/a","edit":{"old":"a","new":"b"}}`, "Edit", "write a"},
		{"Shell", `{"command":"printf ok","run_in_background":true}`, "Shell", "Shell"},
		{"Shell", `{"command":3}`, "Shell", "Shell"},
		{"ReadFile", `{"path":"/work/a","file_path":"/work/b"}`, "ReadFile", "ReadFile"},
		{"WriteFile", `{"content":"missing path"}`, "WriteFile", "WriteFile"},
		{"plugin.Shell", `{"command":"printf ok"}`, "plugin.Shell", "plugin.Shell"},
		{"Bash", `{"command":"printf legacy"}`, "Bash", "printf legacy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := fmt.Sprintf(`{"type":"metadata","session_id":"s","protocol_version":"1.4"}
{"type":"context.append_loop_event","time":1783581116451,"event":{"type":"tool.call","toolCallId":"k","name":%q,"args":%s}}
{"type":"context.append_loop_event","time":1783581116999,"event":{"type":"tool.result","toolCallId":"k","result":{"is_error":true}}}
`, tc.name, tc.args)
			r, err := AdaptHarness("kimi", strings.NewReader(wire))
			if err != nil {
				t.Fatal(err)
			}
			events := decodeAdapted(t, r)
			if len(events) != 2 || events[0].Event != "PreToolUse" || events[1].Event != "PostToolUseFailure" ||
				events[0].ToolUseID != "k" || events[1].ToolUseID != "k" ||
				events[0].ToolName != tc.tool || events[1].ToolName != tc.tool {
				t.Fatalf("wire projection: %+v", events)
			}
			command, _ := proposedEvent(events[0].ToolName, events[0].ToolInput)
			if command != tc.command {
				t.Fatalf("wire command = %q, want %q", command, tc.command)
			}
			db, paths := openTestStore(t)
			saveContext(t, db, paths, "run", "kimi", wire)
			sum, err := IngestContext(context.Background(), db, paths, "run")
			if err != nil || sum.ToolCalls != 1 {
				t.Fatalf("context projection: %+v, %v", sum, err)
			}
			if queryCount(t, db, `SELECT count(*) FROM tool_calls WHERE run_id='run' AND command=? AND status='source_error'`, tc.command) != 1 ||
				queryCount(t, db, `SELECT count(*) FROM agent_context_entries WHERE kind='tool_call' AND tool_call_id='k' AND tool_name=?`, tc.name) != 1 {
				t.Fatalf("lost projected command %q, failure outcome or original tool %q", tc.command, tc.name)
			}
		})
	}
}
