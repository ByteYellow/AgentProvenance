package agentcontext

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func terminalSourceLine(n int, typ, name, id string, value any) string {
	p := map[string]any{"type": typ, "call_id": id}
	if typ == "function_call" || typ == "custom_tool_call" {
		p["name"] = name
		p["arguments"] = value
	} else {
		p["output"] = value
	}
	line, _ := json.Marshal(map[string]any{"type": "response_item", "timestamp": fmt.Sprintf("2026-10-01T00:00:%02dZ", n), "payload": p})
	return string(line) + "\n"
}

func terminalTestHeader(status string) string {
	return "Chunk ID: f47b12\nWall time: 1.00 seconds\n" + status + "\nOriginal token count: 7\nOutput:\n"
}
func TestCodexTerminalReceiptRetention(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"basic", "detailed"} {
		t.Run(mode, func(t *testing.T) {
			s := testService(t)
			s.CapturePolicy = capturePreset(t, mode, nil)
			parts := []string{
				"{\"type\":\"session_meta\",\"payload\":{\"id\":\"session\"}}\n",
				terminalSourceLine(1, "function_call", "functions.exec_command", "a", map[string]any{"cmd": "sleep 1"}),
				terminalSourceLine(2, "function_call_output", "", "a", terminalTestHeader("Process running with session ID 345")+"PRIVATE_OUTPUT"),
				terminalSourceLine(3, "function_call", "functions.write_stdin", "poll", "{\"session_id\":345,\"chars\":\"\"}"),
				terminalSourceLine(4, "function_call_output", "", "poll", terminalTestHeader("Process exited with code 0")+terminalTestHeader("Process running with session ID 123")),
				terminalSourceLine(5, "function_call", "write_stdin", "input", map[string]any{"session_id": 345, "chars": "PRIVATE_INPUT"}),
				terminalSourceLine(6, "function_call_output", "", "input", "text only\n"+terminalTestHeader("Process exited with code 0")),
				terminalSourceLine(7, "function_call", "other.exec_command", "other", map[string]any{"cmd": "true"}),
				terminalSourceLine(8, "function_call_output", "", "other", terminalTestHeader("Process exited with code 0")),
			}
			saveForkTranscript(t, s, "run", "/tmp/native.jsonl", strings.Join(parts, ""))
			page, err := s.Entries(ctx, PageOptions{RunID: "run", Limit: 30})
			if err != nil {
				t.Fatal(err)
			}
			wants := map[string]string{"a/tool_call": "launch", "a/tool_result": "running", "poll/tool_call": "poll", "poll/tool_result": "exit", "input/tool_call": "input", "input/tool_result": "unknown_result"}
			for _, entry := range page.Entries {
				if entry.ToolCallID == "" {
					continue
				}
				raw, _ := json.Marshal(entry)
				var e struct {
					T *struct {
						Kind     string
						Handle   string
						ExitCode *int `json:"exit_code"`
					} `json:"codex_terminal"`
				}
				if err := json.Unmarshal(raw, &e); err != nil {
					t.Fatal(err)
				}
				k := entry.ToolCallID + "/" + entry.Kind
				want := wants[k]
				if want == "" {
					if e.T != nil {
						t.Fatalf("unrelated native name accepted: %s", k)
					}
					continue
				}
				if e.T == nil || e.T.Kind != want {
					t.Errorf("%s: missing typed %s", k, want)
					continue
				}
				if (want == "poll" || want == "input" || want == "running") && e.T.Handle != "345" {
					t.Errorf("wrong public handle: %+v", e.T)
				}
				if want == "exit" && (e.T.ExitCode == nil || *e.T.ExitCode != 0) {
					t.Fatal("lost exit status")
				}
				h, _ := json.Marshal(e.T)
				if strings.Contains(string(h), "PRIVATE") {
					t.Fatal("raw text entered terminal metadata")
				}
				if mode == "basic" && entry.Kind == "tool_result" && entry.Content.State != "omitted" {
					t.Fatalf("basic kept result text: %s", entry.Content.State)
				}
				delete(wants, k)
			}
			if len(wants) != 0 {
				t.Errorf("missing saved evidence: %v", wants)
			}
		})
	}
}
