package agentcontext

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func dispatchLine(thread, call, handle, phase string) string {
	meta := map[string]any{"type": "commandExecution", "id": call, "processId": handle, "source": "unifiedExecStartup",
		"command": "PRIVATE_COMMAND", "aggregatedOutput": "PRIVATE_OUTPUT", "status": "inProgress", "exitCode": nil}
	p := map[string]any{"threadId": thread, "turnId": "turn-1", "item": meta}
	timestamp := "startedAtMs"
	if phase == "completed" {
		meta["status"], meta["exitCode"], timestamp = "completed", 0, "completedAtMs"
	}
	p[timestamp] = int64(1796327400724)
	b, _ := json.Marshal(map[string]any{"method": "item/" + phase, "params": p})
	return string(b) + "\n"
}

func TestCodexDispatchIdenticalCommands(t *testing.T) {
	ctx := context.Background()
	src := dispatchLine("session", "A", "59046", "started") + dispatchLine("session", "B", "12765", "started") +
		dispatchLine("session", "B", "12765", "completed") + dispatchLine("session", "A", "59046", "completed")
	for _, mode := range []string{"basic", "detailed"} {
		t.Run(mode, func(t *testing.T) {
			s := testService(t)
			s.CapturePolicy = capturePreset(t, mode, nil)
			saved := saveForkTranscript(t, s, "run", "/work/notifications.jsonl", src)
			again := saveForkTranscript(t, s, "run", "/work/notifications.jsonl", src)
			p, err := s.Entries(ctx, PageOptions{RunID: "run", Limit: 50})
			if err != nil || saved.Stored != 4 || again.Duplicates != 4 || len(p.Entries) != 4 {
				t.Fatalf("notification count: stored=%d duplicates=%d entries=%d %v", saved.Stored, again.Duplicates, len(p.Entries), err)
			}
			seen := map[string]bool{}
			for _, e := range p.Entries {
				raw, _ := json.Marshal(e)
				var o struct {
					D *struct {
						Version string `json:"schema_version"`
						Turn    string `json:"turn_id"`
						Handle  string `json:"terminal_handle"`
						Exit    *int   `json:"exit_code"`
					} `json:"codex_dispatch"`
				}
				if err := json.Unmarshal(raw, &o); err != nil {
					t.Fatal(err)
				}
				if e.Kind != "session" || e.Source.Channel != "codex_app_server" || e.Source.SessionID != "session" ||
					e.RecordedAt != "2026-12-03T19:50:00.724Z" || e.Source.ParserVersion != "codex-app-server/v1" ||
					o.D == nil || o.D.Version != "agentprov.codex_dispatch/v1" || o.D.Turn != "turn-1" ||
					o.D.Handle != map[string]string{"A": "59046", "B": "12765"}[e.ToolCallID] ||
					e.RawContent.Ref != "" || e.Content.Ref != "" || strings.Contains(string(raw), "PRIVATE") ||
					(e.Status == "source_dispatch_started" && o.D.Exit != nil) ||
					(e.Status == "source_dispatch_completed" && (o.D.Exit == nil || *o.D.Exit != 0)) {
					t.Fatalf("wrong routing evidence: call=%s status=%s", e.ToolCallID, e.Status)
				}
				seen[e.ToolCallID+"/"+e.Status] = true
			}
			for _, call := range []string{"A", "B"} {
				for _, status := range []string{"started", "completed"} {
					if !seen[call+"/source_dispatch_"+status] {
						t.Errorf("missing %s/%s", call, status)
					}
				}
			}
			var n int
			if err := s.DB.QueryRow("SELECT count(*) FROM agent_context_entries WHERE run_id='run' AND kind IN ('tool_call','tool_result')").Scan(&n); err != nil || n != 0 {
				t.Fatalf("routing receipts inflated execution count: %d %v", n, err)
			}
		})
	}
}

func TestCodexDispatchBoundaries(t *testing.T) {
	line := dispatchLine("session", "A", "59046", "started")
	parse := func(src string) Parsed {
		t.Helper()
		p, err := Parse(context.Background(), strings.NewReader(src), ParseOptions{Harness: "codex", Binding: "explicit"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, tc := range []struct{ from, to string }{
		{"unifiedExecStartup", "userShell"}, {"unifiedExecStartup", "unifiedExecInteraction"}, {`"59046"`, `59046`},
		{`"59046"`, `"0004"`}, {`"inProgress"`, `"completed"`}, {`"exitCode":null`, `"exitCode":0`},
		{`"method":`, `"id":7,"method":`}, {"1796327400724", "0"}, {`"turn-1"`, `""`},
	} {
		p := parse(strings.Replace(line, tc.from, tc.to, 1))
		if len(p.Records) != 0 {
			t.Errorf("unexpected dispatch from %s", tc.to)
		}
	}
	if p := parse(line + dispatchLine("different", "B", "59046", "completed")); p.Coverage.Status != Ambiguous || len(p.Records) != 0 {
		t.Fatal("mixed thread identities accepted")
	}
	if p := parse(line + `{"type":"session_meta","payload":{"id":"session"}}` + "\n"); len(p.Records) != 0 || p.Coverage.Status != Failed {
		t.Fatal("mixed rollout and notification source accepted")
	}
	r := parse(line + line)
	if len(r.Records) != 2 || r.Records[0].Key == r.Records[1].Key {
		t.Fatal("repeated source occurrence was collapsed")
	}
	for _, rec := range r.Records {
		if rec.Body != nil || rec.RawBody != nil {
			t.Fatal("private RPC fields retained")
		}
	}
}

func TestCodexDispatchSeparateFragments(t *testing.T) {
	s := testService(t)
	saveForkTranscript(t, s, "run", "/tmp/start.jsonl", dispatchLine("session", "A", "123", "started"))
	saveForkTranscript(t, s, "run", "/tmp/finish.jsonl", dispatchLine("session", "A", "123", "completed"))
	page, err := s.Entries(context.Background(), PageOptions{RunID: "run", ToolCallID: "A"})
	if err != nil || len(page.Entries) != 2 || page.Entries[0].SourceKey == page.Entries[1].SourceKey {
		t.Fatalf("two native notifications at line one: entries=%d, err=%v", len(page.Entries), err)
	}
}

func TestReadDedicatedExecutorRoutes(t *testing.T) {
	begin, end := dispatchLine("session", "A", "17", "started"), dispatchLine("session", "A", "17", "completed")
	for _, tc := range []struct {
		name, rows, foreign string
		want                bool
	}{
		{"exact", begin + end, "", true}, {"missing result", begin, "", false}, {"reversed", end + begin, "", false},
		{"repeated source occurrence", begin + begin + end, "", false},
		{"changed turn", begin + strings.Replace(end, "turn-1", "turn-2", 1), "", false},
		{"another owner", begin + end + dispatchLine("session", "B", "17", "started"), "", false},
		{"another native terminal", begin + end + dispatchLine("session", "A", "29", "started"), "", false},
		{"another native thread", begin + end, dispatchLine("other", "Z", "17", "started"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testService(t)
			saveForkTranscript(t, s, "run", "/work/native.jsonl", tc.rows)
			if tc.foreign != "" {
				saveForkTranscript(t, s, "run", "/work/other.jsonl", tc.foreign)
			}
			tx, err := s.DB.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			routes, err := ReadCodexExecutionRoutes(tx, "run", "session")
			if err != nil {
				t.Fatal(err)
			}
			v, ok := routes["17"]
			if ok != tc.want || ok && (v.Call != "A" || v.StartRef == "" || v.EndRef == "" || v.StartRef == v.EndRef) {
				t.Fatalf("unexpected routes: %#v", routes)
			}
		})
	}
}

func TestCodexDispatchDoesNotInvalidateTranscript(t *testing.T) {
	src := `{"type":"session_meta","payload":{"id":"session"}}` + "\n" +
		terminalSourceLine(1, "function_call", "exec_command", "A", map[string]string{"cmd": "sleep 1"}) +
		terminalSourceLine(2, "function_call_output", "", "A", terminalTestHeader("Process running with session ID 59046")) +
		terminalSourceLine(3, "function_call", "write_stdin", "P", `{"session_id":59046,"chars":""}`) +
		terminalSourceLine(4, "function_call_output", "", "P", terminalTestHeader("Process exited with code 0"))
	start := dispatchLine("session", "A", "59046", "started")
	end := dispatchLine("session", "A", "59046", "completed")
	for _, tc := range []struct {
		name, notifications string
		want                int
	}{
		{"transcript alone", "", 1}, {"same call", start + end, 1},
		{"foreign session reuses call", dispatchLine("another", "A", "59046", "started"), 0},
		{"same call different handle", strings.Replace(start, "59046", "123", 1), 0},
		{"same handle different owner", dispatchLine("session", "B", "59046", "started"), 0},
		{"unrelated handle", dispatchLine("session", "B", "123", "started"), 1},
		{"poll is reported as a launch", dispatchLine("session", "P", "123", "started"), 0},
		{"call appears in two turns", start + strings.Replace(end, "turn-1", "turn-2", 1), 0},
		{"conflicting exit result", strings.Replace(strings.Replace(end, `"status":"completed"`, `"status":"failed"`, 1), `"exitCode":0`, `"exitCode":1`, 1), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testService(t)
			saveForkTranscript(t, s, "run", "/work/rollout.jsonl", src)
			if tc.notifications != "" {
				saveForkTranscript(t, s, "run", "/work/app.jsonl", tc.notifications)
			}
			tx, err := s.DB.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			spans, issue, err := ReadCodexTerminalSpans(tx, "run")
			if len(spans) != tc.want || err != nil || issue != "" {
				t.Fatalf("original async chain: want %d got %d %s %v", tc.want, len(spans), issue, err)
			}
		})
	}
}
