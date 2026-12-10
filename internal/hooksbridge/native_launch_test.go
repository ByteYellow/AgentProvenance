package hooksbridge

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func saveLaunchDeclaration(t *testing.T, db *sql.DB, paths store.Paths, client, session, call, command string, start int) {
	t.Helper()
	var lines []string
	var row any
	if client == "codex" {
		lines = append(lines, "{\"type\":\"session_meta\",\"payload\":{\"id\":\""+session+"\"}}")
		row = map[string]any{"type": "response_item", "timestamp": correlationTime(start), "payload": map[string]any{
			"type": "function_call", "name": "exec_command", "call_id": call, "arguments": map[string]string{"cmd": command}}}
	} else {
		row = map[string]any{"type": "assistant", "uuid": "msg-" + call, "sessionId": session, "timestamp": correlationTime(start), "message": map[string]any{"role": "assistant", "content": []any{
			map[string]any{"type": "tool_use", "id": call, "name": "Bash", "input": map[string]string{"command": command}}}}}
	}
	raw, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	lines = append(lines, string(raw))
	p, err := agentcontext.Parse(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), agentcontext.ParseOptions{Harness: client, Binding: "explicit", Path: "/test/" + session + ".jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	svc := agentcontext.Service{DB: db, Paths: paths}
	if _, err = svc.Save(context.Background(), "run", p.Source, p.Records, p.Coverage); err != nil {
		t.Fatal(err)
	}
}

func TestNativePhysicalLaunchEvidence(t *testing.T) {
	for _, client := range []string{"codex", "claude"} {
		for _, mode := range []string{"valid", "other command", "overlap", "two launches", "stale parent", "wrong generation", "missing declaration", "late", "foreign owner", "shared worker", "failed before launch"} {
			t.Run(client+"/"+mode, func(t *testing.T) {
				db, paths := openTestStore(t)
				db.SetMaxOpenConns(1)
				const cmd = "git diff -- README.md"
				correlationTool(t, db, "call", cmd, 1, 12)
				saved := cmd
				if mode == "other command" {
					saved = "git status"
				}
				if mode != "missing declaration" {
					saveLaunchDeclaration(t, db, paths, client, "session", "call", saved, 1)
				}
				if mode == "overlap" {
					correlationTool(t, db, "other", cmd, 2, 10)
					saveLaunchDeclaration(t, db, paths, client, "other-session", "other", cmd, 2)
				}
				addLaunchImage(t, db, "client", "execve", "/bin/"+client, []string{client}, 98, 1, 0, 300, 0, 400, false)
				pbirth := uint64(300)
				if mode == "stale parent" {
					pbirth++
				}
				command := cmd
				if client == "claude" {
					command = "source a-snapshot; evaluat"
				}
				wrapper := []string{"bash", "-c", command}
				addLaunchImage(t, db, "shell", "execve", "/bin/bash", wrapper, 100, 98, 3, 500, pbirth, 510, client == "claude")
				if client == "claude" {
					addLaunchImage(t, db, "child", "execve", "/usr/bin/git", []string{"git", "diff", "--", "README.md"}, 101, 100, 4, 520, 500, 530, false)
				}
				if mode == "two launches" {
					addLaunchImage(t, db, "other-shell", "execve", "/bin/bash", wrapper, 103, 98, 5, 540, 300, 550, client == "claude")
					if client == "claude" {
						addLaunchImage(t, db, "other-child", "execve", "/usr/bin/git", []string{"git", "diff", "--", "README.md"}, 104, 103, 6, 560, 540, 570, false)
					}
				}
				e := generationFixture{id: "effect", kind: "syscall_result", sec: 7, pid: 100, birth: 500, tick: 580}
				if mode == "wrong generation" {
					e.birth++
				}
				if mode == "late" {
					e.sec = 15
				}
				if mode == "foreign owner" {
					e.owner = "different-call"
				}
				if mode == "shared worker" {
					addLaunchImage(t, db, "resident", "execve", "/bin/worker", []string{"worker", "--serve"}, 100, 98, 6, 500, 300, 550, false)
				}
				if mode == "failed before launch" {
					e.tick = 480
					e.sec = 2
				}
				putGenerationFixture(t, db, e)
				for range 2 {
					if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
						t.Fatal(err)
					}
					var call, root string
					err := db.QueryRow("SELECT from_id,source_event_id FROM graph_edges WHERE run_id='run' AND edge_type='native_launch_effect' AND to_id='runtime_event/effect'").Scan(&call, &root)
					if mode == "valid" {
						if err != nil || call != "call" || root != "shell" {
							t.Fatalf("physical launch for effect: %q %q %v", call, root, err)
						}
					} else if err != sql.ErrNoRows {
						t.Fatalf("unexpected launch: %s/%s (%v)", call, root, err)
					}
				}
				lookup := func() *telemetry.NativeLaunchEvidence {
					t.Helper()
					report, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run", EventID: "effect"})
					if err != nil || len(report.Items) != 1 {
						t.Fatalf("lookup: %v, %d items", err, len(report.Items))
					}
					return report.Items[0].NativeLaunch
				}
				v := lookup()
				if mode != "valid" {
					if v != nil {
						t.Fatalf("unexpected product claim: %+v", v)
					}
					return
				}
				if v == nil || v.Status != "inferred" || v.Root != "shell" || v.Call != "call" || v.Session != "session" || v.Harness != client || v.Client != "client" || v.Host != "host-a" || v.Instance != generationBoot+":100:500" || v.Input == "" || v.Declaration == "" {
					t.Fatalf("incomplete evidence: %+v", v)
				}
				if _, err := db.Exec("DELETE FROM graph_edges WHERE edge_type='native_launch_input'"); err != nil {
					t.Fatal(err)
				}
				if v := lookup(); v == nil || v.Status != "support_incomplete" || v.Root != "" || v.Call != "" || v.Input != "" {
					t.Fatalf("partial transfer claimed a physical launch: %+v", v)
				}
			})
		}
	}
}
