package hooksbridge

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
)

func TestClaudeBashAndParallelRead(t *testing.T) {
	for _, mode := range []string{"confirmed", "mismatched path", "unverified", "foreign session", "unknown tool", "another Bash", "command in read", "late", "no child", "partial child"} {
		t.Run(mode, func(t *testing.T) {
			db, paths := openTestStore(t)
			db.SetMaxOpenConns(1)
			const command = "git diff -- README.md"
			correlationTool(t, db, "shell-call", command, 1, 12)
			correlationTool(t, db, "reader", "read config.json", 2, 9)
			save := func(session, id, name string, start int, input map[string]string) {
				t.Helper()
				row := map[string]any{"type": "assistant", "uuid": "msg-" + id, "sessionId": session, "timestamp": correlationTime(start),
					"message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}}}}
				raw, err := json.Marshal(row)
				if err != nil {
					t.Fatal(err)
				}
				opt := agentcontext.ParseOptions{Harness: "claude", Binding: "explicit", Path: "/test/" + session + ".jsonl"}
				ctx := context.Background()
				p, err := agentcontext.Parse(ctx, strings.NewReader(string(raw)+"\n"), opt)
				if err != nil {
					t.Fatal(err)
				}
				svc := agentcontext.Service{DB: db, Paths: paths}
				if _, err := svc.Save(ctx, "run", p.Source, p.Records, p.Coverage); err != nil {
					t.Fatal(err)
				}
			}
			save("s", "shell-call", "Bash", 1, map[string]string{"command": command})
			input := map[string]string{"file_path": "/workspace/config.json"}
			session, name, start := "s", "Read", 2
			switch mode {
			case "mismatched path":
				input["file_path"] = "/workspace/different.json"
			case "foreign session":
				session = "b"
			case "unknown tool":
				name = "mcp__server__Read"
			case "command in read":
				input["command"] = command
			case "another Bash":
				name = "Bash"
				input = map[string]string{"command": "read config.json"}
			case "late":
				start = 7
			}
			if mode != "unverified" {
				save(session, "reader", name, start, input)
			}
			addLaunchImage(t, db, "client", "execve", "/bin/claude", []string{"claude"}, 98, 1, 0, 300, 0, 400, false)
			addLaunchImage(t, db, "shell", "execve", "/bin/bash", []string{"bash", "-c", "source a-snapshot; evaluat"}, 100, 98, 3, 500, 300, 510, true)
			if mode != "no child" {
				addLaunchImage(t, db, "child", "execve", "/usr/bin/git", []string{"git", "diff", "--", "README.md"}, 101, 100, 4, 520, 500, 530, mode == "partial child")
			}
			putGenerationFixture(t, db, generationFixture{id: "result", kind: "syscall_result", sec: 7, pid: 100, birth: 500, tick: 580})
			for range 2 {
				if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
					t.Fatal(err)
				}
				var n, roots, readers int
				err := db.QueryRow("SELECT COUNT(*),COUNT(CASE WHEN edge_type='native_launch_effect' AND from_id='shell-call' AND source_event_id='shell' THEN 1 END),COUNT(CASE WHEN from_id='reader' THEN 1 END) FROM graph_edges WHERE run_id='run' AND edge_type IN ('agent_syscall','native_launch_effect') AND to_id='runtime_event/result'").Scan(&n, &roots, &readers)
				if err != nil {
					t.Fatal(err)
				}
				if readers != 0 || (mode == "confirmed" && roots != 1) || (mode != "confirmed" && n != 0) {
					t.Fatalf("result edges=%d shell launches=%d assigned to reader=%d", n, roots, readers)
				}
			}
		})
	}
}
