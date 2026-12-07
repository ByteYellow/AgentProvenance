package hooksbridge

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
)

func TestSearchCompetition(t *testing.T) {
	for _, cmd := range []string{"rg term", "/usr/bin/find .", "git ls-files", "git grep term", "git -C dir grep term", "grep pattern", "helper"} {
		if !possibleSearchHelper(launchWords(cmd)) {
			t.Errorf("unexpected exclusion of a possible search helper: %s", cmd)
		}
	}
	if !nativeSearchInput("Grep", `{"path":"/workspace","pattern":"key","-n":true,"head_limit":5,"output_mode":"content"}`) {
		t.Fatal("valid native search input rejected")
	}
	for _, body := range []string{`{}`, `{"pattern":""}`, `{"pattern":"a","path":"../outside"}`,
		`{"pattern":"x","-n":1}`, `{"pattern":"x","args":["helper"]}`, `{"pattern":"x","context":1.5}`,
		`{"pattern":"x","head_limit":-1}`, `{"pattern":"x","type":{}}`, `{"pattern":"x","output_mode":"cmd"}`} {
		if nativeSearchInput("Grep", body) || nativeSearchInput("Glob", body) {
			t.Errorf("unsafe search exclusion: %s", body)
		}
	}
}

func TestClaudeBashAndParallelRead(t *testing.T) {
	for _, mode := range []string{"confirmed", "mismatched path", "unverified", "foreign session", "unknown tool", "another Bash", "command in read", "late", "no child", "partial child",
		"confirmed Grep", "confirmed Glob", "mixed search", "search wrong source", "search late", "search wrong name", "search partial child", "search with command", "search malformed option", "search lacks pattern", "search plus Bash", "search nested provider", "search duplicate child",
		"other agent before exec", "later other agent", "later Glob", "later unverified", "later foreign", "later Glob then Bash", "later Bash then Glob"} {
		t.Run(mode, func(t *testing.T) {
			db, paths := openTestStore(t)
			db.SetMaxOpenConns(1)
			const command = "git diff -- README.md"
			correlationTool(t, db, "shell-call", command, 1, 12)
			display := "read config.json"
			if strings.HasPrefix(mode, "search ") || mode == "confirmed Grep" || mode == "mixed search" {
				display = "Grep"
			} else if mode == "confirmed Glob" {
				display = "Glob"
			}
			correlationTool(t, db, "reader", display, 2, 9)
			save := func(session, id, name string, start int, input map[string]string) {
				t.Helper()
				row := map[string]any{"type": "assistant", "uuid": "msg-" + id, "sessionId": session, "timestamp": correlationTime(start),
					"message": map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": id, "name": name, "input": input}}}}
				if mode == "later other agent" && id != "next" || mode == "other agent before exec" && id == "shell-call" {
					row["agentId"] = "subagent"
				}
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
			if display == "Grep" || display == "Glob" {
				name = display
				input = map[string]string{"path": "/workspace", "pattern": "*.go"}
			}
			switch mode {
			case "mixed search":
				correlationTool(t, db, "glob", "Glob", 2, 9)
				save("s", "glob", "Glob", 2, map[string]string{"pattern": "**/*.go"})
				correlationTool(t, db, "read", "read docs.md", 2, 9)
				save("s", "read", "Read", 2, map[string]string{"file_path": "/workspace/docs.md"})
			case "search plus Bash":
				correlationTool(t, db, "rival", "git status", 2, 9)
				save("s", "rival", "Bash", 2, map[string]string{"command": "git status"})
			case "search wrong name":
				name = "Glob"
			case "search nested provider":
				name = "mcp__vendor__Grep"
			case "search lacks pattern":
				delete(input, "pattern")
			case "search malformed option":
				input["head_limit"] = "untrusted"
			case "search with command":
				input["command"] = command
			case "search late":
				start = 6
			case "search wrong source":
				session = "other"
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
				addLaunchImage(t, db, "child", "execve", "/usr/bin/git", []string{"git", "diff", "--", "README.md"}, 101, 100, 4, 520, 500, 530, mode == "partial child" || mode == "search partial child")
			}
			if mode == "search duplicate child" {
				addLaunchImage(t, db, "other", "execve", "/usr/bin/git", []string{"git", "diff", "--", "README.md"}, 102, 100, 5, 540, 500, 550, false)
			}
			putGenerationFixture(t, db, generationFixture{id: "result", kind: "syscall_result", sec: 7, pid: 100, birth: 500, tick: 580})
			if strings.HasPrefix(mode, "later ") {
				glob, bash := 5, 6
				if mode == "later Bash then Glob" {
					glob, bash = 6, 5 // "next" sorts before "rival" by ID.
				}
				correlationTool(t, db, "next", "Glob", glob, 10)
				if mode != "later unverified" {
					session := "s"
					if mode == "later foreign" {
						session = "other"
					}
					save(session, "next", "Glob", glob, map[string]string{"pattern": "**/*.go"})
				}
				if mode == "later Glob then Bash" || mode == "later Bash then Glob" {
					correlationTool(t, db, "rival", "git status", bash, 10)
					save("s", "rival", "Bash", bash, map[string]string{"command": "git status"})
				}
				putGenerationFixture(t, db, generationFixture{id: "child-effect", kind: "syscall_result", sec: 7, pid: 101, birth: 520, tick: 580,
					fields: map[string]any{"parent_process_instance_id": generationBoot + ":100:500", "syscall_start_ns": 570}})
				if _, err := db.Exec("UPDATE events SET ppid=100 WHERE id='child-effect'"); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
					t.Fatal(err)
				}
				if strings.HasPrefix(mode, "later ") {
					var count int
					if err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE edge_type='native_launch_child_effect' AND from_id='shell-call' AND to_id='runtime_event/child-effect'").Scan(&count); err != nil {
						t.Fatal(err)
					}
					want := 0
					if mode == "later Glob" || mode == "later other agent" {
						want = 1
					}
					if count != want {
						t.Fatalf("child effects after a new dispatch: got %d want %d", count, want)
					}
					if mode == "later Bash then Glob" {
						if err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE id LIKE 'agent-claude-shell-v3-proof-%'").Scan(&count); err != nil || count != 1 {
							t.Fatalf("a search past the cutoff changed the Read proof: count=%d err=%v", count, err)
						}
					}
					continue
				}
				var n, roots, readers int
				err := db.QueryRow("SELECT COUNT(*),COUNT(CASE WHEN edge_type='native_launch_effect' AND from_id='shell-call' AND source_event_id='shell' THEN 1 END),COUNT(CASE WHEN from_id='reader' THEN 1 END) FROM graph_edges WHERE run_id='run' AND edge_type IN ('agent_syscall','native_launch_effect') AND to_id='runtime_event/result'").Scan(&n, &roots, &readers)
				if err != nil {
					t.Fatal(err)
				}
				search := mode == "confirmed Grep" || mode == "confirmed Glob" || mode == "mixed search"
				if readers != 0 || ((mode == "confirmed" || search) && roots != 1) || (mode != "confirmed" && !search && n != 0) {
					t.Fatalf("result edges=%d shell launches=%d assigned to reader=%d", n, roots, readers)
				}
				if search {
					var proofs int
					if err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE run_id='run' AND edge_type='native_shell_launch_proof' AND id LIKE 'agent-claude-shell-v4-proof-%'").Scan(&proofs); err != nil || proofs != 1 {
						t.Fatalf("search proof count=%d error=%v", proofs, err)
					}
				}
			}
		})
	}
}
