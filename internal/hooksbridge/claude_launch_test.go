package hooksbridge

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func addBashDeclaration(t *testing.T, db *sql.DB, cid, session string) {
	t.Helper()
	_, err := db.Exec("INSERT OR IGNORE INTO agent_context_reports(id,run_id,source_id,harness,session_id,status,object_hash,created_at) VALUES (?,'run',?,'claude',?,'ok','coverage','now')", session, session, session)
	if err == nil {
		_, err = db.Exec("INSERT INTO agent_context_entries(id,run_id,source_id,session_id,source_key,source_sequence,kind,tool_call_id,tool_name,object_hash,parser_version,created_at) VALUES (?,'run',?,?,'source',1,'tool_call',?,'Bash','hash','test','now')", cid+session, session, session, cid)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func addLaunchImage(t *testing.T, db *sql.DB, id, kind, path string, argv []string, pid, ppid, sec int, birth, parent, tick uint64, trunc bool) {
	t.Helper()
	f := map[string]any{"path": path, "argv": argv, "argv_truncated": trunc}
	if parent != 0 {
		f["parent_process_instance_id"] = fmt.Sprintf("%s:%d:%d", generationBoot, ppid, parent)
	}
	if len(argv) > 0 {
		f["command"] = strings.Join(argv, " ")
	}
	putGenerationFixture(t, db, generationFixture{id: id, kind: kind, sec: sec, pid: pid, birth: birth, tick: tick, fields: f})
	if _, err := db.Exec("UPDATE events SET ppid=? WHERE id=?", ppid, id); err != nil {
		t.Fatal(err)
	}
}

func TestClaudeConditionalLaunch(t *testing.T) {
	for _, mode := range []string{"ordered", "failed", "missing exit", "overlap", "reused parent", "truncated", "duplicate", "competitor", "different command", "pipeline", "different declaration", "second reexec", "second tied", "lost exit"} {
		t.Run(mode, func(t *testing.T) {
			db, paths := openTestStore(t)
			cmd := "git status && git diff -- 'some file'"
			if mode == "pipeline" {
				cmd = strings.Replace(cmd, "&&", "|", 1)
			}
			correlationTool(t, db, "call", cmd, 1, 12)
			saved := cmd
			if mode == "different declaration" {
				saved = "git log"
			}
			saveLaunchDeclaration(t, db, paths, "claude", "s", "call", saved, 1)
			if mode == "competitor" {
				correlationTool(t, db, "other", "git status", 4, 6)
			}
			addLaunchImage(t, db, "client", "execve", "/bin/claude", []string{"claude"}, 98, 1, 0, 300, 0, 400, false)
			addLaunchImage(t, db, "shell", "execve", "/bin/bash", []string{"bash", "-c", "source a-snapshot; eval ..."}, 100, 98, 3, 500, 300, 510, true)
			first := []string{"git", "status"}
			if mode == "different command" {
				first[1] = "log"
			}
			addLaunchImage(t, db, "first", "execve", "/bin/git", first, 101, 100, 4, 520, 500, 530, mode == "truncated")
			addLaunchImage(t, db, "first-effect", "file_open", "/work/first", nil, 101, 100, 4, 520, 500, 535, false)
			if mode == "duplicate" {
				addLaunchImage(t, db, "again", "execve", "/bin/git", first, 103, 100, 4, 521, 500, 531, false)
			}
			code, tick, parent := 0, uint64(540), uint64(500)
			switch mode {
			case "failed":
				code = 1
			case "overlap":
				tick = 551
			case "reused parent":
				parent++
			}
			if mode != "missing exit" {
				putGenerationFixture(t, db, generationFixture{id: "exit", kind: "process_exit", pid: 101, sec: 5, birth: 520, tick: tick,
					fields: map[string]any{"termination": "exit", "exit_code": code, "raw_exit_status": code << 8}})
			}
			if mode == "second reexec" || mode == "second tied" {
				at := uint64(555)
				if mode == "second tied" {
					at = 560
				}
				addLaunchImage(t, db, "other-image", "execve", "/bin/other", []string{"other"}, 102, 100, 5, 550, parent, at, false)
			}
			addLaunchImage(t, db, "second", "execve", "/bin/git", []string{"git", "diff", "--", "some file"}, 102, 100, 6, 550, parent, 560, false)
			addLaunchImage(t, db, "second-effect", "file_open", "/work/second", nil, 102, 100, 6, 550, parent, 565, false)
			lookup := func(id string) *telemetry.NativeLaunchEvidence {
				t.Helper()
				r, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run", EventID: id})
				if err != nil || len(r.Items) != 1 {
					t.Fatalf("lookup %s: %v (%d items)", id, err, len(r.Items))
				}
				return r.Items[0].NativeLaunch
			}
			for range 2 {
				report, err := CorrelateSyscallsWithReport(db, "run")
				if err != nil {
					t.Fatal(err)
				}
				owner := correlationLinks(t, db)["shell"]
				if mode == "lost exit" {
					if _, err := db.Exec("DELETE FROM events WHERE id='exit'"); err != nil {
						t.Fatal(err)
					}
					if v := lookup("shell"); v == nil || v.Status != "support_incomplete" {
						t.Fatalf("missing exit: %+v", v)
					}
					break
				}
				if mode != "ordered" {
					if owner != "" || report.PhysicalLaunches != 0 {
						t.Fatalf("unsupported launch: %q, %d", owner, report.PhysicalLaunches)
					}
					continue
				}
				if owner != "call" || report.PhysicalLaunches != 1 {
					t.Fatalf("lost literal sequence: %q, %d launches", owner, report.PhysicalLaunches)
				}
				var n int
				if err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE edge_type='native_shell_launch_proof' AND source_event_id IN ('client','exit')").Scan(&n); err != nil || n != 2 {
					t.Fatalf("sequence support: %d, %v", n, err)
				}
				for _, child := range []string{"first", "second"} {
					v := lookup(child + "-effect")
					if v == nil || v.Status != "inferred" || v.Call != "call" || v.Root != "shell" || v.Corroboration != child {
						t.Errorf("%s effect: %+v", child, v)
					}
				}
			}
		})
	}
}

func TestClaudeNativeLaunchFindsWrapperOperations(t *testing.T) {
	for _, mode := range []string{"valid", "incomplete client", "incomplete alias", "incomplete conflict", "incomplete child", "shared shell", "wrong client", "argv0 alias", "unreliable argv", "wrong parent birth", "competing session", "competing Bash", "unlocated call", "conflicting assignment", "second instance", "client exits", "shell changes image", "two clients", "second exact child", "other host"} {
		t.Run(mode, func(t *testing.T) {
			db, _ := openTestStore(t)
			correlationTool(t, db, "call", "git diff -- 'some file'", 1, 12)
			if mode != "unlocated call" {
				addBashDeclaration(t, db, "call", "s")
			}
			if mode == "competing session" {
				addBashDeclaration(t, db, "call", "other")
			}
			if mode == "competing Bash" {
				correlationTool(t, db, "other", "sh run.sh", 2, 10)
				addBashDeclaration(t, db, "other", "s")
			}
			client, argv0 := "/bin/claude", "claude"
			if mode == "wrong client" {
				client = "/bin/other"
			}
			if mode == "argv0 alias" {
				argv0 = "rg"
			}
			clientArgs := []string{argv0}
			switch mode {
			case "incomplete client", "incomplete alias", "incomplete conflict":
				clientArgs = []string{client, "-p", "--setting-sources"}
				if mode == "incomplete alias" {
					clientArgs[0] = "rg"
				}
			}
			addLaunchImage(t, db, "client", "execve", client, clientArgs, 98, 1, 0, 300, 0, 400, true)
			if len(clientArgs) > 1 {
				command := strings.Join(clientArgs, " ")
				if mode == "incomplete conflict" {
					command += " --other"
				}
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_entry_incomplete',json('true'),'$.payload.raw.command',?) WHERE id='client'", command); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "two clients" {
				addLaunchImage(t, db, "other-client", "execve", client, []string{argv0}, 97, 1, 0, 280, 0, 400, false)
			}
			wrapper := []string{"bash", "-c", "source a-snapshot; evaluat"}
			if mode == "shared shell" {
				wrapper = []string{"bash", "-i"}
			}
			addLaunchImage(t, db, "shell", "execve", "/bin/bash", wrapper, 100, 98, 3, 500, 300, 510, true)
			pbirth := uint64(500)
			if mode == "wrong parent birth" {
				pbirth = 503
			}
			if mode == "shell changes image" {
				addLaunchImage(t, db, "other-image", "execve", "/bin/daemon", []string{"daemon"}, 100, 98, 4, 500, 300, 540, false)
			}
			if mode == "client exits" {
				putGenerationFixture(t, db, generationFixture{id: "dead", kind: "process_exit", pid: 98, birth: 300, sec: 2, tick: 490})
			}
			addLaunchImage(t, db, "child", "execve", "/usr/bin/git", []string{"git", "diff", "--", "some file"}, 101, 100, 6, 550, pbirth, 560, mode == "unreliable argv")
			if mode == "incomplete child" {
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_entry_incomplete',json('true')) WHERE id='child'"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "second exact child" {
				addLaunchImage(t, db, "child2", "execve", "/usr/bin/git", []string{"git", "diff", "--", "some file"}, 103, 100, 8, 581, 500, 590, false)
			}
			if mode == "conflicting assignment" {
				putGenerationFixture(t, db, generationFixture{id: "another", kind: "file_open", sec: 7, tick: 577, owner: "not-call"})
			}
			if mode == "other host" {
				_, err := db.Exec("UPDATE events SET payload=REPLACE(payload,'host-a','host-b') WHERE id='child'")
				if err != nil {
					t.Fatal(err)
				}
			}
			birth := uint64(500)
			if mode == "second instance" {
				birth = 501
			}
			putGenerationFixture(t, db, generationFixture{id: "effect", kind: "file_open", sec: 7, tick: 580, birth: birth})
			putGenerationFixture(t, db, generationFixture{id: "late", kind: "file_open", sec: 13, tick: 690, birth: birth})
			for range 2 {
				if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
					t.Fatal(err)
				}
				var owner, anchor string
				err := db.QueryRow("SELECT from_id,source_event_id FROM graph_edges WHERE edge_type='agent_syscall' AND to_id='runtime_event/effect'").Scan(&owner, &anchor)
				if mode == "valid" || mode == "incomplete client" {
					if err != nil || owner != "call" || anchor != "child" {
						t.Fatalf("missing effect with exact child proof: %s/%s, %v", owner, anchor, err)
					}
					var n int
					if err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE edge_type='native_shell_launch_proof' AND from_id='runtime_event/shell' AND to_id='runtime_event/child' AND source_event_id='client'").Scan(&n); err != nil || n != 1 {
						t.Fatalf("launch evidence incomplete: %d, %v", n, err)
					}
				} else if err != sql.ErrNoRows {
					t.Fatalf("unexpected claim: %s/%s, %v", owner, anchor, err)
				}
				if correlationLinks(t, db)["late"] != "" {
					t.Fatal("attribution continued beyond return")
				}
			}
		})
	}
}
