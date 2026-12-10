package hooksbridge

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestClaudeInstalledArgvCommitment(t *testing.T) {
	for _, mode := range []string{"exact", "different tail", "other process", "different prefix", "second call", "missing", "long shell", "nonliteral", "wrong parent"} {
		t.Run(mode, func(t *testing.T) {
			db, _ := openTestStore(t)
			prefix := strings.Repeat("a", 31)
			cmd := "python -m pytest " + prefix + "xxx -k 'only this'"
			if mode == "nonliteral" {
				cmd += " && pwd"
			}
			correlationTool(t, db, "call", cmd, 1, 12)
			addBashDeclaration(t, db, "call", "s")
			if mode == "second call" {
				correlationTool(t, db, "other", cmd, 1, 12)
				addBashDeclaration(t, db, "other", "s")
			}
			addLaunchImage(t, db, "client", "execve", "/bin/claude", []string{"claude"}, 98, 1, 0, 300, 0, 400, false)
			addLaunchImage(t, db, "shell", "execve", "/bin/bash", []string{"bash", "-c", "source snapshot; eval ..."}, 100, 98, 3, 500, 300, 510, true)
			words := []string{"python", "-m", "pytest", prefix, "-k", "only this"}
			if mode == "different prefix" {
				words[3] = strings.Repeat("b", 31)
			}
			parent := uint64(500)
			if mode == "wrong parent" {
				parent++
			}
			addLaunchImage(t, db, "child", "execve", "/usr/bin/python", words, 101, 100, 6, 550, parent, 560, true)
			tail := "xxx"
			if mode == "different tail" {
				tail = "xxy"
			}
			instance := generationBoot + ":101:550"
			if mode == "other process" {
				instance = generationBoot + ":101:549"
			}
			wire := "python\x00-m\x00pytest\x00" + prefix + tail + "\x00-k\x00only this\x00"
			signature := fmt.Sprintf("installed-v1:%x", sha256.Sum256([]byte("agentprov.argv/v1\x00"+instance+"\x00"+wire)))
			if mode == "long shell" {
				signature = fmt.Sprintf("installed-v1:%x", sha256.Sum256([]byte(cmd)))
			}
			if mode != "missing" {
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_commitment',?) WHERE id='child'", signature); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
					t.Fatal(err)
				}
				var total, v2 int
				if err := db.QueryRow("SELECT count(*),count(CASE WHEN id LIKE 'agent-claude-shell-v2-%' THEN 1 END) FROM graph_edges WHERE edge_type='agent_syscall' AND from_id='call' AND to_id='runtime_event/child'").Scan(&total, &v2); err != nil {
					t.Fatal(err)
				}
				want := 0
				if mode == "exact" {
					want = 1
				}
				if total != want || v2 != want {
					t.Fatalf("got child links: all=%d v2=%d want=%d", total, v2, want)
				}
			}
		})
	}
}

func TestClaudeScriptOperandNeedsDirectAncestryAndExactTail(t *testing.T) {
	for _, mode := range []string{"exact", "partial", "partial collision", "wrong path", "collision", "generation", "parent", "parallel", "incomplete", "competing parent", "script client", "script shell", "cold", "cold collision"} {
		t.Run(mode, func(t *testing.T) {
			db, _ := openTestStore(t)
			head := strings.Repeat("k", 31)
			cmd := "pytest -k " + head + "x"
			correlationTool(t, db, "call", cmd, 1, 12)
			addBashDeclaration(t, db, "call", "s")
			if mode == "parallel" {
				correlationTool(t, db, "other", cmd, 1, 12)
				addBashDeclaration(t, db, "other", "s")
			}
			addLaunchImage(t, db, "client", "execve", "/bin/claude", []string{"claude"}, 98, 1, 0, 300, 0, 400, false)
			addLaunchImage(t, db, "shell", "execve", "/bin/bash", []string{"bash", "-c", "source snapshot; eval ..."}, 100, 98, 3, 500, 300, 510, true)
			switch mode {
			case "competing parent":
				correlationTool(t, db, "competing", "source snapshot; eval ...", 1, 12)
			case "script client", "script shell":
				id := strings.TrimPrefix(mode, "script ")
				tag := "script-operand-v1:"
				if id == "client" {
					tag = "script-operand-partial-v1:"
				}
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_truncated',json('true'),'$.payload.raw.argv_entry_incomplete',json(?),'$.payload.raw.argv_commitment',?) WHERE id=?", fmt.Sprint(id == "client"), tag+strings.Repeat("a", 64), id); err != nil {
					t.Fatal(err)
				}
			}
			parent := uint64(500)
			if mode == "parent" {
				parent++
			}
			partial := strings.HasPrefix(mode, "partial")
			observed := []string{"pytest", "-k", head}
			cold := strings.HasPrefix(mode, "cold")
			if cold {
				observed = []string{"/bin/python3", "/bin/pytest", "-k", head}
			}
			if partial {
				observed = observed[:1]
			}
			addLaunchImage(t, db, "child", "execve", "/bin/pytest", observed, 101, 100, 6, 550, parent, 560, true)
			instance, path, tail := generationBoot+":101:550", "/bin/pytest", "x"
			switch mode {
			case "wrong path":
				path = "/tmp/pytest"
			case "generation":
				instance = generationBoot + ":101:551"
			case "collision", "partial collision", "cold collision":
				tail = "y"
			case "incomplete":
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_entry_incomplete',json('true'),'$.payload.raw.exec_arguments_source','installed_vector') WHERE id='child'"); err != nil {
					t.Fatal(err)
				}
			}
			wire := "agentprov.script_operand/v1\x00" + instance + "\x00" + path + "\x00pytest\x00-k\x00" + head + tail + "\x00"
			digest := fmt.Sprintf("script-operand-v1:%x", sha256.Sum256([]byte(wire)))
			rule := "agent-claude-shell-v5-%"
			if cold {
				rule = "agent-claude-shell-v6-%"
				wire = strings.Replace(wire, "\x00pytest\x00", "\x00/bin/pytest\x00", 1)
				digest = fmt.Sprintf("script-installed-v1:%x", sha256.Sum256([]byte("installed\x00"+wire)))
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_entry_incomplete',json('true'),'$.payload.raw.exec_arguments_source','installed_vector') WHERE id='child'"); err != nil {
					t.Fatal(err)
				}
			}
			if partial {
				digest = fmt.Sprintf("script-operand-partial-v1:%x", sha256.Sum256([]byte("partial\x00"+wire)))
				if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_entry_incomplete',json('true')) WHERE id='child'"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.Exec("UPDATE events SET payload=json_set(payload,'$.payload.raw.argv_commitment',?) WHERE id='child'", digest); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
					t.Fatal(err)
				}
				var total, verified int
				if err := db.QueryRow("SELECT COUNT(*),COUNT(CASE WHEN id LIKE ? AND from_id='call' THEN 1 END) FROM graph_edges WHERE edge_type='agent_syscall' AND to_id='runtime_event/child'", rule).Scan(&total, &verified); err != nil {
					t.Fatal(err)
				}
				want := 0
				if mode == "exact" || mode == "partial" || mode == "cold" {
					want = 1
				}
				if total != want || verified != want {
					t.Fatalf("child links=%d verified=%d want=%d", total, verified, want)
				}
			}
		})
	}
}

func TestCommittedTailContradictsLegacyPrefix(t *testing.T) {
	for _, shell := range []bool{false, true} {
		db, _ := openTestStore(t)
		prefix := strings.Repeat("x", 31)
		argv := []string{"tool", prefix}
		cmd := "tool " + prefix
		if shell {
			cmd = "tool " + prefix[:26]
			argv = []string{"bash", "-c", cmd}
		}
		correlationTool(t, db, "call", cmd+"-a", 1, 12)
		sig := fmt.Sprintf("installed-v1:%x", sha256.Sum256([]byte("agentprov.argv/v1\x00"+generationBoot+":100:500\x00"+strings.Join(argv, "\x00")+"-b\x00")))
		putGenerationFixture(t, db, generationFixture{id: "other", kind: "execve", sec: 3, tick: 555, fields: map[string]any{
			"argv": argv, "command": strings.Join(argv, " "), "argv_truncated": true, "path": "/bin/" + argv[0], "argv_commitment": sig}})
		if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE edge_type='agent_syscall'").Scan(&count); err != nil || count != 0 {
			t.Errorf("shell %v: contradicted prefix received %d links, err %v", shell, count, err)
		}
	}
}
