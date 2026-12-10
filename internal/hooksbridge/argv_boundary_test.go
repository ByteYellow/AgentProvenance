package hooksbridge

import (
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/execproof"
)

func TestArgvBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, command string
		argv          []string
		recovered     bool
		want          string
	}{
		{"shell positional argument", "echo hi", []string{"/bin/sh", "-c", "echo", "hi"}, true, ""},
		{"single argument with space", "tool a b", []string{"tool", "a b"}, true, ""},
		{"captured shell positional argument", "echo hi", []string{"bash", "-lc", "echo", "hi"}, false, ""},
		{"shell script", "echo hi", []string{"/bin/sh", "-c", "echo hi"}, true, "call"},
		{"shell syntax", "echo 'a b' && pwd", []string{"bash", "-lc", "echo 'a b' && pwd"}, false, "call"},
		{"explicit shell", "sh -c task", []string{"sh", "-c", "task"}, false, "call"},
		{"explicit shell split differently", "sh -c echo hi", []string{"sh", "-c", "echo hi"}, false, ""},
		{"quoted argument", "tool 'a b'", []string{"tool", "a b"}, true, "call"},
		{"separate arguments", "tool a b", []string{"tool", "a", "b"}, false, "call"},
		{"different program spelling", "tool a b", []string{"/tmp/tool", "a", "b"}, false, ""},
		{"exact program path", "/tmp/tool a b", []string{"/tmp/tool", "a", "b"}, false, "call"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := openTestStore(t)
			correlationTool(t, db, "call", tc.command, 1, 10)
			fields := map[string]any{"path": tc.argv[0], "argv": tc.argv, "command": strings.Join(tc.argv, " "), "argv_truncated": false}
			if tc.recovered {
				fields["argv_entry_incomplete"], fields["exec_arguments_source"] = true, "installed_vector"
			}
			putGenerationFixture(t, db, generationFixture{id: "root", kind: "execve", sec: 2, tick: 510, fields: fields})
			putGenerationFixture(t, db, generationFixture{id: "write", kind: "file_write", sec: 3, tick: 520})
			if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
				t.Fatal(err)
			}
			if links := correlationLinks(t, db); links["root"] != tc.want || links["write"] != tc.want {
				t.Fatalf("argv=%q: got %v, want owner %q for root and write", tc.argv, links, tc.want)
			}
		})
	}
}

func TestArgvBoundaryFallback(t *testing.T) {
	db, _ := openTestStore(t)
	correlationTool(t, db, "call", "echo hi", 1, 10)
	correlationRuntime(t, db, "legacy", "execve", "/bin/sh -c echo hi", 101, 1, 2)
	putGenerationFixture(t, db, generationFixture{id: "unconfirmed", kind: "execve", sec: 3, tick: 510,
		fields: map[string]any{
			"path": "/bin/sh", "argv": []string{"/bin/sh", "-c", "echo hi"}, "command": "/bin/sh -c echo hi",
			"argv_truncated": false, "argv_entry_incomplete": true, "exec_arguments_source": "installed_vector",
			"process_instance_id": "",
		}})
	if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
		t.Fatal(err)
	}
	if links := correlationLinks(t, db); len(links) != 1 || links["legacy"] != "call" {
		t.Fatalf("only legacy text should match: %v", links)
	}
}

func TestArgvBoundaryCommittedShell(t *testing.T) {
	db, _ := openTestStore(t)
	prefix := "echo " + strings.Repeat("x", 26)
	correlationTool(t, db, "call", prefix+"a", 1, 10)
	correlationTool(t, db, "other", prefix+"b", 1, 10)
	argv := []string{"sh", "-c", prefix}
	digest := execproof.Commit(generationBoot+":100:500", argv, []byte("sh\x00-c\x00"+prefix+"a\x00"))
	fields := map[string]any{
		"path": "/bin/sh", "argv": argv, "command": strings.Join(argv, " "), "argv_truncated": true,
		"argv_entry_incomplete": true, "exec_arguments_source": "installed_vector", "argv_commitment": digest,
	}
	putGenerationFixture(t, db, generationFixture{id: "root", kind: "execve", pid: 100, sec: 2, tick: 510, fields: fields})
	putGenerationFixture(t, db, generationFixture{id: "borrowed", kind: "execve", pid: 101, sec: 3, tick: 520, fields: fields})
	if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
		t.Fatal(err)
	}
	if links := correlationLinks(t, db); len(links) != 1 || links["root"] != "call" {
		t.Fatalf("expected only the committed instance and tail: %v", links)
	}
}
