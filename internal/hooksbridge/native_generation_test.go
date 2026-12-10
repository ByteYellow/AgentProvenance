package hooksbridge

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/codexexec"
)

const generationBoot = "01234567-89ab-cdef-0123-456789abcdef"

type generationFixture struct {
	id, kind, program, group, owner string
	pid, sec                        int
	birth, tick                     uint64
	fields                          map[string]any
}

func putGenerationFixture(t *testing.T, db *sql.DB, e generationFixture) {
	t.Helper()
	if e.pid == 0 {
		e.pid = 100
	}
	if e.birth == 0 {
		e.birth = 500
	}
	if e.group == "" {
		e.group = "cg-a"
	}
	r := map[string]any{"host_id": "host-a", "boot_id": generationBoot,
		"process_instance_id": fmt.Sprintf("%s:%d:%d", generationBoot, e.pid, e.birth),
		"process_start_ns":    e.birth, "monotonic_ns": e.tick}
	switch e.program {
	case "shell":
		r["argv"], r["path"], r["command"] = []string{"/bin/bash", "-lc", "python task.py"}, "/bin/bash", "/bin/bash -lc python task.py"
	case "shared":
		r["argv"], r["path"], r["command"] = []string{"python", "task.py"}, "/usr/bin/python", "python task.py"
	case "worker":
		r["argv"], r["path"], r["command"] = []string{"helper", "report"}, "/usr/bin/helper", "helper report"
	}
	if e.kind == "syscall_result" {
		r["operation"] = "file_open"
		r["observation_stage"] = "result"
		r["syscall_result"] = 3
	}
	for k, v := range e.fields {
		r[k] = v
	}
	b, err := json.Marshal(map[string]any{"payload": map[string]any{"raw": r}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO events(id,run_id,source,event_type,cgroup_id,pid,ppid,tool_call_id,created_at,payload)
		VALUES (?,'run','agentprov_ebpf',?,?,?,1,?,?,?)`, e.id, e.kind, e.group, e.pid, e.owner, correlationTime(e.sec), string(b))
	if err != nil {
		t.Fatal(err)
	}
}

func generationEdges(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	_, err := CorrelateSyscallsWithReport(db, "run")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT to_id,from_id,source_event_id FROM graph_edges WHERE run_id='run' AND id LIKE 'agent-generation-v1-%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var to, from, anchor string
		if err := rows.Scan(&to, &from, &anchor); err != nil {
			t.Fatal(err)
		}
		got[strings.TrimPrefix(to, "runtime_event/")] = from + "/" + anchor
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNativeObservedShellPrefixKeepsTrailingWhitespace(t *testing.T) {
	arg := strings.Repeat("x", 30) + " "
	joined := "/bin/bash -lc " + arg
	for _, tc := range []struct {
		name, observed string
		want           bool
	}{
		{"matching truncated capture", joined, true},
		{"different terminal byte", strings.TrimSuffix(joined, " ") + "\t", false},
		{"different inner argument", strings.Replace(joined, "-lc", "-ic", 1), false},
		{"joined evidence already trimmed", strings.TrimSpace(joined), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := openTestStore(t)
			putGenerationFixture(t, db, generationFixture{id: "root", kind: "execve", sec: 1, tick: 510, program: "shell",
				fields: map[string]any{"argv": []string{"/bin/bash", "-lc", arg}, "command": tc.observed, "argv_truncated": true}})
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			records, err := readCorrelationEvents(tx, "run", &CorrelationReport{})
			if err != nil || len(records) != 1 {
				t.Fatalf("read capture: %v, %d rows", err, len(records))
			}
			rec := codexexec.Receipt{Schema: codexexec.Schema, Shell: &codexexec.ShellLaunch{Program: "/bin/bash", Mode: "-lc"}}
			e := &records[0]
			if e.image == nil || e.image.complete || e.command != tc.observed || (executorShellBasis(e, rec, true) == "kernel_arguments") != tc.want {
				t.Fatalf("capture=%q, read=%q, basis=%q, want shell evidence=%t", tc.observed, e.command, executorShellBasis(e, rec, true), tc.want)
			}
		})
	}
}

func TestNativeGenerationRetainsOneShotOwnerAcrossExec(t *testing.T) {
	db, _ := openTestStore(t)
	correlationTool(t, db, "call-a", "python task.py", 0, 8)
	// Keep native ticks as integers above the lossless float64 range.
	birth := uint64(1<<53) + 1
	for _, e := range []generationFixture{
		{id: "before", kind: "file_open", sec: 1, birth: birth, tick: birth + 1},
		{id: "root", kind: "execve", program: "shell", sec: 2, birth: birth, tick: birth + 2},
		{id: "reexec", kind: "execve", program: "worker", sec: 3, birth: birth, tick: birth + 3},
		{id: "rename", kind: "file_rename", sec: 4, birth: birth, tick: birth + 4},
		{id: "result", kind: "syscall_result", sec: 5, birth: birth, tick: birth + 5},
		{id: "exit", kind: "process_exit", sec: 7, birth: birth, tick: birth + 7},
		{id: "late", kind: "network_connect", sec: 7, birth: birth, tick: birth + 8},
		{id: "other-generation", kind: "file_open", sec: 7, birth: birth + 8, tick: birth + 9},
	} {
		putGenerationFixture(t, db, e)
	}
	for i := 0; i < 2; i++ {
		got := generationEdges(t, db)
		for _, id := range []string{"reexec", "rename", "result"} {
			if got[id] != "call-a/root" {
				t.Errorf("%s: got %q, want call-a/root", id, got[id])
			}
		}
		if len(got) != 3 {
			t.Errorf("unexpected generation edges: %v", got)
		}
		if correlationLinks(t, db)["root"] != "call-a" {
			t.Fatal("original direct anchor was lost")
		}
	}
}

func TestNativeGenerationStopsAtBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tweak func(*generationFixture, *generationFixture)
		extra []generationFixture
	}{
		{"no oneshot launcher", func(root, e *generationFixture) { root.program = "shared" }, nil},
		{"different host", func(root, e *generationFixture) { e.fields["host_id"] = "host-b" }, nil},
		{"missing host", func(root, e *generationFixture) { root.fields = map[string]any{"host_id": ""} }, nil},
		{"inconsistent birth", func(root, e *generationFixture) { e.fields["process_start_ns"] = 501 }, nil},
		{"equal tick", func(root, e *generationFixture) { e.tick = root.tick }, nil},
		{"after tool return", func(root, e *generationFixture) { e.sec = 11 }, nil},
		{"conflicting receipt", nil, []generationFixture{{id: "other-call", kind: "file_write", owner: "call-b", sec: 5, tick: 505}}},
		{"migration and return", nil, []generationFixture{{id: "migration", kind: "file_write", group: "cg-b", sec: 3, tick: 503}}},
		{"second plausible launcher", nil, []generationFixture{{id: "twin", kind: "execve", program: "shell", pid: 101, sec: 3, tick: 503}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := openTestStore(t)
			correlationTool(t, db, "call-a", "python task.py", 0, 10)
			root := generationFixture{id: "root", kind: "execve", program: "shell", sec: 2, tick: 502}
			e := generationFixture{id: "effect", kind: "syscall_result", sec: 4, tick: 504, fields: map[string]any{}}
			if tc.tweak != nil {
				tc.tweak(&root, &e)
			}
			putGenerationFixture(t, db, root)
			putGenerationFixture(t, db, e)
			for _, x := range tc.extra {
				putGenerationFixture(t, db, x)
			}
			if got := generationEdges(t, db); got["effect"] != "" {
				t.Fatalf("unsupported association: %v", got)
			}
		})
	}
}
