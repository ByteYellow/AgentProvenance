package hooksbridge

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func missingReadEvents() []generationFixture {
	const child = generationBoot + ":100:500"
	const parent = generationBoot + ":99:300"
	rows := []generationFixture{
		{id: "wrapper", kind: "execve", pid: 99, sec: 2, birth: 300, tick: 400,
			fields: map[string]any{"path": "/bin/sh", "argv": []string{"sh", "-c", "wrapper"}, "command": "sh -c wrapper", "argv_truncated": true}},
		{id: "direct", kind: "execve", sec: 3, tick: 510, program: "worker", fields: map[string]any{"argv_truncated": false}},
		{id: "missing", kind: "syscall_result", sec: 4, tick: 550, fields: map[string]any{
			"workspace_capture": "agentprov.workspace_missing_lookup/v1", "workspace_capture_run_id": "run",
			"workspace_mount_id": 1, "workspace_root_inode": "10", "workspace_parent_inode": "11",
			"path": "/work/missing", "workspace_relative_path": "missing", "path_observation": "failed_final_lookup_verified_parent",
			"mode": "read", "open_flags": "0", "syscall_outcome": "failure", "errno": 2, "syscall_result": -2,
			"operation_id": "syscall-v1:" + child + ":100:500:540", "syscall_start_ns": "540", "syscall_duration_ns": "10",
		}},
		{id: "later", kind: "file_unlink", sec: 5, tick: 580, fields: map[string]any{}},
		{id: "child-exit", kind: "process_exit", sec: 6, tick: 600, fields: map[string]any{}},
		{id: "parent-exit", kind: "process_exit", pid: 99, sec: 7, birth: 300, tick: 610},
	}
	for i := range rows {
		rows[i].group = "42"
		if rows[i].pid == 0 {
			f := rows[i].fields
			f["parent_process_instance_id"] = parent
			f["tid"], f["thread_instance_id"], f["thread_start_ns"] = 100, child, "500"
			f["realtime_coarse_resolution_ns"] = 1000
		}
	}
	return rows
}

func putMissingReadEvents(t *testing.T, db *sql.DB, rows []generationFixture) {
	t.Helper()
	for _, e := range rows {
		putGenerationFixture(t, db, e)
	}
	if _, err := db.Exec("UPDATE events SET ppid=99 WHERE pid IN (100,101)"); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceMissingDirectExec(t *testing.T) {
	db, paths := openTestStore(t)
	correlationTool(t, db, "call", "helper report", 1, 8)
	saveLaunchDeclaration(t, db, paths, "claude", "session", "call", "helper report", 1)
	putMissingReadEvents(t, db, missingReadEvents())
	var prior string
	for range 2 {
		r, err := CorrelateSyscallsWithReport(db, "run")
		if err != nil {
			t.Fatal(err)
		}
		got := correlationLinks(t, db)
		if got["direct"] != "call" || got["later"] != "call" || got["wrapper"] != "" {
			t.Fatalf("unexpected pre-existing links: %v", got)
		}
		if got["missing"] != "call" {
			t.Fatalf("missing lookup has no direct exec owner: %v", got)
		}
		var id, anchor, owner string
		err = db.QueryRow(`SELECT g.id,g.source_event_id,COALESCE(e.tool_call_id,'') FROM graph_edges g
			JOIN events e ON g.to_id='runtime_event/'||e.id WHERE e.id='missing' AND g.edge_type='agent_syscall'`).
			Scan(&id, &anchor, &owner)
		if err != nil || !strings.HasPrefix(id, "agent-workspace-missing-v1-") || correlation.AppProcessRule(id) != correlation.WorkspaceMissingMethod ||
			prior != "" && prior != id ||
			anchor != "direct" || owner != "" || r.Edges != 3 || r.GenerationEdges != 0 || r.PhysicalLaunches != 0 || r.PhysicalEffects != 0 {
			t.Fatalf("unexpected derived evidence: anchor=%q owner=%q report=%+v err=%v", anchor, owner, r, err)
		}
		prior = id
	}
}

func TestWorkspaceMissingPreservesIndependentLaunch(t *testing.T) {
	db, paths := openTestStore(t)
	correlationTool(t, db, "call", "helper report", 1, 8)
	saveLaunchDeclaration(t, db, paths, "claude", "session", "call", "helper report", 1)
	rows := missingReadEvents()
	rows[0].fields["parent_process_instance_id"] = generationBoot + ":90:100"
	putMissingReadEvents(t, db, rows)
	putGenerationFixture(t, db, generationFixture{id: "client", kind: "execve", pid: 90, birth: 100, tick: 200, group: "42",
		fields: map[string]any{"path": "/bin/claude", "argv": []string{"claude"}, "command": "claude", "argv_truncated": false}})
	if _, err := db.Exec("UPDATE events SET ppid=90 WHERE pid=99"); err != nil {
		t.Fatal(err)
	}

	// A second lookup of the same name with a different kernel operation ID.
	// Exercise the real native JSONL mapper and its stored payload envelope.
	raw := missingReadEvents()[2].fields
	raw["source"], raw["event_type"], raw["timestamp"] = "agentprov_ebpf", "syscall_result", correlationTime(4)
	raw["host_id"], raw["boot_id"], raw["cgroup_id"] = "host-a", generationBoot, "42"
	raw["pid"], raw["ppid"], raw["process_start_ns"], raw["process_instance_id"] = 100, 99, "500", generationBoot+":100:500"
	raw["observation_stage"], raw["operation"] = "result", "file_open"
	raw["operation_id"] = "syscall-v1:" + generationBoot + ":100:500:100:500:560"
	raw["syscall_start_ns"], raw["monotonic_ns"] = "560", "570"
	line, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	result, err := telemetry.IngestJSONLReader(db, telemetry.JSONLIngestOptions{Format: "native", RunID: "run"}, bytes.NewReader(line))
	if err != nil || len(result.EventIDs) != 1 {
		t.Fatalf("native ingest: %d events, %v", len(result.EventIDs), err)
	}
	report, err := CorrelateSyscallsWithReport(db, "run")
	if err != nil || report.PhysicalLaunches != 1 {
		t.Fatalf("expected one independently corroborated launch: %+v, %v", report, err)
	}
	links := correlationLinks(t, db)
	for _, id := range []string{"missing", result.EventIDs[0]} {
		var root string
		err := db.QueryRow("SELECT source_event_id FROM graph_edges WHERE edge_type=? AND to_id=?",
			correlation.LaunchChildEffect, "runtime_event/"+id).Scan(&root)
		if err != nil || root != "wrapper" || links[id] != "call" {
			t.Fatalf("lost separate call and launch evidence: root=%q owner=%q err=%v", root, links[id], err)
		}
	}
}

func TestWorkspaceMissingRejectsUnsafeEvidence(t *testing.T) {
	for _, mode := range []string{
		"pid reuse", "other boot", "other host", "different cgroup", "cgroup migration", "other thread", "reparented",
		"no parent exec", "no child exit", "no parent exit", "no subsequent edge", "earlier edge only",
		"reexec", "shell reexec", "early exit", "shell exited", "parent not shell", "truncated direct", "inherited",
		"assigned result", "conflicting owner", "ambiguous call", "later competing call", "second direct exec", "invalid competing exec", "unclocked call",
		"reused pid within lifetime", "parent reused pid",
		"declaration absent", "declaration differs", "duplicate declaration",
		"missing entry", "missing exit clock", "duration mismatch", "starts before exec", "ends on bound",
		"coarse entry overlap", "coarse result overlap", "missing precision", "after call",
		"unscoped", "other run", "success", "not ENOENT", "unverified parent", "write", "create flag", "metadata", "connect",
		"missing operation", "inconsistent operation", "duplicate result", "paired attempt",
	} {
		t.Run(mode, func(t *testing.T) {
			db, paths := openTestStore(t)
			command := "helper report"
			if mode == "inherited" {
				command = "wrapper"
			}
			correlationTool(t, db, "call", command, 1, 8)
			if mode == "declaration differs" {
				command = "helper different"
			}
			if mode != "declaration absent" {
				saveLaunchDeclaration(t, db, paths, "claude", "session", "call", command, 1)
			}
			rows := missingReadEvents()
			e := &rows[2]
			f := e.fields
			switch mode {
			case "pid reuse":
				e.birth++
			case "other boot":
				f["boot_id"] = "11234567-89ab-cdef-0123-456789abcdef"
			case "other host":
				f["host_id"] = "host-b"
			case "different cgroup":
				e.group = "43"
			case "cgroup migration", "conflicting owner":
				other := generationFixture{id: "other", kind: "file_write", group: "42", sec: 4, tick: 530, owner: "foreign"}
				if mode == "cgroup migration" {
					other.group, other.owner = "43", ""
				}
				rows = append(rows, other)
			case "other thread":
				f["tid"], f["thread_instance_id"], f["thread_start_ns"] = 101, generationBoot+":101:520", "520"
				f["operation_id"] = "syscall-v1:" + generationBoot + ":101:520:100:500:540"
			case "reparented":
				f["parent_process_instance_id"] = generationBoot + ":99:301"
			case "no parent exec":
				rows = rows[1:]
			case "no child exit":
				rows = append(rows[:4], rows[5])
			case "no parent exit":
				rows = rows[:5]
			case "no subsequent edge":
				rows = append(rows[:3], rows[4:]...)
			case "earlier edge only":
				rows[3].tick = 520
			case "reexec", "shell reexec", "second direct exec", "invalid competing exec", "reused pid within lifetime", "parent reused pid":
				other := missingReadEvents()[1]
				other.id, other.tick, other.sec = "replacement", 530, 4
				switch mode {
				case "shell reexec":
					other.pid, other.birth, other.fields = 99, 300, nil
				case "second direct exec", "invalid competing exec":
					other.pid = 101
					other.fields["tid"], other.fields["thread_instance_id"] = 101, generationBoot+":101:500"
					if mode == "invalid competing exec" {
						other.fields["parent_process_instance_id"] = generationBoot + ":98:300"
					}
				case "reused pid within lifetime":
					other.birth, other.fields = 520, nil
				case "parent reused pid":
					other.pid, other.birth, other.fields = 99, 520, nil
				}
				if mode != "second direct exec" && mode != "invalid competing exec" {
					other.program = "shared"
				}
				rows = append(rows, other)
			case "early exit":
				rows[4].tick = 549
			case "shell exited":
				rows[5].tick = 549
			case "parent not shell":
				rows[0].program, rows[0].fields = "shared", nil
			case "truncated direct":
				rows[1].fields["argv_truncated"] = true
			case "assigned result":
				e.owner = "call"
			case "later competing call":
				correlationTool(t, db, "another", "helper 'report'", 4, 7)
			case "ambiguous call", "unclocked call":
				correlationTool(t, db, "other", "helper report", 1, 8)
				if mode == "unclocked call" {
					if _, err := db.Exec("UPDATE tool_calls SET started_at='' WHERE id='other'"); err != nil {
						t.Fatal(err)
					}
				}
			case "duplicate declaration":
				addBashDeclaration(t, db, "call", "another-session")
			case "missing entry":
				delete(f, "syscall_start_ns")
			case "missing exit clock":
				e.tick = 0
			case "duration mismatch":
				f["syscall_duration_ns"] = "11"
			case "starts before exec":
				rows[1].tick = 541
			case "ends on bound":
				rows[3].tick = 550
			case "coarse entry overlap":
				e.sec = 3
			case "coarse result overlap":
				e.sec = 5
			case "missing precision":
				delete(f, "realtime_coarse_resolution_ns")
			case "after call":
				e.sec = 9
			case "unscoped":
				delete(f, "workspace_capture")
			case "other run":
				f["workspace_capture_run_id"] = "other"
			case "success":
				f["syscall_outcome"], f["errno"], f["syscall_result"] = "success", 0, 3
			case "not ENOENT":
				f["errno"], f["syscall_result"] = 13, -13
			case "unverified parent":
				delete(f, "workspace_parent_inode")
			case "write":
				f["mode"] = "write"
			case "create flag":
				f["open_flags"] = "64"
			case "metadata":
				f["mode"], f["operation"] = "metadata", "file_lookup"
			case "connect":
				f["operation"] = "network_connect"
			case "missing operation":
				delete(f, "operation_id")
			case "inconsistent operation":
				f["operation_id"] = "inconsistent"
			case "duplicate result", "paired attempt":
				other := missingReadEvents()[2]
				other.id = "duplicate"
				if mode == "paired attempt" {
					other.kind, other.tick, other.fields["observation_stage"] = "file_open", 540, "attempt"
				}
				rows = append(rows, other)
			}
			putMissingReadEvents(t, db, rows)
			if _, err := CorrelateSyscallsWithReport(db, "run"); err != nil {
				t.Fatal(err)
			}
			var count int
			err := db.QueryRow("SELECT count(*) FROM graph_edges WHERE id LIKE 'agent-workspace-missing-v1-%'").Scan(&count)
			if err != nil || count != 0 {
				t.Fatalf("unexpected missing lookup evidence: %d edges, %v", count, err)
			}
		})
	}
}
