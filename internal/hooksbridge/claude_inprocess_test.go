package hooksbridge

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/store"
)

type testInProcEnv struct {
	t     *testing.T
	db    *sql.DB
	paths store.Paths
}

func newTestInProcEnv(t *testing.T) *testInProcEnv {
	t.Helper()
	db, paths := openTestStore(t)
	db.SetMaxOpenConns(1)
	insertInProcExec(t, db, "evt-claude", 1000, 1, generationBoot + ":1000:10", generationBoot + ":1:1", "/client/claude", []string{"/client/claude", "-p"}, 1)
	return &testInProcEnv{t: t, db: db, paths: paths}
}

func (e *testInProcEnv) saveClaudeTool(session, id, name string, start int, input map[string]string) {
	e.t.Helper()
	row := map[string]any{
		"type":      "assistant",
		"uuid":      "msg-" + id,
		"sessionId": session,
		"timestamp": correlationTime(start),
		"message": map[string]any{
			"role": "assistant",
			"content": []any{map[string]any{
				"type":  "tool_use",
				"id":    id,
				"name":  name,
				"input": input,
			}},
		},
	}
	raw, err := json.Marshal(row)
	if err != nil {
		e.t.Fatal(err)
	}
	opt := agentcontext.ParseOptions{Harness: "claude", Binding: "explicit", Path: "/test/" + session + ".jsonl"}
	ctx := context.Background()
	p, err := agentcontext.Parse(ctx, strings.NewReader(string(raw)+"\n"), opt)
	if err != nil {
		e.t.Fatal(err)
	}
	svc := agentcontext.Service{DB: e.db, Paths: e.paths}
	if _, err := svc.Save(ctx, "run", p.Source, p.Records, p.Coverage); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testInProcEnv) agentSyscallEdges() map[string]string {
	e.t.Helper()
	rows, err := e.db.Query(`SELECT id, from_id, to_id FROM graph_edges WHERE run_id='run' AND edge_type=?`, EdgeAgentSyscall)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, from, to string
		if err := rows.Scan(&id, &from, &to); err != nil {
			e.t.Fatal(err)
		}
		if strings.HasPrefix(id, correlation.ClaudeInProcessEdgePrefix) {
			out[to] = from
		}
	}
	return out
}

func insertInProcExec(t *testing.T, db *sql.DB, id string, pid, ppid int64, inst, parentInst, prog string, argv []string, sec int) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"host_id":                    "host1",
		"boot_id":                    generationBoot,
		"event_type":                 "execve",
		"path":                       prog,
		"argv":                       argv,
		"argv_truncated":             false,
		"command":                    strings.Join(argv, " "),
		"process_instance_id":        inst,
		"parent_process_instance_id": parentInst,
		"monotonic_ns":               uint64(sec) * 1000000000,
		"process_start_ns":           uint64(10),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO events(id,run_id,source,event_type,created_at,pid,ppid,cgroup_id,container_id,payload)
		VALUES(?,'run','agentprov_ebpf','execve',?,?,?,'cg1','c1',?)`, id, correlationTime(sec), pid, ppid, string(payload))
	if err != nil {
		t.Fatal(err)
	}
}

func insertInProcFileEvent(t *testing.T, db *sql.DB, id, typ string, pid int64, inst, filePath, mode string, sec int) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"host_id":             "host1",
		"boot_id":             generationBoot,
		"event_type":          typ,
		"path":                filePath,
		"mode":                mode,
		"process_instance_id": inst,
		"monotonic_ns":        uint64(sec) * 1000000000,
		"process_start_ns":    uint64(10),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO events(id,run_id,source,event_type,created_at,pid,ppid,cgroup_id,container_id,payload)
		VALUES(?,'run','agentprov_ebpf',?,?,?,1,'cg1','c1',?)`, id, typ, correlationTime(sec), pid, string(payload))
	if err != nil {
		t.Fatal(err)
	}
}

func TestClaudeInProcessFileAttribution(t *testing.T) {
	t.Run("serial Read and Write on Claude main process are attributed", func(t *testing.T) {
		env := newTestInProcEnv(t)
		correlationTool(t, env.db, "call-read", "read a.go", 2, 5)
		env.saveClaudeTool("s1", "call-read", "Read", 2, map[string]string{"file_path": "/work/a.go"})
		correlationTool(t, env.db, "call-write", "write b.go", 6, 9)
		env.saveClaudeTool("s1", "call-write", "Write", 6, map[string]string{"file_path": "/work/b.go"})

		insertInProcFileEvent(t, env.db, "evt-open-a", "file_open", 1000, generationBoot + ":1000:10", "/work/a.go", "read", 3)
		insertInProcFileEvent(t, env.db, "evt-write-b", "file_write", 1000, generationBoot + ":1000:10", "/work/b.go", "write", 7)

		r, err := CorrelateSyscallsWithReport(env.db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.InProcessEdges != 2 || r.InProcessAmbiguous != 0 {
			t.Fatalf("got InProcessEdges=%d Ambiguous=%d, want 2/0", r.InProcessEdges, r.InProcessAmbiguous)
		}
		edges := env.agentSyscallEdges()
		if edges["runtime_event/evt-open-a"] != "call-read" || edges["runtime_event/evt-write-b"] != "call-write" {
			t.Fatalf("unexpected edges: %+v", edges)
		}
	})

	t.Run("concurrent Reads on same file abstain as Ambiguous", func(t *testing.T) {
		env := newTestInProcEnv(t)
		correlationTool(t, env.db, "call-r1", "read config.json", 2, 8)
		env.saveClaudeTool("s1", "call-r1", "Read", 2, map[string]string{"file_path": "/work/config.json"})
		correlationTool(t, env.db, "call-r2", "read config.json", 3, 9)
		env.saveClaudeTool("s1", "call-r2", "Read", 3, map[string]string{"file_path": "/work/config.json"})

		insertInProcFileEvent(t, env.db, "evt-open-1", "file_open", 1000, generationBoot + ":1000:10", "/work/config.json", "read", 4)
		insertInProcFileEvent(t, env.db, "evt-open-2", "file_open", 1000, generationBoot + ":1000:10", "/work/config.json", "read", 5)

		r, err := CorrelateSyscallsWithReport(env.db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.InProcessEdges != 0 || r.InProcessAmbiguous != 2 {
			t.Fatalf("got InProcessEdges=%d Ambiguous=%d, want 0/2", r.InProcessEdges, r.InProcessAmbiguous)
		}
	})

	t.Run("concurrent Reads on distinct files both attribute cleanly", func(t *testing.T) {
		env := newTestInProcEnv(t)
		correlationTool(t, env.db, "call-a", "read a.go", 2, 8)
		env.saveClaudeTool("s1", "call-a", "Read", 2, map[string]string{"file_path": "/work/a.go"})
		correlationTool(t, env.db, "call-b", "read b.go", 3, 9)
		env.saveClaudeTool("s1", "call-b", "Read", 3, map[string]string{"file_path": "/work/b.go"})

		insertInProcFileEvent(t, env.db, "evt-a", "file_open", 1000, generationBoot + ":1000:10", "/work/a.go", "read", 4)
		insertInProcFileEvent(t, env.db, "evt-b", "file_open", 1000, generationBoot + ":1000:10", "/work/b.go", "read", 5)

		r, err := CorrelateSyscallsWithReport(env.db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.InProcessEdges != 2 || r.InProcessAmbiguous != 0 {
			t.Fatalf("got InProcessEdges=%d Ambiguous=%d, want 2/0", r.InProcessEdges, r.InProcessAmbiguous)
		}
		edges := env.agentSyscallEdges()
		if edges["runtime_event/evt-a"] != "call-a" || edges["runtime_event/evt-b"] != "call-b" {
			t.Fatalf("unexpected edges: %+v", edges)
		}
	})

	t.Run("concurrent Grep blocks Read but does not block Write", func(t *testing.T) {
		env := newTestInProcEnv(t)
		correlationTool(t, env.db, "call-grep", "Grep", 2, 9)
		env.saveClaudeTool("s1", "call-grep", "Grep", 2, map[string]string{"pattern": "foo", "path": "/work"})
		correlationTool(t, env.db, "call-read", "read a.go", 3, 8)
		env.saveClaudeTool("s1", "call-read", "Read", 3, map[string]string{"file_path": "/work/a.go"})
		correlationTool(t, env.db, "call-write", "write b.go", 3, 8)
		env.saveClaudeTool("s1", "call-write", "Write", 3, map[string]string{"file_path": "/work/b.go"})

		insertInProcFileEvent(t, env.db, "evt-read", "file_open", 1000, generationBoot + ":1000:10", "/work/a.go", "read", 4)
		insertInProcFileEvent(t, env.db, "evt-write", "file_write", 1000, generationBoot + ":1000:10", "/work/b.go", "write", 5)

		r, err := CorrelateSyscallsWithReport(env.db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.InProcessEdges != 1 || r.InProcessAmbiguous != 1 {
			t.Fatalf("got InProcessEdges=%d Ambiguous=%d, want 1/1", r.InProcessEdges, r.InProcessAmbiguous)
		}
		edges := env.agentSyscallEdges()
		if edges["runtime_event/evt-read"] != "" || edges["runtime_event/evt-write"] != "call-write" {
			t.Fatalf("unexpected edges: %+v", edges)
		}
	})

	t.Run("child subprocess event is never claimed by T2 in-process rule", func(t *testing.T) {
		env := newTestInProcEnv(t)
		correlationTool(t, env.db, "call-read", "read a.go", 2, 8)
		env.saveClaudeTool("s1", "call-read", "Read", 2, map[string]string{"file_path": "/work/a.go"})
		insertInProcFileEvent(t, env.db, "evt-child", "file_open", 2000, generationBoot + ":2000:20", "/work/a.go", "read", 4)

		r, err := CorrelateSyscallsWithReport(env.db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.InProcessEdges != 0 {
			t.Fatalf("expected 0 in-process edges for child process event, got %d", r.InProcessEdges)
		}
	})
}
