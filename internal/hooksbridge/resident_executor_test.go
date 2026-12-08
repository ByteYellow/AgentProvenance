package hooksbridge

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/correlation"
)

func insertResidentBinding(t *testing.T, db *sql.DB, id, session, procID, source string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO execution_context_bindings(id,run_id,session_id,tool_call_id,process_id,binding_source,started_at,created_at)
		VALUES(?,'run',?,'',?,?,?,?)`, id, session, procID, source, correlationTime(1), correlationTime(1))
	if err != nil {
		t.Fatal(err)
	}
}

func insertResidentEvent(t *testing.T, db *sql.DB, id, typ string, pid int64, inst, handoffRef string, sec int) {
	t.Helper()
	obj := map[string]any{
		"host_id":             "host1",
		"boot_id":             generationBoot,
		"event_type":          typ,
		"path":                "/work/data.csv",
		"mode":                "read",
		"process_instance_id": inst,
		"monotonic_ns":        uint64(sec) * 1000000000,
		"process_start_ns":    uint64(20),
	}
	if handoffRef != "" {
		obj["handoff_ref"] = handoffRef
	}
	payload, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO events(id,run_id,source,event_type,created_at,pid,ppid,cgroup_id,container_id,payload)
		VALUES(?,'run','agentprov_ebpf',?,?,?,1,'cg-res','c-res',?)`, id, typ, correlationTime(sec), pid, string(payload))
	if err != nil {
		t.Fatal(err)
	}
}

func TestResidentExecutorAttribution(t *testing.T) {
	saveReq := func(t *testing.T, db *sql.DB, paths any, session, callID string, start int, input map[string]string) {
		t.Helper()
		row := map[string]any{
			"type":      "assistant",
			"uuid":      "msg-" + callID,
			"sessionId": session,
			"timestamp": correlationTime(start),
			"message": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type":  "tool_use",
					"id":    callID,
					"name":  "jupyter_exec",
					"input": input,
				}},
			},
		}
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		opt := agentcontext.ParseOptions{Harness: "claude", Binding: "explicit", Path: "/test/" + session + ".jsonl"}
		p, err := agentcontext.Parse(context.Background(), strings.NewReader(string(raw)+"\n"), opt)
		if err != nil {
			t.Fatal(err)
		}
		svc := agentcontext.Service{DB: db, Paths: paths.(testInProcEnv).paths}
		if _, err := svc.Save(context.Background(), "run", p.Source, p.Records, p.Coverage); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("serial resident requests attribute cleanly; concurrent without handoff abstains; concurrent with handoff attributes both", func(t *testing.T) {
		db, paths := openTestStore(t)
		db.SetMaxOpenConns(1)
		holder := testInProcEnv{t: t, db: db, paths: paths}

		insertResidentBinding(t, db, "bind-jupyter-1", "sess-j1", generationBoot + ":2000:20", "jupyter_kernel")
		// Serial request 1: [2, 4]
		correlationTool(t, db, "call-j1", "cell 1", 2, 4)
		saveReq(t, db, holder, "sess-j1", "call-j1", 2, map[string]string{"code": "open('/work/data.csv')"})
		insertResidentEvent(t, db, "evt-serial", "file_open", 2000, generationBoot + ":2000:20", "", 3)

		// Concurrent requests 2 & 3: [6, 10] and [7, 11]
		correlationTool(t, db, "call-j2", "cell 2", 6, 10)
		saveReq(t, db, holder, "sess-j1", "call-j2", 6, map[string]string{"handoff_ref": "msg-2"})
		correlationTool(t, db, "call-j3", "cell 3", 7, 11)
		saveReq(t, db, holder, "sess-j1", "call-j3", 7, map[string]string{"handoff_ref": "msg-3"})

		// Without handoff_ref during overlap -> Ambiguous!
		insertResidentEvent(t, db, "evt-ambig", "file_open", 2000, generationBoot + ":2000:20", "", 8)
		// With explicit handoff_ref during overlap -> Bound!
		insertResidentEvent(t, db, "evt-bound-2", "file_open", 2000, generationBoot + ":2000:20", "msg-2", 8)
		insertResidentEvent(t, db, "evt-bound-3", "file_open", 2000, generationBoot + ":2000:20", "msg-3", 9)

		r, err := CorrelateSyscallsWithReport(db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.ResidentEdges != 3 || r.ResidentAmbiguous != 1 {
			t.Fatalf("got ResidentEdges=%d ResidentAmbiguous=%d, want 3/1", r.ResidentEdges, r.ResidentAmbiguous)
		}

		rows, err := db.Query(`SELECT id, from_id, to_id FROM graph_edges WHERE run_id='run' AND edge_type=?`, EdgeAgentSyscall)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		edges := map[string]string{}
		for rows.Next() {
			var id, from, to string
			if err := rows.Scan(&id, &from, &to); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(id, correlation.ResidentExecutorEdgePrefix) {
				edges[to] = from
			}
		}
		if edges["runtime_event/evt-serial"] != "call-j1" ||
			edges["runtime_event/evt-bound-2"] != "call-j2" ||
			edges["runtime_event/evt-bound-3"] != "call-j3" ||
			edges["runtime_event/evt-ambig"] != "" {
			t.Fatalf("unexpected resident edges: %+v", edges)
		}
	})
}
