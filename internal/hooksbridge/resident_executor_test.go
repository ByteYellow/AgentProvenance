package hooksbridge

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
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

	t.Run("one active window infers; overlap abstains even with transcript tokens", func(t *testing.T) {
		db, paths := openTestStore(t)
		db.SetMaxOpenConns(1)
		holder := testInProcEnv{t: t, db: db, paths: paths}

		insertResidentBinding(t, db, "bind-jupyter-1", "sess-j1", generationBoot+":2000:20", "jupyter_kernel")
		// Serial request 1: [2, 4]
		correlationTool(t, db, "call-j1", "cell 1", 2, 4)
		saveReq(t, db, holder, "sess-j1", "call-j1", 2, map[string]string{"code": "open('/work/data.csv')"})
		insertResidentEvent(t, db, "evt-serial", "file_open", 2000, generationBoot+":2000:20", "", 3)

		// Concurrent requests 2 & 3: [6, 10] and [7, 11]
		correlationTool(t, db, "call-j2", "cell 2", 6, 10)
		saveReq(t, db, holder, "sess-j1", "call-j2", 6, map[string]string{"handoff_ref": "msg-2"})
		correlationTool(t, db, "call-j3", "cell 3", 7, 11)
		saveReq(t, db, holder, "sess-j1", "call-j3", 7, map[string]string{"handoff_ref": "msg-3"})

		// Without handoff_ref during overlap -> Ambiguous!
		insertResidentEvent(t, db, "evt-ambig", "file_open", 2000, generationBoot+":2000:20", "", 8)
		// Both the tool input and the event label can be self-reported.
		insertResidentEvent(t, db, "evt-bound-2", "file_open", 2000, generationBoot+":2000:20", "msg-2", 8)
		insertResidentEvent(t, db, "evt-bound-3", "file_open", 2000, generationBoot+":2000:20", "msg-3", 9)

		r, err := CorrelateSyscallsWithReport(db, "run")
		if err != nil {
			t.Fatalf("correlate: %v", err)
		}
		if r.ResidentEdges != 1 || r.ResidentAmbiguous != 3 {
			t.Fatalf("got ResidentEdges=%d ResidentAmbiguous=%d, want 1/3", r.ResidentEdges, r.ResidentAmbiguous)
		}

		rows, err := db.Query(`SELECT id, from_id, to_id FROM graph_edges WHERE run_id='run' AND edge_type=?`, EdgeAgentSyscall)
		if err != nil {
			t.Fatal(err)
		}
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
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if edges["runtime_event/evt-serial"] != "call-j1" ||
			edges["runtime_event/evt-bound-2"] != "" ||
			edges["runtime_event/evt-bound-3"] != "" ||
			edges["runtime_event/evt-ambig"] != "" {
			t.Fatalf("unexpected resident edges: %+v", edges)
		}

		check := func(eventID string, want correlation.Grade, origin correlation.Origin) {
			t.Helper()
			report, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run", EventID: eventID})
			if err != nil || len(report.Items) != 1 {
				t.Fatalf("read %s: %+v, %v", eventID, report, err)
			}
			got := report.Items[0].Attribution
			if got.Grade != want || len(got.Hops) == 0 || got.Hops[0].Origin != origin {
				t.Fatalf("%s: want %s/%s, got %+v", eventID, want, origin, got)
			}
			events, err := telemetry.ListEventsFiltered(db, telemetry.Filter{RunID: "run"})
			if err != nil {
				t.Fatal(err)
			}
			if err := telemetry.AttachAttribution(db, events); err != nil {
				t.Fatal(err)
			}
			for _, event := range events {
				if event.ID == eventID {
					if event.Attribution == nil || event.Attribution.Grade != want {
						t.Fatalf("replay summary for %s: got %+v, want %s", eventID, event.Attribution, want)
					}
					return
				}
			}
			t.Fatalf("no event %s", eventID)
		}
		check("evt-serial", correlation.Inferred, correlation.Harness)
		// A stored dispatch prefix from an older build is not a receiver pin.
		if _, err := db.Exec(`INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at)
			SELECT ?,'run','call-j2','runtime_event/evt-bound-2','agent_syscall',object_hash,'now' FROM agent_context_entries
			WHERE run_id='run' AND tool_call_id='call-j2'`, correlation.ResidentDispatchPrefix+"old"); err != nil {
			t.Fatal(err)
		}
		check("evt-bound-2", correlation.Unknown, correlation.Derived)
	})
}
