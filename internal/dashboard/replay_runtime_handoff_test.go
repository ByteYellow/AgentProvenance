package dashboard

import (
	"context"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestReplayProjectionPreservesAndDowngradesRuntimeT2Pins(t *testing.T) {
	_, db, _ := artifactStore(t)
	ctx := context.Background()
	const run = "run-t2-replay"
	now := time.Now().UTC().Format(time.RFC3339Nano)

	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rcptIDs, err := hooksbridge.IngestRuntimeHandoffReceipts(tx, []correlation.RuntimeHandoffReceipt{{
		Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
		RunID: run, SessionID: "sess-t2", CallID: "call-t2-1", Generation: 1,
		ProcessID: "boot:7700:1", PID: 7700, WorkerTID: 7701,
		Operation: "open_read", Target: "/ws/t2.py",
		SubmitNS: 100, WorkerEnterNS: 110, WorkerExitNS: 200,
	}})
	if err != nil || len(rcptIDs) != 1 {
		t.Fatalf("ingest runtime receipt: %v %v", err, rcptIDs)
	}
	if _, err := tx.Exec(
		`INSERT INTO events(id,run_id,session_id,pid,tgid,process_id,cgroup_id,source,event_type,payload,created_at)
		 VALUES('ev-t2-1',?,'sess-t2',7700,7700,'boot:7700:1','cg-t2','agentprov_ebpf','file_open',?,?)`,
		run, `{"origin":"local","cgroup_id":"cg-t2","tid":7701,"path":"/ws/t2.py","monotonic_ns":150}`, now,
	); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if rep, err := hooksbridge.CorrelateSyscallsWithReport(db, run); err != nil || rep.RuntimeT2Edges != 1 {
		t.Fatalf("correlate: %+v %v", rep, err)
	}

	snapshot, err := (Server{DB: db}).freezeReplaySource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()

	for _, tc := range []struct {
		name    string
		exclude []string
		want    correlation.Grade
	}{
		{"retained_receipt", nil, correlation.Bound},
		{"excluded_receipt", []string{"3/" + rcptIDs[0]}, correlation.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := (Server{DB: snapshot.DB}).resolveReplaySelection(ctx, ReplaySelection{
				RunID:          run,
				Scope:          "whole_run",
				ExcludeRecords: tc.exclude,
			})
			if err != nil {
				t.Fatal(err)
			}
			p, err := snapshot.projectSelection(ctx, plan)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()

			cr, err := telemetry.BuildCorrelationReport(p.DB, telemetry.CorrelationReportOptions{RunID: run})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, item := range cr.Items {
				if item.Event.ID == "ev-t2-1" {
					found = true
					if item.Attribution.Grade != tc.want {
						t.Fatalf("exclude=%v got grade=%s (%+v), want %s", tc.exclude, item.Attribution.Grade, item.Attribution, tc.want)
					}
				}
			}
			if !found {
				t.Fatalf("ev-t2-1 missing in projected report (exclude=%v)", tc.exclude)
			}
		})
	}
}
