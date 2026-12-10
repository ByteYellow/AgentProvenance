package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestTelemetryImportRuntimeHandoffCLI(t *testing.T) {
	for _, tc := range []struct {
		name      string
		localPin  bool
		wantGrade correlation.Grade
	}{
		{"unpinned_default", false, correlation.Inferred},
		{"local_pinned", true, correlation.Bound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dataDir := filepath.Join(t.TempDir(), ".agentprov")
			paths, err := store.Init(dataDir)
			if err != nil {
				t.Fatal(err)
			}
			db, err := store.Open(paths)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Format(time.RFC3339Nano)
			if _, err := db.Exec(
				`INSERT INTO events(id,run_id,session_id,pid,tgid,process_id,cgroup_id,source,event_type,payload,created_at)
				 VALUES('ev-cli-1','run-cli-t2','sess-1',8100,8100,'boot:8100:1','cg-1','agentprov_ebpf','file_open',?,?)`,
				`{"origin":"local","cgroup_id":"cg-1","tid":8101,"path":"/ws/cli.py","monotonic_ns":150}`, now,
			); err != nil {
				db.Close()
				t.Fatal(err)
			}
			db.Close()

			jsonlPath := filepath.Join(t.TempDir(), "handoff.jsonl")
			rcpt := correlation.RuntimeHandoffReceipt{
				Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
				SessionID: "sess-1", CallID: "call-cli-1", Generation: 1,
				ProcessID: "boot:8100:1", PID: 8100, WorkerTID: 8101,
				Operation: "open_read", Target: "/ws/cli.py",
				SubmitNS: 100, WorkerEnterNS: 110, WorkerExitNS: 200,
			}
			raw, err := json.Marshal(rcpt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(jsonlPath, append(raw, '\n'), 0600); err != nil {
				t.Fatal(err)
			}

			args := []string{
				"--data-dir", dataDir,
				"telemetry", "import-runtime-handoff",
				"--run", "run-cli-t2",
				"--file", jsonlPath,
				"--json",
			}
			if tc.localPin {
				args = append(args, "--local-pin")
			}
			cmd := NewRootCommand()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("execute import-runtime-handoff: %v\n%s", err, out.String())
			}

			var resp struct {
				Ingested          int  `json:"ingested"`
				LocalPin          bool `json:"local_pin"`
				CorrelationReport struct {
					RuntimeT2Edges int `json:"runtime_t2_edges"`
				} `json:"correlation_report"`
			}
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("decode JSON output: %v\n%s", err, out.String())
			}
			if resp.Ingested != 1 || resp.LocalPin != tc.localPin || resp.CorrelationReport.RuntimeT2Edges != 1 {
				t.Fatalf("unexpected CLI report: %+v", resp)
			}

			db2, err := store.Open(paths)
			if err != nil {
				t.Fatal(err)
			}
			defer db2.Close()
			cr, err := telemetry.BuildCorrelationReport(db2, telemetry.CorrelationReportOptions{RunID: "run-cli-t2"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, item := range cr.Items {
				if item.Event.ID == "ev-cli-1" {
					found = true
					if item.Attribution.Grade != tc.wantGrade {
						t.Fatalf("localPin=%v got grade %s, want %s (%+v)", tc.localPin, item.Attribution.Grade, tc.wantGrade, item.Attribution)
					}
				}
			}
			if !found {
				t.Fatal("ev-cli-1 missing in correlation report")
			}
		})
	}
}
