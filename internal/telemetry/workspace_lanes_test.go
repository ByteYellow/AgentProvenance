package telemetry

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/sensor"
)

func workspaceTestFrame(t *testing.T) []byte {
	t.Helper()
	raw := workspaceFileFixture()
	line, _ := json.Marshal(raw)
	encoded, err := sensor.PackWorkspaceRow(line)
	if err != nil || len(encoded) >= len(line) {
		t.Fatalf("expected compression %d/%d %v", len(encoded), len(line), err)
	}
	return append(encoded, '\n')
}

func TestCompactSpoolReopensWithLegacyWriter(t *testing.T) {
	db, paths := nativeTestStore(t)
	n := nativeTestStream(t, db, paths, NativeStreamOptions{WorkspaceReadProfile: sensor.WorkspaceCompact, Ingest: JSONLIngestOptions{WorkspaceReadRunID: "run-scope"}})
	line := workspaceTestFrame(t)
	if _, err := n.Write(line); err != nil || n.file == nil {
		t.Fatalf("write: %v %+v", err, n.counters)
	}
	packed, err := os.ReadFile(n.file.Name())
	if err != nil || !bytes.Contains(packed, []byte("agentprov.workspace_frame/v1")) {
		t.Fatalf("spool format: %v", err)
	}
	if _, err = n.file.Write(line[:len(line)/2]); err != nil {
		t.Fatal(err)
	}
	n.file.Close()
	n.file = nil
	n.lock.Close()
	n.closed = true
	n = nativeTestStream(t, db, paths, NativeStreamOptions{})
	if err = n.Process(32); err != nil {
		t.Fatal(err)
	}
	var body string
	if err := db.QueryRow("SELECT payload FROM events WHERE run_id='run-scope'").Scan(&body); err != nil || !strings.Contains(body, "syscall-v1:xyz") || strings.Contains(body, "unrelated data") {
		t.Fatalf("recovery: %s %v", body, err)
	}
	s, err := ReadNativeStreamStatus(db)
	if err != nil || s.Counters["ingested"] != 1 || s.Counters["dropped_partial_recovery"] != 1 {
		t.Fatalf("invalid receipts %+v %v", s, err)
	}
}

func TestOrdinaryCannotSpendLastSpoolBatch(t *testing.T) {
	db, paths := nativeTestStore(t)
	n := nativeTestStream(t, db, paths, NativeStreamOptions{WorkspaceReadProfile: sensor.WorkspaceSplit, Ingest: JSONLIngestOptions{WorkspaceReadRunID: "run-scope"}, BatchEvents: 1, BatchBytes: 4096, MaxQueuedBytes: 8192, MaxQueuedBatches: 2})
	line := workspaceTestFrame(t)
	for i := 0; i < 3; i++ {
		if _, err := n.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	nativeWrite(t, n, "17", "/work/critical")
	if err := n.Process(32); err != nil {
		t.Fatal(err)
	}
	var critical int
	if err := db.QueryRow("SELECT COUNT(*) FROM events WHERE payload LIKE '%critical%'").Scan(&critical); err != nil || critical != 1 {
		t.Fatalf("reserved batch %d %v", critical, err)
	}
	s, err := ReadNativeStreamStatus(db)
	if err != nil || s.Counters["captured"] != 2 || s.Counters["dropped_ordinary_queue"] != 2 {
		t.Fatalf("counter mismatch: %+v %v", s, err)
	}
}

func TestDefaultKernelLimitIsAnExplicitRunGap(t *testing.T) {
	raw := map[string]any{"source": "agentprov_ebpf", "event_type": workspaceCoverageEvent,
		"schema_version": "agentprov.workspace_open_coverage/v5", "capture_profile": "balanced",
		"workspace_capture_run_id": "run-scope", "workspace_root_inode": "7", "workspace_mount_id": float64(42), "cgroup_id": "17"}
	for _, keys := range [][]string{workspaceCoverageCounters, workspaceLaneCounters} {
		for _, k := range keys {
			raw[k] = float64(0)
		}
	}
	for _, k := range []string{"directory_budget_excluded", "lookup_budget_excluded", "repeat_budget_excluded"} {
		raw[k] = float64(1)
	}
	raw["scoped_read_entries"] = float64(3)
	opts := JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}
	e, ok, err := mapJSONLEvent(opts, raw, 1)
	if err != nil || !ok || e.RunID != "run-scope" || e.ToolCallID != "" {
		t.Fatalf("invalid admission: %v %v %+v", err, ok, e)
	}
	db, _ := nativeTestStore(t)
	id, err := IngestFiltered(db, e)
	if err != nil {
		t.Fatal(err)
	}
	report, err := BuildCorrelationReport(db, CorrelationReportOptions{EventID: id})
	if err != nil || len(report.Items) != 1 {
		t.Fatalf("missing receipt: %v %+v", err, report)
	}
	if got := report.Items[0].Attribution.Reasons; len(got) != 2 || got[0] != "capture_budget_exhausted" || got[1] != "telemetry_degraded" {
		t.Fatalf("missing degradation: %v", got)
	}
	raw["directory_budget_excluded"] = float64(-1)
	if _, _, err = mapJSONLEvent(opts, raw, 1); err == nil {
		t.Fatal("negative suppression count accepted")
	}
	raw["directory_budget_excluded"] = float64(1)
	delete(raw, "lookup_budget_excluded")
	if _, _, err = mapJSONLEvent(opts, raw, 1); err == nil {
		t.Fatal("incomplete suppression record accepted")
	}
}

func TestCompactRowsCannotExpandScope(t *testing.T) {
	db, _ := nativeTestStore(t)
	line := workspaceTestFrame(t)
	for _, run := range []string{"other", "run-scope"} {
		result, err := IngestJSONLReader(db, JSONLIngestOptions{Format: "native", WorkspaceReadRunID: run}, bytes.NewReader(line))
		if err != nil || (result.Failed == 1) != (run == "other") {
			t.Fatalf("scope %s: %+v %v", run, result, err)
		}
	}
}

func TestWorkspaceBatchCoverageSeparatesWireAndLogicalCounts(t *testing.T) {
	raw := map[string]any{"source": "agentprov_ebpf", "event_type": workspaceCoverageEvent,
		"schema_version": sensor.WorkspaceBatchCoverageSchema, "capture_profile": "balanced",
		"workspace_capture_run_id": "run-scope", "workspace_root_inode": "7", "workspace_mount_id": float64(42), "cgroup_id": "17"}
	for _, keys := range [][]string{workspaceCoverageCounters, workspaceLaneCounters, workspaceRateCounters} {
		for _, k := range keys {
			raw[k] = float64(0)
		}
	}
	raw["records_emitted"], raw["submitted"] = float64(17), float64(17)
	raw["open_wire_records"], raw["open_batches"] = float64(2), float64(1)
	opts := JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}
	e, ok, err := mapJSONLEvent(opts, raw, 1)
	if err != nil || !ok || !strings.Contains(e.Payload, `"open_wire_records":2`) {
		t.Fatalf("lost receipt: %+v %v", e, err)
	}
	for _, k := range []string{"open_wire_records", "open_batches", "submitted", "records_emitted"} {
		v := raw[k]
		raw[k] = float64(0)
		if _, _, err = mapJSONLEvent(opts, raw, 1); err == nil {
			t.Fatalf("accepted impossible %s", k)
		}
		raw[k] = v
	}
}
