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
