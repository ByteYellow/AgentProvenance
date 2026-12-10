package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/sensor"
	"github.com/klauspost/compress/zstd"
)

const batchOperationPrefix = "syscall-v1:" + lifecycleBoot + ":42:90:42:90:"

func packedWorkspaceReads(t *testing.T) []byte {
	t.Helper()
	raw := workspaceFileFixture()
	delete(raw, "body")
	raw["pid"], raw["tgid"], raw["tid"], raw["comm"] = 42, 42, 42, "reader"
	raw["host_id"], raw["boot_id"] = "0123456789abcdef0123456789abcdef", lifecycleBoot
	raw["process_instance_id"], raw["thread_instance_id"] = lifecycleBoot+":42:90", lifecycleBoot+":42:90"
	raw["process_start_ns"], raw["thread_start_ns"] = "90", "90"
	raw["operation"], raw["observation_stage"] = "file_open", "attempt_and_result"
	raw["sensor_arch"], raw["syscall_number"], raw["syscall_name"] = "arm64", 56, "openat"
	raw["dirfd"], raw["open_flags"], raw["syscall_duration_ns"] = -100, "0", "100"
	var rows [][]byte
	for i, start := range []int{200000000, 201000000} {
		raw["timestamp"] = fmt.Sprintf("2026-09-19T00:00:00.%03d000100Z", 200+i)
		raw["operation_id"] = batchOperationPrefix + fmt.Sprint(start)
		raw["syscall_start_ns"], raw["monotonic_ns"] = fmt.Sprint(start), fmt.Sprint(start+100)
		row, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	batch, err := sensor.PackWorkspaceBatch(rows)
	if err != nil || len(batch) == 0 {
		t.Fatalf("pack workspace reads: %v", err)
	}
	return batch
}

func mixedWorkspaceStream(t *testing.T) []byte {
	t.Helper()
	return bytes.Join([][]byte{
		[]byte(`{"source":"agentprov_ebpf","event_type":"file_write","path":"/before"}`),
		packedWorkspaceReads(t),
		[]byte(`{"source":"agentprov_ebpf","event_type":"file_write","path":"/after"}`),
		nil,
	}, []byte("\n"))
}

func TestIngestJSONLBlankLineIDs(t *testing.T) {
	db, _ := nativeTestStore(t)
	const row = `{"source":"agentprov_ebpf","event_type":"file_write","path":"/work/file"}` + "\n"
	got, err := IngestJSONLReader(db, JSONLIngestOptions{}, strings.NewReader("\n"+row+" \t\n"+row))
	if err != nil || got.Read != 2 || len(got.Rows) != 2 ||
		got.Rows[0].Line != 2 || got.Rows[0].RawEventID != "native:2" ||
		got.Rows[1].Line != 4 || got.Rows[1].RawEventID != "native:4" {
		t.Fatalf("read=%d rows=%+v: %v", got.Read, got.Rows, err)
	}
}

func TestIngestJSONLWorkspaceBatch(t *testing.T) {
	db, _ := nativeTestStore(t)
	// Straddle the 1000-receipt cap without performing 1000 database inserts.
	padding := []byte(`{"source":"agentprov_ebpf","event_type":"file_write","path":"/ignore"}` + "\n")
	wire := append(bytes.Repeat(padding, 998), mixedWorkspaceStream(t)...)
	opts := JSONLIngestOptions{WorkspaceReadRunID: "run-scope", ExcludePathPrefixes: []string{"/ignore"}}
	got, err := IngestJSONLReader(db, opts, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	if got.FileSHA256 != fmt.Sprintf("%x", sha256.Sum256(wire)) || got.Read != 1002 || got.Excluded != 998 || got.Ingested != 4 || len(got.EventIDs) != 4 {
		t.Fatalf("hash=%s read=%d excluded=%d ingested=%d errors=%v", got.FileSHA256, got.Read, got.Excluded, got.Ingested, got.Errors)
	}
	if !got.RowsTruncated || len(got.Rows) != 1000 || got.Rows[999].Line != 1000 || got.Rows[999].EventID != got.EventIDs[1] {
		t.Fatal("receipt cap did not fall between the two workspace reads")
	}
	for i, want := range []string{"/before", batchOperationPrefix + "200000000", batchOperationPrefix + "201000000", "/after"} {
		r, err := eventRecordByID(db, got.EventIDs[i])
		if err != nil || r.RawEventID != fmt.Sprintf("native:%d", 999+i) || !strings.Contains(r.Payload, want) {
			t.Fatalf("row %d: raw ID %q, expected %q in payload: %v", 999+i, r.RawEventID, want, err)
		}
	}
}

func TestNativeStreamWorkspaceBatch(t *testing.T) {
	db, paths := nativeTestStore(t)
	n := nativeTestStream(t, db, paths, NativeStreamOptions{
		WorkspaceReadProfile: sensor.WorkspaceBalanced, Ingest: JSONLIngestOptions{WorkspaceReadRunID: "run-scope"},
	})
	wire := mixedWorkspaceStream(t)
	for _, part := range [][]byte{wire[:len(wire)/2], wire[len(wire)/2:]} {
		if written, err := n.Write(part); err != nil || written != len(part) {
			t.Fatalf("write %d/%d: %v", written, len(part), err)
		}
	}
	if n.count != 4 || n.counters["read"] != 4 {
		t.Fatalf("spooled=%d counters=%v", n.count, n.counters)
	}
	if err := n.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := n.Process(1); err != nil {
		t.Fatal(err)
	}
	var total, distinct, scoped int
	err := db.QueryRow(`SELECT COUNT(*), COUNT(DISTINCT raw_event_id),
		COUNT(CASE WHEN run_id='run-scope' AND event_type='file_open' THEN 1 END) FROM events`).Scan(&total, &distinct, &scoped)
	if err != nil || total != 4 || distinct != 4 || scoped != 2 {
		t.Fatalf("events=%d distinct=%d scoped=%d: %v", total, distinct, scoped, err)
	}
}

func TestCorruptWorkspaceBatchRejected(t *testing.T) {
	db, paths := nativeTestStore(t)
	batch := packedWorkspaceReads(t)
	batch[len(batch)-1] = '\n'
	got, err := IngestJSONLReader(db, JSONLIngestOptions{Format: "native"}, bytes.NewReader(batch))
	if err == nil || got.Ingested != 0 || got.Skipped != 0 {
		t.Fatalf("corrupt JSONL batch: %+v, %v", got, err)
	}
	n := nativeTestStream(t, db, paths, NativeStreamOptions{})
	if _, err := n.Write(batch); err == nil || n.count != 0 || n.counters["invalid"] != 1 {
		t.Fatalf("corrupt live batch: %v, %v", n.counters, err)
	}
}

func TestColumnFrameImportPreservesFailedLookup(t *testing.T) {
	head := workspacePathFixture(true)
	delete(head, "body")
	delete(head, "path")
	delete(head, "workspace_relative_path")
	head["pid"], head["process_start_ns"] = 42, "90"
	head["timestamp"] = "2026-09-19T00:00:00Z"
	cols := map[string]any{"path": []string{"p", "/work/lib/", "a", "b"}, "workspace_relative_path": []string{"p", "lib/", "a", "b"}}
	body, _ := json.Marshal(map[string]any{"n": 2, "h": head, "c": cols})
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderCRC(true), zstd.WithSingleSegment(true))
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	line, _ := json.Marshal(map[string]string{"agentprov.workspace_batch/v2": base64.RawStdEncoding.EncodeToString(enc.EncodeAll(body, nil))})
	db, _ := nativeTestStore(t)
	opts := JSONLIngestOptions{Format: "native", WorkspaceReadRunID: "run-scope"}
	got, err := IngestJSONLReader(db, opts, bytes.NewReader(append(line, '\n')))
	if err != nil || got.Ingested != 2 || len(got.EventIDs) != 2 {
		t.Fatalf("ingest: %+v: %v", got, err)
	}
	for i, id := range got.EventIDs {
		r, err := eventRecordByID(db, id)
		if err != nil || r.EventType != "syscall_result" || r.RunID != "run-scope" || r.ToolCallID != "" || !strings.Contains(r.Payload, `"errno":2`) ||
			!strings.Contains(r.Payload, `"workspace_relative_path":"lib/`+[]string{"a", "b"}[i]+`"`) {
			t.Fatalf("lookup %d: %+v: %v", i, r, err)
		}
	}
}
