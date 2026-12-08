package sensor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestWorkspaceColumnFrameReadback(t *testing.T) {
	enc, err := batchEncoder()
	if err != nil {
		t.Fatal(err)
	}
	// One verified parent, two failed lookups. The second clock is earlier.
	body := []byte(`{"n":2,"h":{"pid":11,"process_start_ns":"2","source":"agentprov_ebpf","event_type":"syscall_result","workspace_capture":"agentprov.workspace_missing_lookup/v1","path_observation":"failed_final_lookup_verified_parent","workspace_parent_inode":"88","syscall_result":-2,"errno":2},"c":{"workspace_relative_path":["p","repo/","a","b"],"syscall_start_ns":["d","9007199254740999",-6]}}`)
	frame := encodeWorkspaceFrame(body, `{"agentprov.workspace_batch/v2":"`, enc)
	rows, err := ExpandWorkspaceBatch(frame)
	if err != nil || len(rows) != 2 {
		t.Fatalf("wanted two independent lookup results, got %d: %v", len(rows), err)
	}
	for i, row := range rows {
		var got struct {
			Start  string `json:"syscall_start_ns"`
			Path   string `json:"workspace_relative_path"`
			Result int    `json:"syscall_result"`
		}
		if err := json.Unmarshal(row, &got); err != nil || got.Result != -2 ||
			got.Start != []string{"9007199254740999", "9007199254740993"}[i] || got.Path != []string{"repo/a", "repo/b"}[i] {
			t.Fatalf("row %d: %s (%v)", i, row, err)
		}
	}
}

func TestWorkspaceColumnCodecRoundTrip(t *testing.T) {
	var rows []map[string]any
	for i, clock := range []string{"18446744073709551615", "18446744073709551614", "1", "2"} {
		row := map[string]any{"source": "agentprov_ebpf", "event_type": "file_open", "workspace_capture": WorkspaceOpenSchema,
			"workspace_object_type": "regular_file", "pid": uint32(15), "process_start_ns": "101", "host_id": "host", "boot_id": "boot",
			"workspace_capture_run_id": "run", "syscall_start_ns": clock, "monotonic_ns": fmt.Sprint(200 - i),
			"path": "/长路径/a&b/" + []string{"猫", "猩", "x", "𐀀"}[i], "operation_id": fmt.Sprintf("scope:%d", i),
			"syscall_result": i, "future_field": map[string]any{"x": uint64(1<<63) + uint64(i)}}
		if i < 2 {
			row["clock_sample_span_ns"] = nil
		}
		rows = append(rows, row)
	}
	frame, err := packWorkspaceColumns(rows)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ExpandWorkspaceBatch(frame)
	if err != nil || len(out) != len(rows) {
		t.Fatalf("expand: %d: %v", len(out), err)
	}
	for i, v := range rows {
		want, _ := json.Marshal(v)
		if !bytes.Equal(want, out[i]) {
			t.Fatalf("row %d differs after round trip", i)
		}
	}
	rows[2]["pid"] = 77
	frame, _ = packWorkspaceColumns(rows)
	if out, err := ExpandWorkspaceBatch(frame); err == nil || out != nil {
		t.Fatal("mixed owner returned records")
	}
}

func TestWorkspaceColumnRejectsCorruption(t *testing.T) {
	enc, _ := batchEncoder()
	for _, body := range []string{
		`{"n":2,"h":{},"c":{"k":["d","0",-1]}}`,
		`{"n":2,"h":{},"c":{"k":["d","18446744073709551615",1]}}`,
		`{"n":2,"h":{"k":"x"},"c":{"k":["v",1,2]}}`,
		`{"n":2,"h":{},"c":{"k":["p","abc","x"]}}`,
		`{"n":2,"h":{},"c":{"k":["o",[],[1,2]]}}`,
		`{"n":2,"h":{"large":"` + strings.Repeat("x", 40000) + `"},"c":{}}`,
	} {
		if _, err := expandWorkspaceColumns([]byte(body)); err == nil {
			t.Fatal("accepted invalid vector or expanded length")
		}
	}
	bad := encodeWorkspaceFrame([]byte(`{"n":3,"h":{},"c":{}}`), columnPrefix, enc)
	bad[len(bad)-5] ^= 1
	if out, err := ExpandWorkspaceBatch(bad); err == nil || out != nil {
		t.Fatal("corrupt frame returned data")
	}
}
