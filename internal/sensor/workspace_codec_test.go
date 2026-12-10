package sensor

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestWorkspaceFrameRoundTrip(t *testing.T) {
	for _, n := range []int{0, 64, 5000, 31000} {
		raw := []byte(fmt.Sprintf(`{"operation_id":"syscall-v1:999999:328:11333","syscall_result":-2,"path":%q,"relative":%q,"monotonic_ns":"18446744073709551557"}`, strings.Repeat("z", n), strings.Repeat("z", n)))
		frame, err := PackWorkspaceRow(raw)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := UnpackWorkspaceRow(frame)
		if err != nil || !bytes.Equal(raw, decoded) {
			t.Fatalf("round trip %d: %d -> %d: %v", n, len(raw), len(frame), err)
		}
		if n < 1000 {
			continue
		}
		if !bytes.HasPrefix(frame, []byte(framePrefix)) {
			t.Fatal("expected a frame")
		}
		broken := bytes.Clone(frame)
		i := len(broken) - 5
		if broken[i] == 'A' {
			broken[i] = 'B'
		} else {
			broken[i] = 'A'
		}
		for _, bad := range [][]byte{frame[:len(frame)-3], broken, append(bytes.Clone(frame), frame...), append(bytes.Clone(frame), bytes.Repeat([]byte("a"), workspaceFrameLimit)...)} {
			if _, err := UnpackWorkspaceRow(bad); err == nil {
				t.Fatal("accepted corrupt frame")
			}
		}
	}
}

func TestWorkspaceDictionaryIsImmutable(t *testing.T) {
	if fmt.Sprintf("%x", sha256.Sum256(workspaceDictionary)) != "5ef10d5cb7d9116d9dd513157934a5912725e5427b4fa0caa3a72a5a6d34095f" {
		t.Fatal("v1 workspace dictionary changed")
	}
}

func TestWorkspaceBatchScopeAndCorruption(t *testing.T) {
	const first = `{"source":"agentprov_ebpf","event_type":"file_open","workspace_capture":"agentprov.workspace_open/v1","workspace_capture_run_id":"r1","workspace_object_type":"directory","workspace_root_inode":"11","workspace_mount_id":7,"cgroup_id":"83","parent_process_instance_id":"boot:20:1","pid":23,"process_start_ns":"999","monotonic_ns":"18446744073709551557","syscall_result":0}`
	sibling := strings.Replace(first, `"pid":23`, `"pid":24`, 1)
	pack := func(second string) []byte {
		t.Helper()
		b, err := PackWorkspaceBatch([][]byte{[]byte(first), []byte(second)})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	wire := pack(sibling)
	rows, err := ExpandWorkspaceBatch(wire)
	if err != nil || len(rows) != 2 || string(rows[0]) != first || string(rows[1]) != sibling {
		t.Fatalf("failed lossless split: %v", err)
	}
	single, err := PackWorkspaceRow([]byte(first))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{single, []byte(first)} {
		if rows, err := ExpandWorkspaceBatch(b); err != nil || rows != nil {
			t.Fatal("single row interpreted as a batch")
		}
	}
	damaged := bytes.Clone(wire)
	damaged[len(damaged)-6] ^= 1
	for _, b := range [][]byte{damaged, wire[:len(wire)-2], pack(string(wire)), pack(strings.Replace(first, "r1", "r2", 1)),
		pack(strings.Replace(first, "boot:20:1", "boot:20:2", 1)), pack(strings.Replace(first, "directory", "regular_file", 1)),
		pack(strings.Replace(first, "file_open", "execve", 1))} {
		if rows, err := ExpandWorkspaceBatch(b); err == nil || rows != nil {
			t.Fatal("exposed invalid batch")
		}
	}
}
