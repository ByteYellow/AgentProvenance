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
