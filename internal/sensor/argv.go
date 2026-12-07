package sensor

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// These limits mirror ARG_SLOT/MAX_ARGS in exec.c. Reaching either boundary
// means argv may be truncated; the current ABI cannot prove the original length.
func capturedArgs(b []byte) ([]string, bool) {
	const slot, maxArgs = 32, 16
	parts := make([]string, 0, maxArgs)
	limited := false
	for i := 0; i < maxArgs; i++ {
		start := i * slot
		if start >= len(b) {
			break
		}
		end := min(start+slot, len(b))
		arg := b[start:end]
		if n := bytes.IndexByte(arg, 0); n >= 0 {
			arg = arg[:n]
		}
		if len(arg) == 0 {
			break
		}
		parts = append(parts, string(arg))
		limited = limited || len(arg) >= slot-1 || end-start < slot
	}
	return parts, limited || len(parts) == maxArgs
}

func joinArgs(b []byte) string {
	argv, _ := capturedArgs(b)
	return strings.Join(argv, " ")
}

// Recovery is available only on an enrolled cgroup. Reject any discrepancy
// with an observed slot, including an interpreter rewriting a script argv.
func installedArgs(slots, wire []byte) ([]string, bool) {
	if len(slots) != 256 || len(wire) == 0 || len(wire) > 256 || wire[len(wire)-1] != 0 {
		return nil, false
	}
	var out []string
	var truncated bool
	for i := 0; i < 8; i++ {
		slot, _, _ := bytes.Cut(slots[i*32:(i+1)*32], []byte{0})
		if len(wire) == 0 {
			if len(slot) > 0 {
				return nil, false
			}
			continue
		}
		arg, rest, _ := bytes.Cut(wire, []byte{0})
		wire = rest
		prefix := arg[:min(31, len(arg))]
		if len(arg) == 0 || !utf8.Valid(arg) || !utf8.Valid(prefix) || len(slot) > 0 && !bytes.Equal(slot, prefix) {
			return nil, false
		}
		out = append(out, string(prefix))
		truncated = truncated || len(arg) >= 31
	}
	if len(wire) > 0 {
		return nil, false
	}
	return out, truncated
}
