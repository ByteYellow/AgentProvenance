package sensor

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/byteyellow/agentprovenance/internal/execproof"
)

// EVENT_EXEC daddr in exec.c. Zero argc, missing entry and unknown states
// carry no usable slots. An empty argument preserves only the visible prefix.
const (
	argvReadFault = 1
	argvEmptyArg  = 2
	argvNoEntry   = 4
)

func addExecArgs(ev map[string]any, args *[512]byte, entry uint32, installedBytes uint16) {
	state, argc := entry&0xff, int(entry>>8)
	if state != 0 {
		ev["argv_entry_incomplete"] = true
		// A missing entry leaves only the kernel image, not a truncated vector.
		if state == argvNoEntry {
			return
		}
		ev["argv_truncated"] = true
		if state != argvReadFault && state != argvEmptyArg {
			return
		}
	}
	slots := args[:]
	n := int(installedBytes)
	if n != 0 {
		slots = slots[:len(slots)/2]
	}
	argv, limited := capturedArgs(slots)
	limited = limited || state != 0
	var digest string
	if state != argvEmptyArg && n > 0 && n <= len(slots) {
		wire := args[len(slots) : len(slots)+n]
		instance, _ := ev["process_instance_id"].(string)
		file, _ := ev["path"].(string)
		if state == 0 {
			digest = execproof.Commit(instance, argv, wire)
			if digest == "" {
				digest = execproof.CommitScript(instance, file, argv, wire, false)
			}
		} else if len(bytes.Trim(slots[len(argv)*32:], "\x00")) == 0 {
			if installed, cut := installedArgs(slots, wire); len(installed) > 0 {
				// A direct #! expansion adds exactly one operand. Keep
				// the installed display; never manufacture the lost argv[0].
				if len(argv) == 0 && argc > 0 && len(installed) == argc+1 {
					digest = execproof.CommitInstalledScript(instance, file, installed, wire)
				} else if cut {
					digest = execproof.Commit(instance, installed, wire)
				}
				argv, limited = installed, cut
				ev["exec_arguments_source"] = "installed_vector"
			} else {
				digest = execproof.CommitScript(instance, file, argv, wire, true)
			}
		}
	}
	if len(argv) == 0 {
		return
	}
	ev["command"] = strings.Join(argv, " ")
	ev["argv"] = argv
	ev["argv_truncated"] = limited || digest != ""
	if digest != "" {
		ev["argv_commitment"] = digest
	}
}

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
