package sensor

import (
	"reflect"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/execproof"
)

func TestCapturedArgsReportsLimits(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		limited bool
	}{
		{"empty", nil, false},
		{"complete", []string{"python3", "task.py", "--check"}, false},
		{"argument_boundary", []string{"python3", strings.Repeat("a", 31)}, true},
		{"argument_count", strings.Fields(strings.Repeat("a ", 16)), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, 16*32)
			for i, arg := range tc.args {
				copy(buf[i*32:i*32+31], arg)
			}
			args, limited := capturedArgs(buf)
			if len(args) != len(tc.args) || len(args) > 0 && !reflect.DeepEqual(args, tc.args) || limited != tc.limited {
				t.Fatalf("argv=%v limited=%v", args, limited)
			}
			if got := joinArgs(buf); got != strings.Join(tc.args, " ") {
				t.Fatalf("legacy command changed: %q", got)
			}
		})
	}
}

func TestInstalledArgsAreBoundedAndAgreeWithEntry(t *testing.T) {
	entry := make([]byte, 256)
	copy(entry[32:], "-c")
	first := strings.Repeat("a", 31)
	args, cut := installedArgs(entry, []byte("bash\x00-c\x00"+first+"bbb\x00"))
	if !cut || !reflect.DeepEqual(args, []string{"bash", "-c", first}) {
		t.Fatalf("unexpected display projection %q %v", args, cut)
	}
	for _, wire := range []string{"bash\x00-c", "bash\x00", "bash\x00-l\x00", "bash\x00-c\x00\x00", "bash\x00-c\x00" + strings.Repeat("x\x00", 7), "bash\x00-c\x00" + strings.Repeat("a", 255) + "\x00", "bash\x00-c\x00" + strings.Repeat("a", 30) + "\xc3\xab\x00"} {
		if a, _ := installedArgs(entry, []byte(wire)); a != nil {
			t.Fatal("unverifiable argv projection")
		}
	}
	if (WorkspaceReadOptions{ArgvCommitment: true}).Validate() == nil {
		t.Fatal("scope-free kernel argument recovery")
	}
}

func TestScriptWithColdNameRequiresOriginalCount(t *testing.T) {
	const file = "/workspace/venv/bin/pytest"
	const instance = "b:8:42"
	const interpreter = "/workspace/long-virtual-environment/bin/python3"
	word := strings.Repeat("a", 36)
	var buf [512]byte
	n := copy(buf[256:], interpreter+"\x00"+file+"\x00-k\x00"+word+"\x00")
	for _, count := range []uint32{0, 2, 3, 4} {
		ev := map[string]any{"process_instance_id": instance, "path": file}
		addExecArgs(ev, &buf, argvReadFault|count<<8, uint16(n))
		sig, _ := ev["argv_commitment"].(string)
		argv, _ := ev["argv"].([]string)
		if execproof.IsScript(sig) != (count == 3) {
			t.Fatalf("count=%d: expected a script only for a one-operand expansion", count)
		}
		if count == 3 && (ev["exec_arguments_source"] != "installed_vector" || len(argv) != 4 || argv[0] != interpreter[:31] ||
			!execproof.MatchesScript(instance, file, argv, []string{"pytest", "-k", word}, sig) ||
			execproof.MatchesScript(instance, file, argv, []string{"pytest", "-k", word + "x"}, sig)) {
			t.Fatal("installed vector must stay visible and bind the full script operands")
		}
	}
}

func TestScriptOperandFaultPreservesVisiblePrefix(t *testing.T) {
	var buf [512]byte
	copy(buf[:], "pytest")
	n := copy(buf[256:], "/bin/python3\x00/bin/pytest\x00-k\x00hello\x00")
	for _, fault := range []uint32{argvReadFault, argvEmptyArg, argvNoEntry, 0} {
		ev := map[string]any{"process_instance_id": "b:8:42", "path": "/bin/pytest"}
		addExecArgs(ev, &buf, fault, uint16(n))
		proof, _ := ev["argv_commitment"].(string)
		if (proof != "") != (fault == argvReadFault) || fault == argvReadFault &&
			(!strings.HasPrefix(proof, "script-operand-partial-v1:") || ev["command"] != "pytest" || ev["argv_entry_incomplete"] != true || ev["argv_truncated"] != true) {
			t.Fatalf("fault %d: %+v", fault, ev)
		}
	}
}

func TestScriptOperandCapture(t *testing.T) {
	prefix := strings.Repeat("p", 31)
	full := "/usr/bin/python3\x00/bin/pytest\x00-k\x00" + prefix + "x\x00"
	for _, tc := range []struct {
		name, wire string
		state      uint32
		want       bool
	}{
		{"direct script", full, 0, true},
		{"read fault", full, argvReadFault, false},
		{"unenrolled", "", 0, false},
		{"different script", strings.Replace(full, "/bin/pytest", "/etc/pytest", 1), 0, false},
		{"optional flags", strings.Replace(full, "/bin/pytest", "-S\x00/bin/pytest", 1), 0, false},
		{"wrong prefix", strings.Replace(full, prefix, "b"+prefix, 1), 0, false},
		{"extra arg", full + "more\x00", 0, false},
		{"partial tail", full[:len(full)-1], 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf [512]byte
			for i, s := range []string{"pytest", "-k", prefix} {
				copy(buf[i*32:], s)
			}
			copy(buf[256:], tc.wire)
			ev := map[string]any{"process_instance_id": "b:10:30", "path": "/bin/pytest"}
			addExecArgs(ev, &buf, tc.state, uint16(len(tc.wire)))
			proof, ok := ev["argv_commitment"].(string)
			if ok != tc.want || ok && !strings.HasPrefix(proof, "script-operand-v1:") ||
				ev["command"] != "pytest -k "+prefix || ev["argv_truncated"] != true || ev["exec_arguments_source"] != nil {
				t.Fatalf("unexpected entry or commitment: %v", ev)
			}
		})
	}
}
