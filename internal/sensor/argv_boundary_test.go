package sensor

import (
	"slices"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/execproof"
)

func execArgEvent(state uint32, entry []string, wire string) map[string]any {
	var buf [512]byte
	for i, arg := range entry {
		copy(buf[i*32:i*32+31], arg)
	}
	copy(buf[256:], wire)
	ev := map[string]any{"process_instance_id": "boot:7:500"}
	addExecArgs(ev, &buf, state, uint16(len(wire)))
	return ev
}

func TestExecArgvBoundary(t *testing.T) {
	const client = "/bin/claude"
	long := strings.Repeat("a", 31)
	prefix := []string{client, "--print"}
	// Exercise the event wire values even with contradictory or stale data.
	for _, tc := range []struct {
		name  string
		state uint32
		entry []string
		wire  string
		want  []string
	}{
		{"empty middle", 2, []string{client, "--print", "", "CANARY"}, client + "\x00--print\x00fake\x00CANARY\x00", prefix},
		{"empty last", 2, []string{client, "--print", ""}, "", prefix},
		{"empty after long slot", 2, []string{client, long, ""}, client + "\x00" + long + "tail\x00", []string{client, long}},
		{"empty first", 2, []string{"", "CANARY"}, "", nil},
		{"zero argc", 3, nil, "CANARY\x00", nil},
		{"unknown state", 99, []string{"CANARY"}, "", nil},
		{"fault without recovery", 1, prefix, "", prefix},
		{"empty in installed vector", 1, prefix, client + "\x00--print\x00\x00CANARY\x00", prefix},
		{"conflicting prefix", 1, prefix, client + "\x00--other\x00CANARY\x00", prefix},
		{"fault with later slot", 1, []string{client, "--print", "", "CANARY"}, client + "\x00--print\x00fake\x00CANARY\x00", prefix},
		{"failed recovery cannot sign prefix", 1, []string{client, long, "", "CANARY"}, client + "\x00" + long + "tail\x00", []string{client, long}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := execArgEvent(tc.state, tc.entry, tc.wire)
			got, hasArgs := ev["argv"].([]string)
			command, hasCommand := ev["command"].(string)
			if !slices.Equal(got, tc.want) || command != strings.Join(tc.want, " ") ||
				hasArgs != (len(tc.want) != 0) || hasCommand != hasArgs ||
				ev["argv_entry_incomplete"] != true || ev["argv_truncated"] != true ||
				ev["exec_arguments_source"] != nil || ev["argv_commitment"] != nil {
				t.Fatalf("expected only incomplete prefix %q, got %v", tc.want, ev)
			}
		})
	}
}

func TestExecArgvMissingEntry(t *testing.T) {
	// Preserve image-only evidence without inventing a truncated vector.
	ev := execArgEvent(4, []string{"CANARY"}, "CANARY\x00")
	if ev["argv_entry_incomplete"] != true || ev["argv_truncated"] != nil ||
		ev["argv"] != nil || ev["command"] != nil || ev["exec_arguments_source"] != nil || ev["argv_commitment"] != nil {
		t.Fatalf("missing entry exposed argument evidence: %v", ev)
	}
}

func TestExecArgvRecovery(t *testing.T) {
	short := []string{"sh", "-c", "echo ok"}
	long := []string{"sh", "-c", strings.Repeat("x", 32)}
	for _, tc := range []struct {
		name  string
		state uint32
		entry []string
		full  []string
	}{
		{"normal", 0, short, short},
		{"first pointer fault", 1, nil, short},
		{"later string fault", 1, short[:2], short},
		{"recovered long argument", 1, long[:2], long},
		{"normal long argument", 0, long, long},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := ""
			cut := len(tc.full[2]) >= 31
			if tc.state == 1 || cut {
				wire = strings.Join(tc.full, "\x00") + "\x00"
			}
			ev := execArgEvent(tc.state, tc.entry, wire)
			got, _ := ev["argv"].([]string)
			want := slices.Clone(tc.full)
			if cut {
				want[2] = want[2][:31]
			}
			if !slices.Equal(got, want) || ev["command"] != strings.Join(want, " ") || ev["argv_truncated"] != cut ||
				(ev["argv_entry_incomplete"] == true) != (tc.state == 1) ||
				(ev["exec_arguments_source"] == "installed_vector") != (tc.state == 1) {
				t.Fatalf("unexpected argument evidence: %v", ev)
			}
			digest, _ := ev["argv_commitment"].(string)
			if cut && !execproof.Matches("boot:7:500", got, tc.full, digest) || !cut && digest != "" {
				t.Fatalf("unexpected commitment: %q", digest)
			}
		})
	}
}
