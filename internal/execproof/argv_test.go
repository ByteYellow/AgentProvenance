package execproof

import (
	"strings"
	"testing"
)

func TestCommitRequiresAnExactProjection(t *testing.T) {
	pre := strings.Repeat("a", 31)
	observed := []string{"python", pre, "file with space"}
	full := []string{"python", pre + "bc", "file with space"}
	wire := strings.Join(full, "\x00") + "\x00"
	digest := Commit("boot:1:500", observed, []byte(wire))
	if !Valid(digest) || !Matches("boot:1:500", observed, full, digest) {
		t.Fatal("valid vector rejected")
	}
	for _, other := range []string{
		wire[:len(wire)-1], wire + "more\x00", strings.Replace(wire, "with space", "with\x00space", 1),
		strings.Replace(wire, "python", "python3", 1), strings.Replace(wire, "bc", "\xff", 1),
		strings.Replace(wire, "bc", strings.Repeat("b", 260), 1),
	} {
		if Commit("boot:1:500", observed, []byte(other)) != "" {
			t.Fatal("bad projection accepted")
		}
	}
	if Matches("boot:1:500", observed, []string{"python", pre + "bd", "file with space"}, digest) ||
		Matches("boot:1:500", observed, []string{"python", pre + "bc", "file\x00with space"}, digest) ||
		Matches("boot:1:501", observed, full, digest) || Matches("", nil, nil, "") {
		t.Fatal("borrowed digest")
	}
}

func TestScriptOperandBindsOnlyUnchangedArguments(t *testing.T) {
	pre := strings.Repeat("k", 31)
	const instance, file = "boot:7:100", "/bin/task"
	full := []string{"task", "-k", pre + "x"}
	wire := []byte("/bin/interpreter\x00/bin/task\x00-k\x00" + pre + "x\x00")
	for _, partial := range []bool{true, false} {
		seen := []string{"task", "-k", pre}
		if partial {
			seen = seen[:1]
		}
		digest := CommitScript(instance, file, seen, wire, partial)
		if !Valid(digest) || !IsScript(digest) || IsPartialScript(digest) != partial ||
			!MatchesScript(instance, file, seen, full, digest) || Matches(instance, seen, full, digest) {
			t.Fatalf("wrong script proof: %s", digest)
		}
		if MatchesScript(instance, "/tmp/task", seen, full, digest) ||
			MatchesScript("boot:7:101", file, seen, full, digest) ||
			MatchesScript(instance, file, seen, []string{"task", "-k", pre + "y"}, digest) {
			t.Fatal("borrowed proof")
		}
		if partial && CommitScript(instance, file, seen, []byte("/bin/tool\x00/bin/task\x00/bin/task\x00x\x00"), true) != "" {
			t.Fatal("ambiguous interpreter option accepted as original operand")
		}
		for _, src := range []string{
			"/bin/task\x00/bin/task\x00-k\x00" + pre + "x\x00",
			"relative\x00/bin/task\x00-k\x00" + pre + "x\x00",
			"/bin/python\x00-S\x00/bin/task\x00-k\x00" + pre + "x\x00",
			"/bin/python\x00/bin/task\x00\x00",
			string(wire) + "tail",
			string(wire) + strings.Repeat("a\x00", 6),
			string(wire) + strings.Repeat("z", 256) + "\x00",
		} {
			if CommitScript(instance, file, seen, []byte(src), partial) != "" {
				t.Fatal("unexpected projection")
			}
		}
	}
}
