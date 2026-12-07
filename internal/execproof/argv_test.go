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
