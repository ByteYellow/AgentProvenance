package sensor

import (
	_ "embed"
	"fmt"
	"strings"
	"testing"
)

//go:embed exec.c
var openProbe string

func TestProtectedReadPrefilterCoversUserSpaceMarkers(t *testing.T) {
	_, matcher, ok := strings.Cut(openProbe, "int protected_read(")
	if !ok {
		t.Fatal("missing kernel sensitive read filter")
	}
	matcher, _, _ = strings.Cut(matcher, "#undef TRIPLE")
	for _, mark := range sensitiveReadMarkers {
		if len(mark) < 3 || !strings.Contains(matcher, fmt.Sprintf("case TRIPLE('%c','%c','%c'):", mark[0], mark[1], mark[2])) {
			t.Errorf("kernel early return may drop protected path %q", mark)
		}
	}
}

func TestOpenFastPathRequiresNoGenericConsumer(t *testing.T) {
	for _, profile := range []string{"", WorkspaceBalanced, "legacy", WorkspaceSplit, WorkspaceCompact, WorkspaceAggregate} {
		for flags := 0; flags < 8; flags++ {
			o := Options{WorkspaceReads: WorkspaceReadOptions{Profile: profile},
				AutoTLS: flags&1 != 0, AppArmorState: flags&2 != 0, SeccompState: flags&4 != 0}
			if profile == "" || profile == WorkspaceBalanced {
				want := uint32(3)
				if flags&6 != 0 {
					want = 4
				}
				if o.splitReadMode() != want {
					t.Errorf("default mode %d, want %d", o.splitReadMode(), want)
				}
				continue
			}
			if (o.splitReadMode() == 2) != (profile != "legacy" && flags == 0) || (o.splitReadMode() == 0) != (profile == "legacy") {
				t.Errorf("unexpected read mode %d for %q flags %d", o.splitReadMode(), profile, flags)
			}
		}
	}
}
