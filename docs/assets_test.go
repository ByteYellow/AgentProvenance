package docs

import (
	"strings"
	"testing"
)

func TestReleaseAndAttributionGuidesAreEmbedded(t *testing.T) {
	want := map[string]string{
		"release-notes":         "docs/releases/v1.1.0.md",
		"release-v1.0.0":        "docs/releases/v1.0.0.md",
		"execution-attribution": "docs/execution-attribution.md",
		"harness-attribution":   "docs/harness-attribution.md",
	}
	for _, guide := range Pages() {
		if path, ok := want[guide.ID]; ok {
			if guide.Path != path {
				t.Fatalf("%s points to %s, want %s", guide.ID, guide.Path, path)
			}
			for _, chinese := range []bool{false, true} {
				path := strings.TrimPrefix(guide.Source(chinese), "docs/")
				if body, err := Files.ReadFile(path); err != nil || len(body) == 0 {
					t.Fatalf("missing embedded guide %s: %v", path, err)
				}
			}
			delete(want, guide.ID)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing guide entries: %v", want)
	}
}
