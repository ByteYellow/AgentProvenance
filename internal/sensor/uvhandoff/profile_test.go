package uvhandoff

import "testing"

func TestDispatchIndex(t *testing.T) {
	for _, bad := range [][]Dispatch{{{0, "a"}}, {{^uint32(0), "a"}}, {{1, "a"}, {1, "b"}}, {{1, "a"}, {2, "a"}}, {{1, ""}}, {{1, "a\nb"}}} {
		if _, err := dispatchIndex(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	d := []Dispatch{{1, "call-a"}}
	index, err := dispatchIndex(d)
	d[0].ToolCallID = "replaced"
	if err != nil || index[1] != "call-a" || index[2] != "" {
		t.Fatal(index, err)
	}
}

func TestImageGate(t *testing.T) {
	for _, tc := range []struct {
		digest, version string
		take            uint64
	}{
		{"ebaf02f4cae1bc12b64920702fb2eb6691d96345438f4732505d6c0105c52580", "24.23.0", 21824420},
		{"7e422ec3e5f0aa49f40ad56762e6f0595f994440364f53847431b5e78fffcf8d", "26.8.1", 22499640},
		{"af8a513b7d886f8d673095537b603f7c0ab5084090daeaf5c554e95a0f6c211e", "26.14.0", 25652144},
	} {
		p, ok := profiles[tc.digest]
		if !ok || p.version != tc.version || p.take != tc.take || p.done != tc.take+4 || p.queueOffset != 88 {
			t.Fatalf("invalid profile for %s: %+v", tc.version, p)
		}
	}
	for _, unknown := range []string{"", "v26.14.0 uv/1.52.1", "af8a513b"} {
		if _, ok := profiles[unknown]; ok {
			t.Fatalf("accepted %q", unknown)
		}
	}
}
