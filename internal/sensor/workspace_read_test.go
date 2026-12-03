package sensor

import "testing"

func TestWorkspaceReadScopeAndLimits(t *testing.T) {
	var off WorkspaceReadOptions
	if off.enabled() || off.Validate() != nil {
		t.Fatal("workspace scope should be opt-in")
	}
	base := WorkspaceReadOptions{RunID: "run-42", Cgroup: "/sys/fs/cgroup/job", Root: "/work", Exclude: []string{"private"}}
	if base.Validate() != nil || !base.excluded("private/data") || base.excluded("private-other/data") {
		t.Fatal("wrong scope or exclusion")
	}
	for _, change := range []func(*WorkspaceReadOptions){
		func(w *WorkspaceReadOptions) { w.RunID = "" }, func(w *WorkspaceReadOptions) { w.Cgroup = "relative" },
		func(w *WorkspaceReadOptions) { w.Root = "/" }, func(w *WorkspaceReadOptions) { w.Root = "/work/../tmp" },
		func(w *WorkspaceReadOptions) { w.DisplayRoot = "/work\nunsafe" }, func(w *WorkspaceReadOptions) { w.Exclude = []string{"../private"} },
		func(w *WorkspaceReadOptions) { w.MaxBytes = 257 << 20 }, func(w *WorkspaceReadOptions) { w.MaxEvents = -1 },
	} {
		w := base
		change(&w)
		if w.Validate() == nil {
			t.Fatalf("accepted %+v", w)
		}
	}
}

func TestWorkspaceKernelComponents(t *testing.T) {
	for _, v := range []struct {
		buf         string
		used, depth int
		want        string
		ok          bool
	}{
		{"file\x00src\x00", 9, 2, "src/file", true}, {"", 0, 0, ".", true}, {"../\x00", 4, 1, "", false},
		{"..\x00", 3, 1, "", false}, {"x\x00", 1, 1, "", false}, {"x\x00", 2, 2, "", false}, {"x\x00", 15, 1, "", false},
	} {
		got, ok := workspaceParts([]byte(v.buf), v.used, v.depth)
		if ok != v.ok || got != v.want {
			t.Fatalf("%#v -> %q %v", v, got, ok)
		}
	}
}
