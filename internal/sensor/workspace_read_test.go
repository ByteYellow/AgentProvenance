package sensor

import (
	"flag"
	"io"
	"testing"
)

func TestWorkspaceReadWorkloadMountOption(t *testing.T) {
	for _, tc := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"--workspace-read-root-pid", "42", "--workspace-read-run", "test-run", "--workspace-read-cgroup", "/sys/fs/cgroup/task", "--workspace-read-root", "/work"}, true},
		{[]string{"--workspace-read-root-pid", "42"}, false},
		{[]string{"--workspace-read-root-pid", "0", "--workspace-read-run", "test-run", "--workspace-read-cgroup", "/sys/fs/cgroup/task", "--workspace-read-root", "/work"}, false},
		{[]string{"--workspace-read-root-pid", "-1", "--workspace-read-run", "test-run", "--workspace-read-cgroup", "/sys/fs/cgroup/task", "--workspace-read-root", "/work"}, false},
	} {
		var opts WorkspaceReadOptions
		flags := flag.NewFlagSet("capture", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		opts.RegisterFlags(flags)
		err := flags.Parse(tc.args)
		if ok := err == nil && opts.Validate() == nil; ok != tc.ok {
			t.Errorf("args %v: valid=%v, want %v (parse: %v)", tc.args, ok, tc.ok, err)
		}
	}
}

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
