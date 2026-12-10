package sensor

import (
	"flag"
	"io"
	"testing"
)

func TestWorkspaceMissingLookupIsOptionalOnlyWhenDefaulted(t *testing.T) {
	scope := WorkspaceReadOptions{Root: "/work", Cgroup: "/sys/fs/cgroup/job", RunID: "test"}
	d := scope.WithDefaults().WithDefaults()
	if d.MissingMaxBytes == 0 || !d.implicitMissing {
		t.Fatal("automatic missing lookup must tolerate a kernel without the optional hook")
	}
	scope.MissingMaxBytes = d.MissingMaxBytes
	if scope.WithDefaults().implicitMissing {
		t.Fatal("explicit request must fail if the hook cannot be attached")
	}
	if (WorkspaceReadOptions{Profile: WorkspaceBalanced}).WithDefaults().enabled() {
		t.Fatal("a profile must not enroll an empty scope")
	}
}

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

func TestWorkspaceBudgetSpreadFlag(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{"0", true}, {"2m", true}, {"1s", true}, {"24h", true},
		{"999ms", false}, {"1000.1ms", false}, {"25h", false}, {"-1s", false},
	} {
		var w WorkspaceReadOptions
		f := flag.NewFlagSet("capture", flag.ContinueOnError)
		f.SetOutput(io.Discard)
		w.RegisterFlags(f)
		err := f.Parse([]string{"--workspace-read-run", "a", "--workspace-read-root", "/work", "--workspace-read-cgroup", "/cg/a", "--workspace-read-spread-over", tc.value})
		if ok := err == nil && w.Validate() == nil; ok != tc.valid {
			t.Errorf("spread %q: valid=%v, want %v", tc.value, ok, tc.valid)
		}
	}
}

func TestWorkspaceAllowance(t *testing.T) {
	for _, tc := range []struct{ cap, elapsedMS, horizonMS, want uint64 }{
		{16, 0, 0, 16}, {16, 0, 1000, 4}, {16, 500, 1000, 10}, {16, 1000, 1000, 16},
		{16, 2001, 1000, 16}, {1, 0, 1000, 1}, {3, 0, 1000, 1}, {256 << 20, 43200000, 86400000, 160 << 20},
	} {
		if got := workspaceAllowance(tc.cap, tc.elapsedMS, tc.horizonMS); got != tc.want {
			t.Errorf("%+v: got %d", tc, got)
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
		func(w *WorkspaceReadOptions) { w.MissingMaxBytes = -1 }, func(w *WorkspaceReadOptions) { w.MissingMaxBytes = (16 << 20) + 1 },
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
