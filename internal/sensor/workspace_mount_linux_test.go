//go:build linux && (amd64 || arm64)

package sensor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkloadSubdirPinnedWithoutLinks(t *testing.T) {
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "work"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp", filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, stat, err := openWorkloadSubdir(int(root.Fd()), "/work")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(filepath.Join(base, "work"), filepath.Join(base, "saved")); err != nil {
		t.Fatal(err)
	}
	actual, err := os.Stat(filepath.Join(base, "saved"))
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := f.Stat()
	if err != nil || stat.Mnt_id == 0 || !os.SameFile(actual, pinned) {
		t.Fatalf("wrong pinned directory: %v, %v", stat, err)
	}
	for _, name := range []string{"/", "/alias", "/alias/sub", "/../work", "saved"} {
		if f, _, err := openWorkloadSubdir(int(root.Fd()), name); err == nil {
			f.Close()
			t.Errorf("accepted unverified workload root %q", name)
		}
	}
}

func TestWorkspaceMemberRequiresWholePID(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte("12\n120\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cg, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer cg.Close()
	if err := requireWorkspaceMember(cg, 12); err != nil {
		t.Fatal(err)
	}
	if requireWorkspaceMember(cg, 2) == nil {
		t.Fatal("accepted unrelated PID")
	}
}
