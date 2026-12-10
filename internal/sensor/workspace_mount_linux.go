//go:build linux && (amd64 || arm64)

package sensor

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Pin the directory as mounted by a live member of the registered cgroup.
// A bind mount and its host source share an inode but are different scopes.
func pinWorkloadWorkspace(pid int, name string, cg *os.File) (*os.File, unix.Statx_t, error) {
	var zero unix.Statx_t
	self, err := os.Readlink("/proc/self")
	if err != nil || self != strconv.Itoa(os.Getpid()) {
		return nil, zero, errors.New("workspace mount selection requires procfs for the sensor PID namespace")
	}
	proc, err := unix.Open("/proc/"+strconv.Itoa(pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, zero, fmt.Errorf("open workspace mount process: %w", err)
	}
	defer unix.Close(proc)
	var fs unix.Statfs_t
	if err = unix.Fstatfs(proc, &fs); err != nil || fs.Type != unix.PROC_SUPER_MAGIC {
		return nil, zero, errors.New("workspace mount process is not on procfs")
	}
	if err = requireWorkspaceMember(cg, pid); err != nil {
		return nil, zero, err
	}
	// Only this kernel-provided procfs link is followed. Resolve the operator's
	// path below the pinned process root without following links inside it.
	root, err := unix.Openat(proc, "root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, zero, fmt.Errorf("open workspace process root: %w", err)
	}
	defer unix.Close(root)
	dir, stat, err := openWorkloadSubdir(root, name)
	if err != nil {
		return nil, zero, err
	}
	if err = requireWorkspaceMember(cg, pid); err == nil {
		// proc is an open handle to the original process, even across PID reuse.
		var now, pinned unix.Statx_t
		const want = unix.STATX_INO | unix.STATX_MNT_ID
		if unix.Statx(proc, "root", 0, want, &now) != nil || unix.Statx(root, "", unix.AT_EMPTY_PATH, want, &pinned) != nil ||
			now.Mask&want != want || pinned.Mask&want != want || now.Ino != pinned.Ino || now.Mnt_id != pinned.Mnt_id {
			err = errors.New("workspace mount process exited or changed its root during enrollment")
		}
	}
	if err != nil {
		dir.Close()
		return nil, zero, err
	}
	return dir, stat, nil
}

func openWorkloadSubdir(root int, name string) (*os.File, unix.Statx_t, error) {
	var zero unix.Statx_t
	if !workspaceAbs(name) {
		return nil, zero, errors.New("expected a clean absolute workspace directory below the process root")
	}
	fd, err := unix.Openat2(root, strings.TrimPrefix(name, "/"), &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, zero, fmt.Errorf("pin workspace in workload mount: %w", err)
	}
	dir, stat, err := inspectWorkspaceDir(fd, name)
	if err != nil {
		return nil, zero, err
	}
	var base unix.Statx_t
	if unix.Statx(root, "", unix.AT_EMPTY_PATH, unix.STATX_INO, &base) != nil || base.Mask&unix.STATX_INO == 0 ||
		(stat.Ino == base.Ino && stat.Dev_major == base.Dev_major && stat.Dev_minor == base.Dev_minor) {
		dir.Close()
		return nil, zero, errors.New("workspace capture cannot select the workload root filesystem")
	}
	return dir, stat, nil
}

func requireWorkspaceMember(cg *os.File, pid int) error {
	fd, err := unix.Openat(int(cg.Fd()), "cgroup.procs", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("verify workspace mount cgroup membership: %w", err)
	}
	f := os.NewFile(uintptr(fd), "cgroup.procs")
	defer f.Close()
	want := strconv.Itoa(pid)
	s := bufio.NewScanner(f)
	for s.Scan() {
		if s.Text() == want {
			return nil
		}
	}
	if err := s.Err(); err != nil {
		return fmt.Errorf("read workspace mount cgroup membership: %w", err)
	}
	return errors.New("workspace mount PID is not a member of the registered cgroup")
}
