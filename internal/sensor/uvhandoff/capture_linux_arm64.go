package uvhandoff

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed bpf/worker_arm64_bpfel.o
var object []byte

const markerDigest = "e01bff5b82fc6785a15323cb284e16ce783ec98740071f669461502d8b6c812d"

type capture struct {
	batch    Batch
	coll     *ebpf.Collection
	links    []link.Link
	pins     []*os.File
	life     *os.File
	dispatch map[uint32]string
}

func ticks(dir string) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0, err
	}
	// comm may itself contain a closing parenthesis.
	i := strings.LastIndex(string(b), ") ")
	if i < 0 {
		return 0, errors.New("invalid proc stat")
	}
	f := strings.Fields(string(b[i+2:]))
	if len(f) < 20 {
		return 0, errors.New("invalid proc stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

func fdpath(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }

func hashFile(f *os.File, limit int64) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > limit {
		return "", ErrUnsupported
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, st.Size()+1)); err != nil || n != st.Size() {
		return "", errors.New("image read incomplete")
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (c *capture) alive() bool {
	p := []unix.PollFd{{Fd: int32(c.life.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(p, 0)
	return err == nil && n == 0
}

// Start requires the trusted controller's process-generation receipt. Call
// before releasing its start barrier. There is no PID-only or global fallback.
func Start(s Scope) (_ Capture, err error) {
	if s.RunID == "" || len(s.RunID) > 128 || s.PID <= 0 || s.PID > 1<<31-1 || s.StartTicks == 0 ||
		!filepath.IsAbs(s.Workspace) || filepath.Clean(s.Workspace) != s.Workspace || s.Workspace == "/" ||
		s.File == "" || s.File == "." || s.File == ".." || filepath.Base(s.File) != s.File || !filepath.IsAbs(s.Marker) {
		return nil, errors.New("explicit run, process generation, workspace, direct file and marker required")
	}
	c := new(capture)
	c.dispatch, err = dispatchIndex(s.Dispatches)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			c.Close()
			if !errors.Is(err, ErrUnsupported) {
				err = fmt.Errorf("%w: %w", ErrUnavailable, err)
			}
		}
	}()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return nil, err
	}
	if s.BootID == "" || s.BootID != strings.TrimSpace(string(boot)) {
		return nil, errors.New("authorized boot generation changed")
	}
	fd, err := unix.PidfdOpen(s.PID, 0)
	if err != nil {
		return nil, err
	}
	c.life = os.NewFile(uintptr(fd), "pidfd")
	c.pins = append(c.pins, c.life)
	proc, err := os.Open(fmt.Sprintf("/proc/%d", s.PID))
	if err != nil {
		return nil, err
	}
	defer proc.Close()
	if !c.alive() {
		return nil, errors.New("authorized process exited")
	}
	t, err := ticks(fdpath(proc))
	if err != nil || t != s.StartTicks {
		return nil, errors.New("authorized process generation changed")
	}
	image, err := os.Open(filepath.Join(fdpath(proc), "exe"))
	if err != nil {
		return nil, err
	}
	c.pins = append(c.pins, image)
	digest, err := hashFile(image, 180<<20)
	if err != nil {
		return nil, err
	}
	prof, ok := profiles[digest]
	if !ok {
		return nil, fmt.Errorf("%w: ELF sha256 %s", ErrUnsupported, digest)
	}
	markerFD, err := unix.Open(s.Marker, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	marker := os.NewFile(uintptr(markerFD), "marker")
	c.pins = append(c.pins, marker)
	md, err := hashFile(marker, 1<<20)
	if err != nil || md != markerDigest {
		return nil, fmt.Errorf("%w: marker image", ErrUnsupported)
	}
	root, err := unix.Openat2(unix.AT_FDCWD, s.Workspace, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, err
	}
	c.pins = append(c.pins, os.NewFile(uintptr(root), "workspace"))
	file, err := unix.Openat2(root, s.File, &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV})
	if err != nil {
		return nil, err
	}
	c.pins = append(c.pins, os.NewFile(uintptr(file), "enrolled file"))
	var fs unix.Statfs_t
	if err = unix.Fstatfs(file, &fs); err != nil {
		return nil, err
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		return nil, fmt.Errorf("%w: workspace filesystem", ErrUnsupported)
	}
	var a, b, img unix.Statx_t
	for _, item := range []struct {
		fd int
		st *unix.Statx_t
	}{{root, &a}, {file, &b}, {int(image.Fd()), &img}} {
		if err = unix.Statx(item.fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, item.st); err != nil {
			return nil, err
		}
	}
	if a.Mask&b.Mask&unix.STATX_MNT_ID == 0 || a.Mnt_id == 0 || a.Mnt_id != b.Mnt_id || a.Mnt_id > 1<<31-1 ||
		b.Mode&unix.S_IFMT != unix.S_IFREG || a.Ino == 0 || b.Ino == 0 {
		return nil, errors.New("file scope unresolved")
	}
	c.batch = Batch{RunID: s.RunID, BootID: s.BootID, PID: s.PID, StartTicks: t, MountID: b.Mnt_id, WorkspaceInode: a.Ino, FileInode: b.Ino,
		ImageSHA256: digest, NodeVersion: prof.version, File: s.File}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		return nil, err
	}
	for k, v := range map[string]any{"pid": uint32(s.PID), "start_ticks": t, "root_ino": a.Ino, "file_ino": b.Ino,
		"mount_id": uint32(b.Mnt_id), "image_ino": img.Ino, "image_dev": uint32(img.Dev_major<<20 | img.Dev_minor), "work_offset": prof.queueOffset} {
		if err = spec.Variables[k].Set(v); err != nil {
			return nil, err
		}
	}
	c.coll, err = ebpf.NewCollection(spec)
	if err != nil {
		return nil, err
	}
	progs := c.coll.Programs
	node, err := link.OpenExecutable(fdpath(image))
	if err != nil {
		return nil, err
	}
	addon, err := link.OpenExecutable(fdpath(marker))
	if err != nil {
		return nil, err
	}
	for _, p := range []struct {
		n   string
		ex  *link.Executable
		off uint64
	}{
		{"take", node, prof.take}, {"done", node, prof.done}, {"put", node, prof.put}, {"queued", node, prof.queue},
	} {
		l, e := p.ex.UprobeMulti(nil, progs[p.n], &link.UprobeMultiOptions{PID: uint32(s.PID), Addresses: []uint64{p.off}})
		if e != nil {
			return nil, fmt.Errorf("attach %s: %w", p.n, e)
		}
		c.links = append(c.links, l)
	}
	for _, tp := range []struct{ group, name, probe string }{{"syscalls", "sys_enter_openat", "opening"}, {"syscalls", "sys_exit_openat", "result"}, {"sched", "sched_process_exec", "replaced"}} {
		l, e := link.Tracepoint(tp.group, tp.name, progs[tp.probe], nil)
		if e != nil {
			return nil, e
		}
		c.links = append(c.links, l)
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: progs["install"]})
	if err != nil {
		return nil, err
	}
	c.links = append(c.links, l)
	l, err = addon.UprobeMulti(nil, progs["mark"], &link.UprobeMultiOptions{PID: uint32(s.PID), Addresses: []uint64{2144}})
	if err != nil {
		return nil, err
	}
	c.links = append(c.links, l)
	if !c.alive() {
		return nil, errors.New("target exited during attachment")
	}
	return c, nil
}

func (c *capture) Close() {
	for i := len(c.links) - 1; i >= 0; i-- {
		c.links[i].Close()
	}
	c.links = nil
	if c.coll != nil {
		c.coll.Close()
		c.coll = nil
	}
	for _, f := range c.pins {
		f.Close()
	}
	c.pins = nil
}

func (c *capture) Finish() (Batch, error) {
	defer c.Close()
	if c.coll == nil || !c.alive() {
		return Batch{}, ErrIncomplete
	}
	var s struct{ Birth, MM, Phase, Bad, Submits, Queued, Takes, Returns, Count, Reused uint64 }
	if err := c.coll.Maps["state"].Lookup(uint32(0), &s); err != nil {
		return Batch{}, err
	}
	if s.Phase != 2 || s.Bad != 0 || s.Count > 1024 || s.Submits != s.Takes || s.Takes != s.Returns {
		return Batch{}, fmt.Errorf("%w: phase=%d loss=%d submit/take/return=%d/%d/%d rows=%d", ErrIncomplete, s.Phase, s.Bad, s.Submits, s.Takes, s.Returns, s.Count)
	}
	for _, name := range []string{"marks", "pending", "workers", "opens"} {
		// NextKeyBytes returns a nil slice at end, including for an empty map.
		key, err := c.coll.Maps[name].NextKeyBytes(nil)
		if err != nil {
			return Batch{}, err
		}
		if key != nil {
			return Batch{}, fmt.Errorf("%w: leftover %s", ErrIncomplete, name)
		}
	}
	b := c.batch
	b.Submissions, b.QueueBridge, b.Takes, b.Returns = s.Submits, s.Queued, s.Takes, s.Returns
	b.AddressReuses = s.Reused
	b.ProcessBirthNS = s.Birth
	for i := uint32(0); uint64(i) < s.Count; i++ {
		var r struct {
			Start, Gen, ThreadBirth uint64
			TID, Token              uint32
			FD                      int32
			InWorker                uint32
			Flags, Pad              uint32
		}
		if err := c.coll.Maps["rows"].Lookup(i, &r); err != nil {
			return Batch{}, err
		}
		b.Rows = append(b.Rows, Row{ThreadID: r.TID, ThreadBirthNS: r.ThreadBirth, InWorker: r.InWorker == 1, OpenStartNS: r.Start, Generation: r.Gen, FD: r.FD, Flags: r.Flags, Token: r.Token, ToolCallID: c.dispatch[r.Token]})
	}
	return b, nil
}
