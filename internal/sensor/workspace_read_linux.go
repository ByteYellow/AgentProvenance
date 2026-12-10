//go:build linux && (amd64 || arm64)

package sensor

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed bpf/workspace_open_bpfel.o
var workspaceReadObject []byte

const eventWorkspaceOpen = 19
const ordinaryScanSlots = 4

type workspaceReadCapture struct {
	batchReads                                                       bool
	scans                                                            [ordinaryScanSlots + 1]readScan // last slot is reserved for failed lookups
	pendingScans                                                     int
	scanSequence                                                     uint64
	wireRecords, batches                                             uint64
	openReserve, lookupReserve                                       readReserve
	repeats                                                          map[repeatKey]repeatReceipt
	collapsed, groups, codecErrors, uncompressed                     uint64
	config                                                           WorkspaceReadOptions
	capability                                                       WorkspaceReadCapability
	root                                                             *os.File
	cgroup, generation                                               uint64
	kept, bytes, privacy, eventBudget, byteBudget, malformed         uint64
	spreadStartNS, spreadExcluded                                    uint64
	missingKept, missingBytes, missingEventBudget, missingByteBudget uint64
}

type workspaceKernelScope struct {
	RootMount, RootDentry, Inode, Generation, Pending uint64
	Mount, Pad                                        uint32
	Stats                                             [19]uint64
}

type workspaceRegistration struct {
	Cgroup, Inode, Generation uint64
	Mount, TID, FD, Pad       uint32
}

// One probe set and ordinary ring serve both fixed and executor-owned scopes.
// The mutex orders enroll/retire against decoding; the kernel generation fences
// events that were already queued when a scope was retired.
type workspaceReadManager struct {
	mu         sync.Mutex
	active     map[uint64]*workspaceReadCapture
	emit       func(any)
	generation uint64
	config     WorkspaceReadOptions
	fixed      *workspaceReadCapture
	fixedGroup *os.File
	pathLookup ProbeCapability
	objects    *ebpf.Collection
	links      []link.Link
}

func pinWorkspaceDir(name string) (*os.File, unix.Statx_t, error) {
	var stat unix.Statx_t
	fd, err := unix.Open(name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, stat, err
	}
	return inspectWorkspaceDir(fd, name)
}

func inspectWorkspaceDir(fd int, name string) (*os.File, unix.Statx_t, error) {
	var stat unix.Statx_t
	f := os.NewFile(uintptr(fd), name)
	wanted := uint32(unix.STATX_INO | unix.STATX_MNT_ID)
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, int(wanted), &stat); err != nil || stat.Mask&wanted != wanted || stat.Ino == 0 || stat.Mnt_id == 0 || stat.Mnt_id > 1<<31-1 {
		f.Close()
		return nil, stat, fmt.Errorf("cannot pin directory inode and mount ID: %s", name)
	}
	return f, stat, nil
}

// The O_PATH final-component probe is optional, even on kernels which
// implement ordinary final opens. Its fexit program reads the third slot.
func pathLookupABI(fn *btf.Func) bool {
	if fn == nil {
		return false
	}
	p, ok := fn.Type.(*btf.FuncProto)
	if !ok || len(p.Params) != 2 {
		return false
	}
	nd, ok := btf.UnderlyingType(p.Params[0].Type).(*btf.Pointer)
	if !ok || btf.UnderlyingType(nd.Target).TypeName() != "nameidata" {
		return false
	}
	_, flags := btf.UnderlyingType(p.Params[1].Type).(*btf.Int)
	_, ptr := btf.UnderlyingType(p.Return).(*btf.Pointer)
	return flags && ptr
}

func newWorkspaceReadCapture(w WorkspaceReadOptions) *workspaceReadCapture {
	batchReads := w.Profile == WorkspaceBalanced && w.MaxEvents == 0 && w.SpreadOver == 0
	if w.MaxEvents == 0 {
		w.MaxEvents = 32768
	}
	if w.MaxBytes == 0 {
		w.MaxBytes = 16 << 20
	}
	if w.DisplayRoot == "" {
		w.DisplayRoot = w.Root
	}
	return &workspaceReadCapture{config: w, batchReads: batchReads}
}

func openWorkspaceScope(w WorkspaceReadOptions, cg *os.File, expected string) (s *workspaceReadCapture, err error) {
	var fs unix.Statfs_t
	fd := int(cg.Fd())
	if err = unix.Fstatfs(fd, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, errors.New("workspace capture requires a dedicated cgroup v2 directory")
	}
	const identity = unix.STATX_MNT_ID | unix.STATX_INO
	var cs, parent unix.Statx_t
	if err = unix.Statx(fd, "", unix.AT_EMPTY_PATH, identity, &cs); err != nil || cs.Mask&identity != identity || cs.Ino == 0 || cs.Mnt_id == 0 {
		return nil, errors.New("cannot identify workspace cgroup")
	}
	cgroupID := strconv.FormatUint(cs.Ino, 10)
	if expected != "" && expected != cgroupID {
		return nil, errors.New("workspace capture cgroup identity mismatch")
	}
	if err = unix.Statx(fd, "..", 0, identity, &parent); err != nil || parent.Mnt_id != cs.Mnt_id || parent.Ino == cs.Ino {
		return nil, errors.New("workspace capture cannot select the cgroup hierarchy root")
	}
	s = newWorkspaceReadCapture(w)
	w = s.config
	var root *os.File
	var rs unix.Statx_t
	if w.RootPID != 0 {
		root, rs, err = pinWorkloadWorkspace(w.RootPID, w.Root, cg)
	} else {
		root, rs, err = pinWorkspaceDir(w.Root)
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			root.Close()
		}
	}()
	var system unix.Statx_t
	if err = unix.Statx(unix.AT_FDCWD, "/", 0, unix.STATX_INO, &system); err != nil {
		return nil, err
	}
	if rs.Ino == system.Ino && rs.Dev_major == system.Dev_major && rs.Dev_minor == system.Dev_minor {
		return nil, errors.New("workspace capture cannot select the system root")
	}
	s.root, s.cgroup = root, cs.Ino
	s.capability = WorkspaceReadCapability{Mode: "scoped_open_metadata", RunID: w.RunID, CgroupID: cgroupID,
		RootInode: strconv.FormatUint(rs.Ino, 10), MountID: uint32(rs.Mnt_id), DisplayRoot: w.DisplayRoot,
		MaxEvents: w.MaxEvents, MaxBytes: w.MaxBytes, KernelCandidateLimit: workspaceKernelCandidateLimit(w.MaxEvents), BudgetSpreadMS: w.SpreadOver.Milliseconds(), MissingMaxBytes: w.MissingMaxBytes}
	if w.RootPID != 0 {
		s.capability.RootSource = "workload_mount"
	}
	s.capability.Profile = w.Profile
	if s.batchReads {
		s.capability.BatchMaxRows = WorkspaceBatchLimit
	}
	return s, nil
}

func startWorkspaceReads(w WorkspaceReadOptions, managed bool, base *sensorbpfObjects, loadOptions ebpf.CollectionOptions) (_ *workspaceReadManager, err error) {
	if !managed && !w.enabled() {
		return nil, nil
	}
	s := &workspaceReadManager{config: w, active: make(map[uint64]*workspaceReadCapture)}
	defer func() {
		if err != nil {
			for _, l := range s.links {
				l.Close()
			}
			s.close()
		}
	}()
	var cgroup uint64
	if !managed {
		if s.fixedGroup, _, err = pinWorkspaceDir(w.Cgroup); err != nil {
			return nil, err
		}
		if s.fixed, err = openWorkspaceScope(w, s.fixedGroup, ""); err != nil {
			return nil, err
		}
		cgroup = s.fixed.cgroup
		s.active[cgroup] = s.fixed
	}
	w = newWorkspaceReadCapture(w).config
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(workspaceReadObject))
	if err != nil {
		return nil, err
	}
	var namespace unix.Stat_t
	if err = unix.Stat("/proc/self/ns/pid", &namespace); err != nil {
		return nil, fmt.Errorf("resolve sensor PID namespace: %w", err)
	}
	var missingLimit uint64
	if w.Profile == WorkspaceBalanced {
		if err := setSensorVariable(spec, "ws_repeat_ns", uint64(100*time.Millisecond)); err != nil {
			return nil, err
		}
	} else {
		spec.Maps["ws_recent"].MaxEntries = 1
		spec.Maps["ws_activity"].MaxEntries = 1
	}
	limit := workspaceKernelCandidateLimit(w.MaxEvents)
	if w.MissingMaxBytes != 0 {
		missingLimit = limit
	} else {
		// Old kernels do not need the optional VFS hook or its BTF type.
		delete(spec.Programs, "ws_lookup_in")
		delete(spec.Programs, "ws_lookup_out")
	}
	if !managed {
		spec.Maps["ws_scopes"].MaxEntries = 1
	}
	for k, val := range map[string]any{"ws_cgroup": cgroup, "ws_limit": limit, "ws_missing_limit": missingLimit,
		"ws_pidns_dev": uint64(namespace.Dev), "ws_pidns_ino": namespace.Ino} {
		if err = setSensorVariable(spec, k, val); err != nil {
			return nil, err
		}
	}
	var pathProbe bool
	if missingLimit != 0 && w.Profile == WorkspaceBalanced {
		s.pathLookup = ProbeCapability{Name: "workspace_missing_path_handle", Category: "workspace", Status: "unsupported", Reason: "walk_component ABI unavailable"}
		kernel, e := loadOptions.Cache.Kernel()
		var fn *btf.Func
		pathProbe = e == nil && kernel.TypeByName("walk_component", &fn) == nil && pathLookupABI(fn)
	}
	omitPathProbe := func() {
		delete(spec.Programs, "ws_path_in")
		delete(spec.Programs, "ws_path_out")
	}
	if !pathProbe {
		omitPathProbe()
	}
	buf := base.Events
	if w.Split() {
		buf = base.OrdinaryEvents
	}
	spec.Maps["events"].MaxEntries = buf.MaxEntries()
	loadOptions.MapReplacements = map[string]*ebpf.Map{"events": buf, "syscall_calls": base.SyscallCalls}
	s.objects, err = ebpf.NewCollectionWithOptions(spec, loadOptions)
	if err != nil && pathProbe {
		s.pathLookup.Reason = capabilityFailure(err)
		pathProbe = false
		omitPathProbe()
		s.objects, err = ebpf.NewCollectionWithOptions(spec, loadOptions)
	}
	if err != nil {
		return nil, fmt.Errorf("load workspace open probes: %w", err)
	}
	pin, err := link.Tracepoint("syscalls", "sys_enter_fcntl", s.objects.Programs["ws_pin"], nil)
	if err != nil {
		return nil, fmt.Errorf("attach workspace root registration: %w", err)
	}
	if managed {
		s.links = append(s.links, pin)
	} else if err = errors.Join(s.register(s.fixed), pin.Close()); err != nil {
		return nil, err
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: s.objects.Programs["ws_install"]})
	if err != nil {
		return nil, fmt.Errorf("attach workspace fd_install: %w", err)
	}
	s.links = append(s.links, l)
	if w.MissingMaxBytes != 0 {
		for _, name := range []string{"ws_lookup_out", "ws_lookup_in"} {
			l, err := link.AttachTracing(link.TracingOptions{Program: s.objects.Programs[name]})
			if err != nil {
				return nil, fmt.Errorf("attach workspace missing lookup %s: %w", name, err)
			}
			s.links = append(s.links, l)
		}
	}
	if pathProbe {
		start := len(s.links)
		s.pathLookup.Status, s.pathLookup.Reason = "attached", ""
		for _, name := range []string{"ws_path_out", "ws_path_in"} {
			l, e := link.AttachTracing(link.TracingOptions{Program: s.objects.Programs[name]})
			if e != nil {
				s.pathLookup.Status, s.pathLookup.Reason = "unsupported", capabilityFailure(e)
				for _, l := range s.links[start:] {
					l.Close()
				}
				s.links = s.links[:start]
				break
			}
			s.links = append(s.links, l)
		}
	}
	for _, p := range [][3]string{{"sched", "sched_process_exit", "ws_exit"}, {"syscalls", "sys_exit_openat", "ws_return"}, {"syscalls", "sys_exit_openat2", "ws_return2"}, {"syscalls", "sys_enter_openat", "ws_open"}, {"syscalls", "sys_enter_openat2", "ws_open2"}} {
		l, err = link.Tracepoint(p[0], p[1], s.objects.Programs[p[2]], nil)
		if err != nil {
			return nil, fmt.Errorf("attach workspace %s: %w", p[1], err)
		}
		s.links = append(s.links, l)
	}
	if !managed && w.ArgvCommitment {
		if err = base.ArgvScope.Update(uint32(0), cgroup, ebpf.UpdateAny); err != nil {
			return nil, fmt.Errorf("enroll installed argv scope: %w", err)
		}
		s.fixed.capability.ArgvCommitment = true
	}
	return s, nil
}

func workspaceKernelCandidateLimit(maxEvents int) uint64 { return uint64(maxEvents)*4 + 64 }

func (m *workspaceReadManager) register(s *workspaceReadCapture) error {
	m.generation++
	s.generation = m.generation
	inode, _ := strconv.ParseUint(s.capability.RootInode, 10, 64) // from statx
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	req := workspaceRegistration{Cgroup: s.cgroup, Inode: inode, Generation: s.generation,
		Mount: s.capability.MountID, TID: uint32(unix.Gettid()), FD: uint32(s.root.Fd())}
	registration := m.objects.Maps["ws_registration"]
	if err := registration.Update(uint32(0), req, ebpf.UpdateExist); err != nil {
		return err
	}
	_, callErr := unix.FcntlInt(s.root.Fd(), unix.F_GETFD, 0)
	if err := errors.Join(callErr, registration.Update(uint32(0), workspaceRegistration{}, ebpf.UpdateExist)); err != nil {
		return errors.Join(err, m.objects.Maps["ws_scopes"].Delete(s.cgroup))
	}
	ref, err := m.kernelScope(s)
	if err != nil {
		return fmt.Errorf("register workspace directory handle: %w", err)
	}
	if ref.RootMount == 0 || ref.RootDentry == 0 || ref.Inode != inode || ref.Mount != req.Mount {
		_ = m.objects.Maps["ws_scopes"].Delete(s.cgroup)
		return errors.New("kernel did not verify the pinned workspace directory handle")
	}
	return nil
}

func (m *workspaceReadManager) kernelScope(s *workspaceReadCapture) (workspaceKernelScope, error) {
	var ref workspaceKernelScope
	err := m.objects.Maps["ws_scopes"].Lookup(s.cgroup, &ref)
	if err == nil && ref.Generation != s.generation {
		err = errors.New("workspace capture generation mismatch")
	}
	return ref, err
}

func (m *workspaceReadManager) enroll(ctx context.Context, run, root, cgroupID string, cg *os.File) (WorkspaceReadCapability, func() (map[string]any, error), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return WorkspaceReadCapability{}, nil, err
	}
	if !ValidWorkspaceRunID(run) || !workspaceAbs(root) || cgroupID == "" || cg == nil {
		return WorkspaceReadCapability{}, nil, errors.New("executor workspace reads require a Run, absolute workdir and owned cgroup")
	}
	w := m.config
	w.RunID, w.Root = run, root
	s, err := openWorkspaceScope(w, cg, cgroupID)
	if err != nil {
		return WorkspaceReadCapability{}, nil, err
	}
	s.capability.RootSource = "owned_executor_workspace"
	if m.active[s.cgroup] != nil {
		s.root.Close()
		return WorkspaceReadCapability{}, nil, errors.New("cgroup already enrolled for workspace capture")
	}
	if err := m.register(s); err != nil {
		s.root.Close()
		return WorkspaceReadCapability{}, nil, err
	}
	m.active[s.cgroup] = s
	return s.capability, sync.OnceValues(func() (map[string]any, error) { return m.retire(s) }), nil
}

func (m *workspaceReadManager) setEmit(emit func(any)) {
	m.mu.Lock()
	m.emit = emit
	m.mu.Unlock()
}

func (m *workspaceReadManager) retire(s *workspaceReadCapture) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active[s.cgroup] != s {
		return nil, ErrWorkspaceReadsUnavailable
	}
	defer s.root.Close()
	if m.emit != nil {
		s.flushScan(m.emit)
	}
	delete(m.active, s.cgroup)
	ref, err := m.kernelScope(s)
	err = errors.Join(err, m.objects.Maps["ws_scopes"].Delete(s.cgroup))
	if err != nil {
		return nil, err
	}
	accounting := s.coverage(ref)
	accounting["schema_version"] = WorkspaceExecutionCoverageSchema
	accounting["capture_profile"] = s.config.Profile
	accounting["codec_errors"] = s.codecErrors
	return accounting, nil
}

func (m *workspaceReadManager) capability() *WorkspaceReadCapability {
	if m.fixed != nil {
		return &m.fixed.capability
	}
	s := newWorkspaceReadCapture(m.config)
	return &WorkspaceReadCapability{Mode: "executor_scoped_open_metadata", Profile: s.config.Profile,
		MaxEvents: s.config.MaxEvents, MaxBytes: s.config.MaxBytes, MissingMaxBytes: s.config.MissingMaxBytes,
		KernelCandidateLimit: workspaceKernelCandidateLimit(s.config.MaxEvents), BatchMaxRows: WorkspaceBatchLimit}
}

func (m *workspaceReadManager) receive(e sensorbpfSensorEvent, r *cgroupResolver, task procTaskIDs, emit func(any)) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.active[e.CgroupId]
	if s == nil || s.generation != e.ConnEpoch {
		return false
	}
	s.capture(e, r, task, emit)
	return s.pendingScans != 0
}

func (m *workspaceReadManager) flush(cgroup uint64, emit func(any)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cgroup == 0 {
		for _, s := range m.active {
			s.flushScan(emit)
		}
	} else if s := m.active[cgroup]; s != nil {
		s.flushScan(emit)
	}
}

func (m *workspaceReadManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects != nil {
		m.objects.Close()
	}
	for _, s := range m.active {
		s.root.Close()
	}
	clear(m.active)
	if m.fixedGroup != nil {
		m.fixedGroup.Close()
	}
}

// Aggregation is opt-in. Bound state per capture; when full, keep individual
// events. Only a retained representative starts a 100 ms window.
type repeatKey struct {
	path                                 string
	pid, tid, kind                       uint32
	birth, thread, inode, flags, resolve uint64
	dirfd                                int32
	number, result                       int64
}
type repeatReceipt struct {
	start   uint64
	counted bool
}

func (s *workspaceReadCapture) repeated(k repeatKey, ns uint64) bool {
	prev, ok := s.repeats[k]
	if !ok || ns < prev.start || ns-prev.start >= uint64(100*time.Millisecond) {
		return false
	}
	if !prev.counted {
		s.groups++
		prev.counted = true
		s.repeats[k] = prev
	}
	s.collapsed++
	return true
}

func (s *workspaceReadCapture) capture(e sensorbpfSensorEvent, r *cgroupResolver, task procTaskIDs, emit func(any)) {
	missing := e.SyscallResult == -int64(unix.ENOENT) && s.config.MissingMaxBytes > 0 && e.RawExitStatus == unix.S_IFDIR
	if strconv.FormatUint(e.CgroupId, 10) != s.capability.CgroupID || e.ScopeId != s.capability.MountID || e.Conn == 0 ||
		e.SyscallStartNs == 0 || (e.SyscallResult < 0 && !missing) || e.ThreadStartNs == 0 || e.ProcessStartNs == 0 || e.KtimeNs < e.SyscallStartNs {
		s.malformed++
		return
	}
	rel, ok := workspaceParts(e.Args[:], int(e.Daddr), int(e.Dport))
	if !ok {
		s.malformed++
		return
	}
	raw := cstr(e.Path[:])
	if raw == "" || !workspaceText(raw) {
		s.malformed++
		return
	}
	if missing {
		leaf := path.Base(raw)
		if leaf == "." || leaf == ".." || leaf == "/" || strings.HasSuffix(raw, "/") || len(path.Join(rel, leaf)) > 512 {
			s.malformed++
			return
		}
		rel = path.Join(rel, leaf)
	}
	display := path.Join(s.config.DisplayRoot, rel)
	// Only retain the verified scope-relative evidence, never the raw argument or file bodies.
	if s.config.excluded(rel) || sensitiveReadPath(strings.ToLower(display)) || sensitiveReadPath(strings.ToLower(raw)) {
		s.privacy++
		return
	}
	var key repeatKey
	if s.config.Profile == WorkspaceAggregate {
		key = repeatKey{rel, e.Pid, e.Tid, e.RawExitStatus, e.ProcessStartNs, e.ThreadStartNs, e.Conn, e.OpFlags, e.OpenResolve, e.Dirfd, e.SyscallNr, e.SyscallResult}
		if s.repeated(key, e.KtimeNs) {
			return
		}
	}
	if missing && s.missingKept >= uint64(s.config.MaxEvents) {
		s.missingEventBudget++
		return
	}
	if !missing && s.wireRecords >= uint64(s.config.MaxEvents) {
		s.eventBudget++
		return
	}
	m := normalize(e, r, task)
	addSyscallResult(m, e)
	m["mode"], m["path"], m["workspace_relative_path"], m["workspace_capture_run_id"] = "read", display, rel, s.capability.RunID
	m["workspace_root_inode"], m["workspace_mount_id"] = s.capability.RootInode, e.ScopeId
	m["open_flags"], m["dirfd"] = strconv.FormatUint(e.OpFlags, 10), e.Dirfd
	if missing {
		m["event_type"], m["workspace_capture"] = "syscall_result", WorkspaceMissingSchema
		m["workspace_parent_inode"], m["path_observation"] = strconv.FormatUint(e.Conn, 10), "failed_final_lookup_verified_parent"
	} else {
		m["event_type"], m["observation_stage"], m["workspace_capture"] = "file_open", "attempt_and_result", WorkspaceOpenSchema
		m["workspace_file_inode"], m["path_observation"] = strconv.FormatUint(e.Conn, 10), "installed_file_verified_ancestry"
		switch e.RawExitStatus {
		case unix.S_IFDIR:
			m["workspace_object_type"] = "directory"
		case unix.S_IFREG:
			m["workspace_object_type"] = "regular_file"
		default:
			s.malformed++
			return
		}
	}
	// A path descriptor can locate an object, but cannot read its bytes.
	if e.OpFlags&unix.O_PATH != 0 {
		m["event_type"], m["observation_stage"], m["workspace_capture"] = "syscall_result", "result", WorkspacePathSchema
		m["operation"], m["mode"] = "file_lookup", "metadata"
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		s.malformed++
		return
	}
	original := uint64(len(encoded) + 1)
	if s.config.Profile == WorkspaceCompact || s.config.Profile == WorkspaceAggregate {
		encoded, err = PackWorkspaceRow(encoded)
		if err != nil {
			s.codecErrors++
		}
	}
	owner := scanOwner{readProcess{e.Pid, e.ProcessStartNs}, readProcess{e.Ppid, e.ParentStartNs}, !missing && e.RawExitStatus == unix.S_IFDIR}
	reserve, used, limit, count := &s.openReserve, s.bytes, s.config.MaxBytes, s.wireRecords
	if missing {
		reserve, used, limit, count = &s.lookupReserve, s.missingBytes, s.config.MissingMaxBytes, s.missingKept
	}
	// Keep short tasks and the first protected reads of every lifetime on
	// the ordinary single-row path. Only coalesce an already busy reader.
	underPressure := s.batchReads && (used >= uint64(limit)/8 || count >= uint64(s.config.MaxEvents)/8)
	if underPressure && reserve.kept[owner.process] == readReserveInitial {
		b := s.scanSlot(owner, missing, true, emit)
		if b.size+len(encoded) > workspaceFrameLimit {
			s.flushOne(b, emit)
		}
		s.scanSequence++
		if len(b.rows) == 0 {
			b.first = s.scanSequence
			s.pendingScans++
		}
		b.last = s.scanSequence
		b.owner, b.missing = owner, missing
		b.rows = append(b.rows, encoded)
		b.fields = append(b.fields, m)
		b.size += len(encoded) + 1
		if len(b.rows) == WorkspaceBatchLimit {
			s.flushOne(b, emit)
		}
		return
	}
	if s.pendingScans != 0 {
		s.scanSlot(owner, missing, false, emit)
	}
	if underPressure {
		encoded = s.packReadSingleton(encoded)
	}
	if missing {
		s.emitMissing(owner, key, e.KtimeNs, encoded, original, 1, emit)
	} else {
		s.emitOpen(owner, key, e.KtimeNs, encoded, original, 1, emit)
	}
}

type scanOwner struct {
	process, parent readProcess
	directory       bool
}

type readScan struct {
	owner       scanOwner
	missing     bool
	rows        [][]byte
	fields      []map[string]any
	size        int
	first, last uint64
}

// Unrelated readers can accumulate independently. A change of pool, object kind
// or PID generation drains the affected reader before its next operation.
func (s *workspaceReadCapture) scanSlot(owner scanOwner, missing, batch bool, emit func(any)) *readScan {
	var hit, victim *readScan
	for i := range s.scans {
		b := &s.scans[i]
		samePool := missing == (i == ordinaryScanSlots)
		if len(b.rows) != 0 {
			family := (b.owner.directory || owner.directory) && b.owner.parent == owner.parent &&
				s.openReserve.families[owner.parent].shared && sensorBootID() != ""
			if batch && samePool && (b.owner == owner || (family && b.owner.directory && owner.directory)) {
				hit = b
				continue
			}
			if b.owner.process.pid == owner.process.pid || family {
				s.flushOne(b, emit)
			}
		}
		// An empty slot has last == 0 and wins over any LRU victim.
		if samePool && (victim == nil || b.last < victim.last) {
			victim = b
		}
	}
	if hit != nil || !batch {
		return hit
	}
	s.flushOne(victim, emit)
	return victim
}

// Short-lived and interleaved readers often never form a batch. Reuse the
// existing independently decodable single-row format once this lane is busy.
func (s *workspaceReadCapture) packReadSingleton(row []byte) []byte {
	out, err := PackWorkspaceRow(row)
	if err != nil {
		s.codecErrors++
		return row
	}
	return out
}

func (s *workspaceReadCapture) flushScan(emit func(any)) {
	// Drain in first-arrival order at deadlines, checkpoints and shutdown.
	for s.pendingScans != 0 {
		var first *readScan
		for i := range s.scans {
			b := &s.scans[i]
			if len(b.rows) != 0 && (first == nil || b.first < first.first) {
				first = b
			}
		}
		s.flushOne(first, emit)
	}
}

func (s *workspaceReadCapture) flushOne(b *readScan, emit func(any)) {
	if len(b.rows) == 0 {
		return
	}
	rows, fields, original := b.rows, b.fields, b.size
	b.rows, b.fields, b.size = b.rows[:0], b.fields[:0], 0
	b.first, b.last = 0, 0
	s.pendingScans--
	defer clear(rows)
	defer clear(fields)
	if len(rows) > 1 {
		var frame []byte
		var err error
		if !b.missing && len(rows) <= 4 {
			frame, err = PackWorkspaceBatch(rows)
		} else {
			frame, err = packWorkspaceColumns(fields)
		}
		if err != nil {
			s.codecErrors++
		} else if len(frame)+1 < original {
			if !b.missing {
				s.emitOpen(b.owner, repeatKey{}, 0, frame, uint64(original), uint64(len(rows)), emit)
				return
			}
			if s.emitMissing(b.owner, repeatKey{}, 0, frame, uint64(original), uint64(len(rows)), emit) {
				return
			}
		}
	}
	for _, row := range rows {
		rawSize := uint64(len(row) + 1)
		row = s.packReadSingleton(row)
		if b.missing {
			s.emitMissing(b.owner, repeatKey{}, 0, row, rawSize, 1, emit)
		} else {
			s.emitOpen(b.owner, repeatKey{}, 0, row, rawSize, 1, emit)
		}
	}
}

// Lookup limits count operations, not frames. At the limit, retry a denied
// batch as single admissions so a partially fitting prefix is still eligible.
func (s *workspaceReadCapture) emitMissing(owner scanOwner, key repeatKey, ns uint64, encoded []byte, original, n uint64, emit func(any)) bool {
	size := uint64(len(encoded) + 1)
	count := s.missingKept+n > uint64(s.config.MaxEvents)
	overBytes := s.missingBytes+size > uint64(s.config.MissingMaxBytes)
	if !count && !overBytes && s.config.Profile == WorkspaceBalanced {
		count, overBytes = s.lookupReserve.admit(owner.process.pid, owner.process.birth, false, s.missingKept+n-1, s.missingBytes, size,
			uint64(s.config.MaxEvents), uint64(s.config.MissingMaxBytes))
	}
	if count || overBytes {
		if n == 1 {
			if count {
				s.missingEventBudget++
			} else {
				s.missingByteBudget++
			}
		}
		return false
	}
	s.missingKept += n
	s.missingBytes += size
	s.retained(key, ns, original)
	emit(json.RawMessage(encoded))
	return true
}

func (s *workspaceReadCapture) emitOpen(owner scanOwner, key repeatKey, ns uint64, encoded []byte, original, n uint64, emit func(any)) {
	size := uint64(len(encoded) + 1)
	if s.wireRecords >= uint64(s.config.MaxEvents) {
		s.eventBudget += n
		return
	}
	if s.bytes+size > uint64(s.config.MaxBytes) {
		s.byteBudget += n
		return
	}
	if ms := uint64(s.capability.BudgetSpreadMS); ms != 0 {
		if s.spreadStartNS == 0 {
			s.spreadStartNS = ns
		}
		var elapsed uint64
		if ns > s.spreadStartNS {
			elapsed = (ns - s.spreadStartNS) / uint64(time.Millisecond)
		}
		if s.kept+1 > workspaceAllowance(uint64(s.config.MaxEvents), elapsed, ms) ||
			s.bytes+size > workspaceAllowance(uint64(s.config.MaxBytes), elapsed, ms) {
			s.spreadExcluded++
			return
		}
	}
	if s.config.Profile == WorkspaceBalanced {
		count, bytes := s.openReserve.admitFamily(owner.process, owner.parent, owner.directory, s.wireRecords, s.bytes, size,
			uint64(s.config.MaxEvents), uint64(s.config.MaxBytes))
		if count {
			s.eventBudget += n
			return
		}
		if bytes {
			s.byteBudget += n
			return
		}
	}
	s.kept += n
	s.wireRecords++
	if n > 1 {
		s.batches++
	}
	s.bytes += size
	s.retained(key, ns, original)
	emit(json.RawMessage(encoded))
}

func (s *workspaceReadCapture) retained(key repeatKey, ns, original uint64) {
	s.uncompressed += original
	if s.config.Profile != WorkspaceAggregate {
		return
	}
	if s.repeats == nil {
		s.repeats = make(map[repeatKey]repeatReceipt)
	}
	if _, exists := s.repeats[key]; exists || len(s.repeats) < 1024 {
		s.repeats[key] = repeatReceipt{start: ns}
	}
}

func (s *workspaceReadCapture) coverage(ref workspaceKernelScope) map[string]any {
	names := []string{"scoped_read_entries", "outside_workspace", "object_not_verified", "failed_without_verified_object", "context_loss",
		"kernel_candidates", "kernel_budget_excluded", "ring_loss", "fd_result_mismatch", "submitted", "unfinished_at_task_exit", "scope_changed"}
	m := map[string]any{"source": "agentprov_ebpf", "event_type": "workspace_read_coverage", "schema_version": WorkspaceOpenCoverageSchema,
		"workspace_capture_run_id": s.config.RunID, "cgroup_id": s.capability.CgroupID, "workspace_root_inode": s.capability.RootInode,
		"workspace_mount_id": s.capability.MountID, "timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"records_emitted": s.kept, "data_bytes": s.bytes, "privacy_excluded": s.privacy, "event_budget_excluded": s.eventBudget,
		"byte_budget_excluded": s.byteBudget, "invalid_record": s.malformed, "unfinished_at_shutdown": ref.Pending}
	if s.capability.BudgetSpreadMS != 0 {
		m["schema_version"] = WorkspaceSpreadCoverageSchema
		m["budget_spread_ms"], m["spread_budget_excluded"] = s.capability.BudgetSpreadMS, s.spreadExcluded
	}
	if s.config.MissingMaxBytes != 0 {
		m["schema_version"] = WorkspaceMissingCoverageSchema
		m["missing_lookup_records"], m["missing_lookup_bytes"] = s.missingKept, s.missingBytes
		m["missing_lookup_max_bytes"], m["missing_lookup_max_events"] = s.config.MissingMaxBytes, s.config.MaxEvents
		m["missing_lookup_event_budget_excluded"], m["missing_lookup_byte_budget_excluded"] = s.missingEventBudget, s.missingByteBudget
		names = append(names, "missing_lookup_candidates", "missing_lookup_kernel_budget_excluded", "missing_lookup_ring_loss", "missing_lookup_submitted")
	}
	if host := sensorHostID(); host != "" {
		m["host_id"] = host
	}
	if boot := sensorBootID(); boot != "" {
		m["boot_id"] = boot
	}
	if s.config.Profile == WorkspaceBalanced {
		names = append(names, "directory_budget_excluded", "lookup_budget_excluded", "repeat_budget_excluded")
	}
	for i, name := range names {
		if i >= 12 && s.config.MissingMaxBytes == 0 {
			i += 4 // Optional lookup counters occupy fixed slots 12..15.
		}
		m[name] = ref.Stats[i]
	}
	return m
}
