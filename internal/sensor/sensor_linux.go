//go:build linux && (amd64 || arm64)

package sensor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/byteyellow/agentprovenance/internal/accesscontrol"
	"github.com/byteyellow/agentprovenance/internal/i18n"
	"github.com/byteyellow/agentprovenance/internal/tlsintent"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	eventExec          = 1
	eventConnect       = 2
	eventOpen          = 3
	eventExit          = 4
	eventSSL           = 5
	eventSSLRead       = 6
	eventSetuid        = 7
	eventPtrace        = 8
	eventRename        = 9
	eventUnlink        = 10
	eventDNS           = 11
	eventFork          = 12
	eventSSLReset      = 13
	eventSSLRelease    = 14
	eventSyscallResult = 15
	eventThreadExit    = 16
	eventSSLCheckpoint = 17
	eventTLSDiscovery  = 18
	eventStateHint     = 20
)

type sensorTracepoint struct {
	group, name string
	prog        *ebpf.Program
}

func configureProbeLoops(spec *ebpf.CollectionSpec) error {
	var helpers uint32
	if features.HaveProgramHelper(ebpf.TracePoint, asm.FnLoop) == nil {
		helpers |= 1
	}
	if features.HaveProgramHelper(ebpf.Kprobe, asm.FnLoop) == nil {
		helpers |= 2
	}
	return setSensorVariable(spec, "loop_helpers", helpers)
}

// RunWithOptions loads the configured eBPF probes and writes normalized JSONL
// telemetry until SIGINT/SIGTERM. It requires root or CAP_BPF + CAP_PERFMON.
func RunWithOptions(out io.Writer, opts Options) (runErr error) {
	if err := ValidatePlacement(opts.Placement); err != nil {
		return err
	}
	if err := opts.WorkspaceReads.Validate(); err != nil {
		return err
	}
	managedWorkspace := opts.WorkspaceScopes != nil
	if managedWorkspace {
		if opts.WorkspaceReads.enabled() || opts.WorkspaceReads.Profile != "" {
			return errors.New("cannot combine fixed and executor workspace read capture")
		}
		opts.WorkspaceReads = WorkspaceReadOptions{Profile: WorkspaceBalanced, MissingMaxBytes: workspaceMissingDefaultBytes, implicitMissing: true}
	} else {
		opts.WorkspaceReads = opts.WorkspaceReads.WithDefaults()
	}
	readMode := opts.splitReadMode()
	if len(opts.TLSTargets) > 1024 {
		return fmt.Errorf("at most 1024 known TLS targets are allowed")
	}
	if opts.RingBufferMiB == 0 {
		opts.RingBufferMiB = 64
	}
	if opts.RingBufferMiB < 1 || opts.RingBufferMiB > 256 || opts.RingBufferMiB&(opts.RingBufferMiB-1) != 0 {
		return fmt.Errorf("ring-buffer-mib must be a power of two between 1 and 256")
	}
	reporter := newCapabilityReporter(opts)
	defer func() { reporter.finish(runErr) }()
	if err := rlimit.RemoveMemlock(); err != nil {
		return i18n.Errorf("remove memlock: %w", err)
	}

	var objs sensorbpfObjects
	// CO-RE relocations and fentry/fexit target lookup use the same vmlinux.
	loadOptions := ebpf.CollectionOptions{Cache: btf.NewCache()}
	var procfs *procfsResolver
	spec, err := loadSensorbpf()
	if err == nil {
		err = configureProbeLoops(spec)
	}
	if err == nil {
		spec.Maps["events"].MaxEntries = uint32(opts.RingBufferMiB << 20)
		if readMode != 0 {
			spec.Maps["events"].MaxEntries /= 2
			spec.Maps["ordinary_events"].MaxEntries = spec.Maps["events"].MaxEntries
			err = setSensorVariable(spec, "split_reads", readMode)
		} else {
			spec.Maps["ordinary_events"].MaxEntries = uint32(os.Getpagesize())
		}
	}
	if err == nil {
		procfs, err = configureProcfsNamespace(spec)
	}
	defer procfs.close()
	if err == nil {
		enabled := uint32(0)
		if opts.AutoTLS {
			enabled = 1
		}
		err = setSensorVariable(spec, "tls_auto_discovery", enabled)
		if err == nil {
			err = spec.LoadAndAssign(&objs, &loadOptions)
		}
	}
	if err != nil {
		return i18n.Errorf("load eBPF objects: %w", err)
	}
	defer objs.Close()
	bindProcfsResolver(procfs, &objs)
	procfs.publish(reporter, true)
	defer procfs.publish(reporter, true)

	var links []link.Link
	detachProbes := sync.OnceValue(func() error {
		var err error
		for _, l := range links {
			err = errors.Join(err, l.Close())
		}
		return err
	})
	defer detachProbes()
	attach := func(p sensorTracepoint, required bool, category string) error {
		probe := ProbeCapability{Name: p.group + "/" + p.name, Category: category, Required: required, Status: "attached"}
		tp, err := link.Tracepoint(p.group, p.name, p.prog, nil)
		if err != nil {
			probe.Status = "failed"
			probe.Reason = capabilityFailure(err)
		} else {
			links = append(links, tp)
		}
		reporter.add(probe)
		return err
	}
	for _, p := range []sensorTracepoint{
		{"sched", "sched_process_exec", objs.HandleExec},
		{"syscalls", "sys_enter_execve", objs.HandleExecve},
		{"syscalls", "sys_enter_connect", objs.HandleConnect},
		{"syscalls", "sys_exit_connect", objs.HandleConnectReturn},
		{"syscalls", "sys_enter_openat", objs.HandleOpenat},
		{"syscalls", "sys_exit_openat", objs.HandleOpenReturn},
		{"sched", "sched_process_exit", objs.HandleExit},
	} {
		if err := attach(p, true, "syscall"); err != nil {
			reporter.publish(false)
			return i18n.Errorf("attach %s: %w", p.name, err)
		}
	}
	forkProbe := ProbeCapability{Name: "sched/sched_process_fork", Category: "process_lifecycle", Required: true, Status: "attached"}
	forkLink, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_process_fork", Program: objs.HandleFork})
	if err != nil {
		forkProbe.Status, forkProbe.Reason = "failed", capabilityFailure(err)
		reporter.add(forkProbe)
		return fmt.Errorf("attach process lifecycle: %w", err)
	}
	links = append(links, forkLink)
	reporter.add(forkProbe)
	for _, p := range append([]sensorTracepoint{
		{"syscalls", "sys_exit_execve", objs.HandleExecveCleanup},
		{"syscalls", "sys_exit_execveat", objs.HandleExecReturn},
		{"syscalls", "sys_enter_execveat", objs.HandleExecveat},
		{"syscalls", "sys_exit_openat2", objs.HandleOpenat2Return},
		{"syscalls", "sys_enter_openat2", objs.HandleOpenat2},
		{"syscalls", "sys_enter_setuid", objs.HandleSetuid},
		{"syscalls", "sys_enter_setgid", objs.HandleSetgid},
		{"syscalls", "sys_enter_ptrace", objs.HandlePtrace},
		{"syscalls", "sys_enter_renameat2", objs.HandleRename},
		{"syscalls", "sys_enter_renameat", objs.HandleRename},
		{"syscalls", "sys_enter_rename", objs.HandleRenamePlain},
		{"syscalls", "sys_enter_unlinkat", objs.HandleUnlink},
		{"syscalls", "sys_enter_sendto", objs.HandleSendto},
	}, archTracepoints(&objs)...) {
		category := "syscall"
		if p.name == "sys_enter_sendto" {
			category = "dns"
		}
		if p.name == "sys_enter_rename" && runtime.GOARCH == "arm64" {
			reporter.add(ProbeCapability{Name: p.group + "/" + p.name, Category: category, Status: "not_applicable", Reason: "arm64 uses renameat/renameat2"})
			continue
		}
		_ = attach(p, false, category)
	}
	// DNS through libc is independent from the UDP syscall path. Record both
	// capabilities: a working sendto probe does not prove libc coverage.
	dns := ProbeCapability{Name: "getaddrinfo", Category: "dns", Status: "failed"}
	var dnsErrors []string
	for _, libc := range libcCandidates(opts.LibcLib) {
		ex, err := link.OpenExecutable(libc)
		if err == nil {
			var up link.Link
			up, err = ex.Uprobe("getaddrinfo", objs.HandleGetaddrinfo, nil)
			if err == nil {
				links = append(links, up)
				dns.Status = "attached"
				dns.Target = libc
				break
			}
		}
		dnsErrors = append(dnsErrors, libc+": "+capabilityFailure(err))
	}
	if dns.Status != "attached" {
		dns.Reason = strings.Join(dnsErrors, "; ")
	}
	reporter.add(dns)
	// Some kernels inline open_last_lookups. Keep fd_install capture on
	// these kernels, but never downgrade an expressly requested probe.
	if opts.WorkspaceReads.implicitMissing {
		kernel, err := loadOptions.Cache.Kernel()
		if err != nil && !managedWorkspace {
			return fmt.Errorf("resolve workspace lookup target: %w", err)
		}
		var lookup *btf.Func
		if err != nil || errors.Is(kernel.TypeByName("open_last_lookups", &lookup), btf.ErrNotFound) {
			opts.WorkspaceReads.MissingMaxBytes = 0
			reporter.add(ProbeCapability{Name: "workspace_missing_lookup", Category: "workspace", Status: "unsupported", Reason: "open_last_lookups missing from kernel BTF"})
		}
	}
	ws, err := startWorkspaceReads(opts.WorkspaceReads, managedWorkspace, &objs, loadOptions)
	if err != nil {
		reporter.add(ProbeCapability{Name: "workspace_read_open", Category: "workspace", Required: !managedWorkspace, Status: "failed", Reason: capabilityFailure(err)})
		if !managedWorkspace {
			return err
		}
		reporter.workspace = &WorkspaceReadCapability{Mode: "executor_scope_unavailable"}
	}
	if ws != nil {
		links = append(links, ws.links...)
		defer func() { _ = detachProbes(); ws.close() }()
		reporter.workspace = ws.capability()
		if ws.pathLookup.Name != "" {
			reporter.add(ws.pathLookup)
		}
		reporter.add(ProbeCapability{Name: "workspace_read_open", Category: "workspace", Required: !managedWorkspace, Status: "attached"})
		if ws.config.MissingMaxBytes > 0 {
			reporter.add(ProbeCapability{Name: "workspace_missing_lookup", Category: "workspace", Required: !opts.WorkspaceReads.implicitMissing, Status: "attached"})
		}
	}
	input, err := newSensorInput(&objs, readMode != 0, opts.Checkpointer != nil)
	if err != nil {
		return i18n.Errorf("open ringbuf: %w", err)
	}
	defer input.stop()

	ctx, stop := sensorContext(opts)
	defer stop()
	// Run discovery separately from ring-buffer consumption. Its bounded first
	// pass attaches configured targets before the workload readiness callback.
	tlsCtx, stopTLS := context.WithCancel(ctx)
	tlsDone := make(chan struct{})
	initialized := make(chan struct{})
	tlsWake := newTLSHintQueue()
	go func() { defer close(tlsDone); runTLSDiscovery(tlsCtx, &objs, opts, reporter, initialized, tlsWake) }()
	stopProducers := sync.OnceValue(func() error {
		stopTLS()
		err := detachProbes()
		<-tlsDone
		return err
	})
	stopReader, shutdownDone := make(chan struct{}), make(chan struct{})
	var shutdownErr error
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			// Flush has no producer-position snapshot. Detach every producer first
			// so shutdown drains a finite tail even on a continuously busy node.
			shutdownErr = stopProducers()
			if shutdownErr == nil {
				shutdownErr = input.flush()
			}
			if shutdownErr != nil {
				input.closeReaders()
			}
		case <-stopReader:
		}
	}()
	defer func() {
		close(stopReader)
		<-shutdownDone
		err := stopProducers()
		if err == nil {
			err = shutdownErr
		}
		if err != nil {
			runErr = errors.Join(runErr, i18n.Errorf("stop sensor capture: %w", err))
		}
	}()
	<-initialized
	if ctx.Err() != nil {
		return nil
	}
	resolver := newCgroupResolver()
	configureCgroupResolver(resolver, &objs)
	enc := json.NewEncoder(out)
	var encMu sync.Mutex
	var writeErr error
	emit := func(v any) {
		encMu.Lock()
		defer encMu.Unlock()
		if writeErr != nil {
			return
		}
		if err := enc.Encode(v); err != nil {
			writeErr = i18n.Errorf("write sensor event: %w", err)
			input.closeReaders()
		}
	}
	states := newStateSampler(opts, accesscontrol.ReadTask, emit)
	defer func() {
		states.close()
		encMu.Lock()
		defer encMu.Unlock()
		if runErr == nil {
			runErr = writeErr
		}
	}()

	if ws != nil && ws.fixed == nil {
		ws.setEmit(emit)
		defer ws.flush(0, emit)
	}
	if ws != nil && ws.fixed != nil {
		fixed := ws.fixed
		defer func() {
			fixed.flushScan(emit)
			if err := stopProducers(); err != nil {
				return // the supervisor records the detach error
			}
			ref, err := ws.kernelScope(fixed)
			if err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("read workspace capture accounting: %w", err))
				return
			}
			m := fixed.coverage(ref)
			if fixed.config.Split() {
				var total, ordinary uint64
				if err := errors.Join(objs.Drops.Lookup(uint32(0), &total), objs.Drops.Lookup(uint32(1), &ordinary)); err != nil {
					runErr = errors.Join(runErr, fmt.Errorf("read capture lane losses: %w", err))
					return
				}
				m["schema_version"] = WorkspaceLaneCoverageSchema
				if fixed.config.Profile == WorkspaceBalanced {
					m["schema_version"] = WorkspaceBalancedCoverageSchema
					if fixed.batches > 0 {
						m["schema_version"] = WorkspaceBatchCoverageSchema
						m["open_wire_records"], m["open_batches"] = fixed.wireRecords, fixed.batches
					}
				}
				m["capture_profile"] = fixed.config.Profile
				m["protected_failures"], m["ordinary_failures"] = total-ordinary, ordinary
				m["protected_queue_peak"], m["ordinary_queue_peak"] = input.lanes[0].peak, input.lanes[1].peak
				m["out_of_order_records"], m["codec_errors"] = input.late, fixed.codecErrors
				m["uncompressed_bytes"] = fixed.uncompressed
				m["aggregate_groups"], m["aggregate_suppressed"] = fixed.groups, fixed.collapsed
			}
			emit(m)
		}()
	}
	// Surface ring-buffer drops as a coverage-gap event so a loaded sensor is
	// never silently blind.
	done := make(chan struct{})
	dropsDone := make(chan struct{})
	defer func() { close(done); <-dropsDone }()
	go func() { defer close(dropsDone); watchDrops(objs.Drops, emit, done) }()

	// The SSL_write/read probes emit ordered TLS-plaintext chunks; reassemble them
	// into complete HTTP/1.1 or HTTP/2/HPACK request/response messages before
	// emitting.
	reasm := tlsintent.NewReassembler()
	var tlsLoss, totalTLSLoss tlsintent.CaptureLoss
	var lastTLSLossReport time.Time
	reportTLSLoss := func(force bool) {
		loss := reasm.TakeLoss()
		totalTLSLoss.Streams += loss.Streams
		totalTLSLoss.Bytes += loss.Bytes
		tlsLoss.Streams += loss.Streams
		tlsLoss.Bytes += loss.Bytes
		if tlsLoss.Streams == 0 && tlsLoss.Bytes == 0 {
			return
		}
		if !force && time.Since(lastTLSLossReport) < time.Second {
			return
		}
		emit(map[string]any{
			"source": "agentprov_ebpf", "event_type": "resource_pressure",
			"resource": "sensor_tls_reassembly", "signal": "reassembly_gap",
			"dropped_delta": tlsLoss.Streams, "dropped_bytes_delta": tlsLoss.Bytes,
			"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		})
		tlsLoss = tlsintent.CaptureLoss{}
		lastTLSLossReport = time.Now()
	}
	defer reportTLSLoss(true)
	if opts.Checkpointer != nil {
		if err := opts.Checkpointer.bind(input.inject); err != nil {
			return err
		}
		defer opts.Checkpointer.stop()
		reporter.add(ProbeCapability{Name: "capture_checkpoint", Category: "buffer", Required: true, Status: "attached"})
	}
	if managedWorkspace && ws != nil {
		if err := opts.WorkspaceScopes.bind(ws.enroll); err != nil {
			return err
		}
		defer opts.WorkspaceScopes.unbind()
	}
	prepareBoundary := func(ctx context.Context, b *CaptureBoundary, callback func(CaptureBoundary) error) error {
		if err := states.flush(ctx); err != nil {
			return err
		}
		reportTLSLoss(true)
		if err := objs.Drops.Lookup(uint32(0), &b.KernelDrops); err != nil {
			return fmt.Errorf("read sensor checkpoint drops: %w", err)
		}
		if states != nil {
			b.StateQueueDrops = states.totalDropped.Load()
		}
		b.PendingTLSStreams, b.PendingTLSBytes = reasm.Pending()
		b.TLSLostStreams, b.TLSLostBytes = totalTLSLoss.Streams, totalTLSLoss.Bytes
		encMu.Lock()
		defer encMu.Unlock()
		if err := errors.Join(writeErr, ctx.Err()); err != nil {
			return err
		}
		b.ObservedAt = time.Now().UTC()
		if callback != nil {
			return callback(*b)
		}
		return nil
	}
	reporter.publish(true)
	if opts.OnReady != nil {
		opts.OnReady()
	}
	var decoded uint64
	var scanTimer *time.Timer
	defer func() {
		if scanTimer != nil {
			scanTimer.Stop()
		}
	}()
	// Drain independently of JSON/procfs work. The queue is bounded and blocks
	// when full: overload remains visible through the kernel drop counter.
	for {
		e, err := input.next()
		if err == errBatchDue {
			ws.flush(0, emit)
			continue
		}
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || errors.Is(err, ringbuf.ErrFlushed) {
				encMu.Lock()
				err = writeErr
				encMu.Unlock()
				return err
			}
			return i18n.Errorf("read sensor ring buffer: %w", err)
		}
		if e.Kind == eventCaptureBoundary {
			if ws != nil {
				ws.flush(0, emit)
			}
			opts.Checkpointer.consume(e.Conn, CaptureBoundary{KernelTimeNS: e.KtimeNs, DecodedRecords: decoded}, prepareBoundary)
			continue
		}
		decoded++

		task := procfs.resolve(e)
		procfs.publish(reporter, false)
		if e.Kind == eventWorkspaceOpen {
			if ws != nil {
				pending := ws.receive(e, resolver, task, emit)
				// Arm once from the first pending read, never delay a
				// checkpoint or reset the deadline on every arrival.
				if input.batchDeadline == nil && pending {
					const wait = 5 * time.Millisecond
					if scanTimer == nil {
						scanTimer = time.NewTimer(wait)
					} else {
						scanTimer.Reset(wait)
					}
					input.batchDeadline = scanTimer.C
				}
			}
			continue
		}
		if states != nil && task.PID != 0 && task.PID != uint32(os.Getpid()) && e.Kind != eventExit && e.Kind != eventThreadExit {
			states.offer(stateTarget{pid: task.PID, tid: task.TID, start: e.ThreadStartNs, cgroup: e.CgroupId, triggeredAt: captureWallSample(e).timestamp()}, time.Now())
		}
		if opts.AutoTLS && task.PID != 0 && task.PID != uint32(os.Getpid()) && tlsDiscoveryEvent(e) {
			tlsWake.offer(task.PID, e.ProcessStartNs, e.Kind == eventExec, e.Kind == eventOpen || e.Kind == eventTLSDiscovery, time.Now())
		}
		if e.Kind == eventTLSDiscovery || e.Kind == eventStateHint {
			continue
		}
		if e.Kind == eventSSL || e.Kind == eventSSLRead || e.Kind == eventSSLCheckpoint {
			for _, msg := range reasm.Add(tlsChunk(e)) {
				emit(tlsMessageMap(msg, e, resolver, task))
			}
			reportTLSLoss(false)
			continue
		}
		if e.Kind == eventSSLReset || e.Kind == eventSSLRelease {
			c := tlsintent.Chunk{PID: e.Pid, Conn: e.Conn, ProcessStartNS: e.ProcessStartNs, Epoch: e.ConnEpoch}
			if e.Kind == eventSSLReset {
				reasm.Reset(c)
			} else {
				for _, msg := range reasm.Release(c) {
					emit(tlsMessageMap(msg, e, resolver, task))
				}
			}
			reportTLSLoss(false)
			continue
		}
		if e.Kind == eventExec {
			reasm.EndProcess(e.Pid, e.ProcessStartNs, true)
			reportTLSLoss(false)
		}
		if e.Kind == eventExit {
			if ws != nil && e.CgroupId != 0 {
				ws.flush(e.CgroupId, emit)
			}
			for _, msg := range reasm.EndProcess(e.Pid, e.ProcessStartNs, false) {
				emit(tlsMessageMap(msg, e, resolver, task))
			}
			reportTLSLoss(false)
		}
		if m := normalize(e, resolver, task); m != nil {
			emit(m)
		}
	}
}

func tlsDiscoveryEvent(e sensorbpfSensorEvent) bool {
	if e.Kind == eventExec || e.Kind == eventConnect || e.Kind == eventTLSDiscovery {
		return true
	}
	if e.Kind != eventOpen {
		return false
	}
	name := filepath.Base(string(bytes.TrimRight(e.Path[:], "\x00")))
	return strings.HasPrefix(name, "libssl.so") || strings.HasPrefix(name, "libssl-")
}

func tlsChunk(e sensorbpfSensorEvent) tlsintent.Chunk {
	dir := tlsintent.Request
	if e.Kind == eventSSLRead || (e.Kind == eventSSLCheckpoint && e.Dport == 1) {
		dir = tlsintent.Response
	}
	c := tlsintent.Chunk{PID: e.Pid, Conn: e.Conn, ProcessStartNS: e.ProcessStartNs, Epoch: e.ConnEpoch,
		Direction: dir, Checkpoint: e.Kind == eventSSLCheckpoint,
		Position: &tlsintent.ChunkPosition{StreamID: e.TlsStream, CallSequence: e.TlsCall,
			Offset: e.TlsOffset, TotalBytes: uint32(e.ExitCode)}}
	if !c.Checkpoint {
		c.Data = append([]byte(nil), e.Path[:min(e.Daddr, uint32(len(e.Path)))]...)
		c.Truncated = e.Dport == 1
	}
	return c
}

// tlsMessageMap turns a reassembled HTTP/1.1 LLM message into the normalized
// event map, reusing the last chunk's process/cgroup context.
func tlsMessageMap(msg tlsintent.Message, e sensorbpfSensorEvent, resolver *cgroupResolver, proc ...procTaskIDs) map[string]any {
	task := eventProcTask(e, proc)
	containerID := resolver.resolve(e.CgroupId)
	if containerID == "" && task.PID != 0 {
		containerID = resolver.forProcess(e, task.PID)
	}
	etype := "tls_write"
	if msg.Direction == tlsintent.Response {
		etype = "tls_read"
	}
	ev := map[string]any{
		"source":          "agentprov_ebpf",
		"pid":             e.Pid,
		"tgid":            e.Pid,
		"tid":             e.Tid,
		"ppid":            e.Ppid,
		"cgroup_id":       strconv.FormatUint(e.CgroupId, 10),
		"container_id":    containerID,
		"comm":            cstr(e.Comm[:]),
		"event_type":      etype,
		"data":            string(msg.Body),
		"length":          len(msg.Body),
		"protocol":        msg.Protocol,
		"headers_decoded": msg.DataKind == "" || msg.DataKind == tlsintent.DataHTTPBody,
	}
	captureWallSample(e).writeTo(ev)
	if msg.CaptureGap != "" {
		kind := msg.DataKind
		if kind == "" {
			kind = tlsintent.DataHTTPBody
		}
		capture := map[string]any{"rule": tlsintent.CaptureRule, "state": "incomplete", "reason": msg.CaptureGap, "data_kind": kind}
		if msg.Position != nil {
			capture["position"] = msg.Position
		}
		ev["capture"] = capture
		if kind != tlsintent.DataHTTPBody {
			ev["data"] = base64.StdEncoding.EncodeToString(msg.Body)
			ev["data_encoding"] = "base64"
		}
	}
	if msg.StreamID != 0 {
		ev["stream_id"] = msg.StreamID
	}
	if process := processInstance(msg.PID, msg.ProcessStartNS); process != "" && msg.Conn != 0 && msg.Epoch != 0 {
		id := sha256.Sum256([]byte(fmt.Sprintf("openssl:%s:%x:%d", process, msg.Conn, msg.Epoch)))
		ev["connection_id"] = fmt.Sprintf("tls-v1:%x", id)
	}
	if contentType := msg.Headers["content-type"]; contentType != "" {
		ev["content_type"] = contentType
	}
	if msg.Truncated {
		ev["truncated"] = true
	}
	if msg.Model != "" {
		ev["model"] = msg.Model
	}
	if msg.Endpoint != "" {
		ev["endpoint"] = msg.Endpoint
	}
	if msg.Direction == tlsintent.Request {
		ev["method"], ev["path"], ev["host"] = msg.Method, msg.Path, msg.Host
	} else {
		ev["status"] = msg.Status
	}
	addProcessIdentity(ev, e)
	addProcfsIdentity(ev, task)
	return ev
}

// watchDrops polls the kernel drop counter and emits a resource_pressure event
// whenever it grows, so downstream sees a coverage gap rather than missing data.
func watchDrops(m dropLookuper, emit func(any), done <-chan struct{}) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var last uint64
	poll := func() {
		var n uint64
		if err := m.Lookup(uint32(0), &n); err != nil || n <= last {
			return
		}
		emit(map[string]any{
			"source": "agentprov_ebpf", "event_type": "resource_pressure",
			"resource": "sensor_ringbuf", "signal": "event_drop",
			"dropped": n, "dropped_delta": n - last,
			"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		})
		last = n
	}
	for {
		select {
		case <-done:
			poll()
			return
		case <-ticker.C:
			poll()
		}
	}
}

// dropLookuper is the subset of *ebpf.Map used to read the drop counter (kept as
// an interface so the poller is unit-testable without a live map).
type dropLookuper interface {
	Lookup(key, valueOut any) error
}

// cgroupResolver maps the kernel-reported cgroup id (race-free, captured in
// kernel via bpf_get_current_cgroup_id) to a container id by directory inode.
// The container's cgroup directory outlives its short-lived processes, so this
// survives a process whose /proc entry is already gone by the time userspace
// drains the ring buffer - the failure mode of the previous /proc-only lookup.
type containerProcessKey struct {
	pid           uint32
	start, cgroup uint64
}
type containerProcessEntry struct {
	id string
	at time.Time
}

type cgroupResolver struct {
	processCache map[containerProcessKey]containerProcessEntry

	root            string
	kernelName      func(uint64) string
	mu              sync.RWMutex
	refreshMu       sync.Mutex
	byID            map[uint64]string
	seenAt          map[uint64]time.Time
	retention       time.Duration
	maxEntries      int
	lastRefresh     time.Time
	refreshInterval time.Duration
}

func newCgroupResolver() *cgroupResolver {
	return &cgroupResolver{
		root: "/sys/fs/cgroup", byID: map[uint64]string{},
		refreshInterval: time.Second,
	}
}

func configureCgroupResolver(resolver *cgroupResolver, objs *sensorbpfObjects) {
	resolver.kernelName = func(id uint64) string {
		var names [3 * 96]byte
		if objs.CgroupNames == nil || objs.CgroupNames.Lookup(id, &names) != nil {
			return ""
		}
		return string(names[:])
	}
}

// resolve returns the container id for a kernel cgroup id, refreshing the cache
// once on a miss (a newly seen container's cgroup dir appears between scans).
func (r *cgroupResolver) resolve(cgroupID uint64) string {
	if cgroupID == 0 {
		return ""
	}
	r.refreshIfDue()
	r.mu.RLock()
	id, ok := r.byID[cgroupID]
	r.mu.RUnlock()
	if ok {
		return id
	}
	if r.kernelName != nil {
		if name := r.kernelName(cgroupID); name != "" {
			id = dockerCgroupRe.FindString(name)
			// A captured host name is a valid empty result. Missing/failed map
			// reads remain uncached so later events can recover the identity.
			r.remember(cgroupID, id)
		}
	}
	return id
}

// remember retains a kernel-captured container name even after its cgroup and
// process have disappeared, while preserving the same cache entry budget.
func (r *cgroupResolver) remember(cgroupID uint64, containerID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byID == nil {
		r.byID = map[uint64]string{}
	}
	if r.seenAt == nil {
		r.seenAt = map[uint64]time.Time{}
	}
	limit := r.maxEntries
	if limit <= 0 {
		limit = 16384
	}
	if len(r.byID) >= limit {
		var oldest uint64
		var when time.Time
		for id, seen := range r.seenAt {
			if when.IsZero() || seen.Before(when) {
				oldest, when = id, seen
			}
		}
		delete(r.byID, oldest)
		delete(r.seenAt, oldest)
	}
	r.byID[cgroupID], r.seenAt[cgroupID] = containerID, time.Now()
}

// refreshIfDue bounds hierarchy scans. A node-wide sensor sees many host
// cgroups that can never map to a container; rescanning the complete hierarchy
// for every such event stalls ring-buffer consumption under normal K8s host
// activity. Unknown ids use the live /proc fallback until the next refresh.
func (r *cgroupResolver) refreshIfDue() {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	interval := r.refreshInterval
	if interval <= 0 {
		interval = time.Second
	}
	r.mu.RLock()
	last := r.lastRefresh
	r.mu.RUnlock()
	if !last.IsZero() && time.Since(last) < interval {
		return
	}
	r.refresh()
}

// refresh walks the cgroup v2 hierarchy and maps each container cgroup
// directory's inode (== the kernel cgroup id) to the 64-hex container id parsed
// from its name (docker-<id>.scope, cri-containerd-<id>.scope, kubepods/<id>...).
func (r *cgroupResolver) refresh() {
	next := map[uint64]string{}
	limit := r.maxEntries
	if limit <= 0 {
		limit = 16384
	}
	visited := 0
	_ = filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		visited++
		if len(next) >= limit || visited > 131072 {
			return fs.SkipAll
		}
		m := dockerCgroupRe.FindString(d.Name())
		if m == "" {
			return nil
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			next[uint64(st.Ino)] = m
		}
		return nil
	})
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	retention := r.retention
	if retention <= 0 {
		retention = 10 * time.Minute
	}
	seen := make(map[uint64]time.Time, len(next))
	for id := range next {
		seen[id] = now
	}
	// Keep recently departed cgroup identities for ring-buffer drain and late
	// informer correlation, with an explicit TTL and entry cap.
	oldIDs := make([]uint64, 0, len(r.byID))
	for id := range r.byID {
		if _, current := next[id]; !current && now.Sub(r.seenAt[id]) < retention {
			oldIDs = append(oldIDs, id)
		}
	}
	sort.Slice(oldIDs, func(i, j int) bool { return r.seenAt[oldIDs[i]].After(r.seenAt[oldIDs[j]]) })
	for _, id := range oldIDs {
		if len(next) >= limit {
			break
		}
		next[id], seen[id] = r.byID[id], r.seenAt[id]
	}
	r.byID, r.seenAt = next, seen
	r.lastRefresh = now
}

// A process-lifetime key prevents PID reuse from borrowing a cached identity.
// The one-second TTL permits later cgroup metadata to become visible, including
// misses. A hard cap bounds host activity without an ever-growing PID list.
func (r *cgroupResolver) forProcess(e sensorbpfSensorEvent, pid uint32) string {
	if e.ProcessStartNs == 0 {
		return containerIDForPID(pid)
	}
	key := containerProcessKey{pid, e.ProcessStartNs, e.CgroupId}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if cached, ok := r.processCache[key]; ok && now.Sub(cached.at) < time.Second {
		return cached.id
	}
	id := containerIDForPID(pid)
	if r.processCache == nil || len(r.processCache) >= 4096 {
		r.processCache = make(map[containerProcessKey]containerProcessEntry)
	}
	r.processCache[key] = containerProcessEntry{id, now}
	return id
}

// normalize maps a raw kernel event to the normalized telemetry schema consumed
// by `telemetry ingest` (container_id, cgroup_id, pid/tgid/ppid, source,
// event_type, payload). container_id is best-effort from /proc/<pid>/cgroup.
func normalize(e sensorbpfSensorEvent, resolver *cgroupResolver, proc ...procTaskIDs) map[string]any {
	if (e.Kind == eventOpen || e.Kind == eventSyscallResult && e.SyscallKind == eventOpen) && e.ExitCode == 1 && !sensitiveReadPath(cstr(e.Path[:])) {
		return nil
	}
	task := eventProcTask(e, proc)
	// Prefer the race-free cgroup-id -> container-id resolution; the /proc lookup
	// is a fallback for the live process and for hosts where the cgroup dir name
	// does not carry the id.
	containerID := resolver.resolve(e.CgroupId)
	if containerID == "" && task.PID != 0 {
		containerID = resolver.forProcess(e, task.PID)
	}
	ev := map[string]any{
		"source":       "agentprov_ebpf",
		"pid":          e.Pid,
		"tgid":         e.Pid,
		"tid":          e.Tid,
		"ppid":         e.Ppid,
		"cgroup_id":    strconv.FormatUint(e.CgroupId, 10),
		"container_id": containerID,
		"comm":         cstr(e.Comm[:]),
	}
	captureWallSample(e).writeTo(ev)
	addProcessIdentity(ev, e)
	addSyscallIdentity(ev, e)
	addProcfsIdentity(ev, task)
	switch e.SyscallNr {
	case unix.SYS_EXECVEAT:
		ev["syscall_name"], ev["dirfd"], ev["exec_flags"] = "execveat", e.Dirfd, e.OpFlags
	case unix.SYS_OPENAT2:
		ev["syscall_name"], ev["dirfd"] = "openat2", e.Dirfd
		// Decimal strings retain all 64 Linux ABI bits through JSON/JS replay.
		ev["open_flags"], ev["open_resolve"] = strconv.FormatUint(e.OpFlags, 10), strconv.FormatUint(e.OpenResolve, 10)
	}
	switch e.Kind {
	case eventFork:
		ev["event_type"] = "process_observed"
		ev["observation"] = "kernel_fork"
	case eventExec:
		ev["event_type"] = "execve"
		ev["path"] = cstr(e.Path[:])
		addExecArgs(ev, &e.Args, e.Daddr, e.Dport)
	case eventConnect:
		ev["event_type"] = "network_connect"
		ev["observation_stage"] = "attempt"
		addSocketDestination(ev, e)
	case eventOpen, eventSyscallResult:
		if e.Kind == eventSyscallResult && (e.SyscallKind == eventConnect || e.SyscallKind == eventExec) {
			ev["event_type"] = "syscall_result"
			if e.SyscallKind == eventConnect {
				addSocketDestination(ev, e)
			} else {
				if e.SyscallNr == unix.SYS_EXECVE {
					ev["syscall_name"] = "execve"
				}
				if requested := cstr(e.Path[:]); requested != "" && workspaceText(requested) {
					ev["path"], ev["path_observation"] = requested, "requested_executable_at_entry"
				}
			}
			addSyscallResult(ev, e)
			break
		}
		path := cstr(e.Path[:])
		mode := "write"
		if e.ExitCode == 1 {
			mode = "read"
		}
		// The kernel already dropped noise-prefix reads; here we keep only
		// sensitive reads (writes always pass). Non-sensitive reads are dropped
		// so the store stays focused on credential/secret access.
		if mode == "read" && !sensitiveReadPath(path) {
			return nil
		}
		// The open probe's read bit also covers path-only descriptors. Keep
		// their original attempt/result pairing without claiming byte access.
		const accessMask = unix.O_ACCMODE | unix.O_CREAT | unix.O_TRUNC
		if mode == "read" && e.OpFlags&(unix.O_PATH|accessMask) == unix.O_PATH {
			mode = "metadata"
			ev["operation"] = "file_lookup"
			ev["open_flags"] = strconv.FormatUint(e.OpFlags, 10)
		}
		ev["event_type"] = "file_open"
		ev["observation_stage"] = "attempt"
		ev["path"] = path
		ev["mode"] = mode
		if e.Dport == 1 {
			ev["path_observation"] = "syscall_exit_retry"
			ev["syscall_result"] = int64(e.Conn)
			if e.SyscallStartNs != 0 {
				addSyscallResult(ev, e)
			}
			if e.SyscallStartNs != 0 || mode == "metadata" {
				ev["observation_stage"] = "attempt_and_result"
			}
		}
		if e.Kind == eventSyscallResult {
			ev["event_type"] = "syscall_result"
			addSyscallResult(ev, e)
		}
	case eventExit, eventThreadExit:
		addExitResult(ev, e)
	case eventSetuid:
		if e.Daddr == 1 {
			ev["event_type"] = "setgid"
			ev["gid"] = e.ExitCode
		} else {
			ev["event_type"] = "setuid"
			ev["uid"] = e.ExitCode
		}
	case eventPtrace:
		ev["event_type"] = "ptrace"
		ev["request"] = e.ExitCode
		ev["target_pid"] = e.Daddr
	case eventRename:
		ev["event_type"] = "file_rename"
		ev["path"] = cstr(e.Path[:])
	case eventUnlink:
		ev["event_type"] = "file_unlink"
		ev["path"] = cstr(e.Path[:])
	case eventDNS:
		ev["event_type"] = "dns_query"
		if e.ExitCode > 0 {
			// raw DNS query bytes (UDP path); parse the qname
			n := int(e.ExitCode)
			if n > len(e.Path) {
				n = len(e.Path)
			}
			ev["host"] = dnsQName(e.Path[:n])
		} else {
			ev["host"] = cstr(e.Path[:]) // getaddrinfo hostname (string)
		}
	case eventSSL:
		ev["event_type"] = "tls_write"
		ev["data"] = cstr(e.Path[:]) // plaintext preview (first path[] bytes)
		ev["length"] = e.ExitCode
	case eventSSLRead:
		ev["event_type"] = "tls_read"
		ev["data"] = cstr(e.Path[:])
		ev["length"] = e.ExitCode
	default:
		ev["event_type"] = "unknown"
	}
	return ev
}

func addSocketDestination(ev map[string]any, e sensorbpfSensorEvent) {
	ev["dst_port"] = ntohs(e.Dport)
	if e.Family == unix.AF_INET6 {
		ev["address_family"], ev["dst_ip"] = "AF_INET6", netip.AddrFrom16(e.Addr6).String()
		if e.ScopeId != 0 {
			ev["scope_id"] = e.ScopeId
		}
	} else {
		ev["address_family"], ev["dst_ip"] = "AF_INET", ipv4(e.Daddr)
	}
}

// sensitiveReadPath positively matches the small set of paths whose READ is
// security-relevant (credential/secret/key files). The kernel forwards reads
// coarsely (noise prefixes dropped); this is the precise filter that decides
// which reads reach the store. Mirrors the policy engine's secret patterns and
// adds key/cred file markers.
// libcCandidates returns libc paths to try for the getaddrinfo uprobe: the
// explicit override first, then the common multiarch/system locations.
func libcCandidates(override string) []string {
	c := []string{}
	if override != "" {
		c = append(c, override)
	}
	return append(c,
		"/lib/aarch64-linux-gnu/libc.so.6",
		"/lib/x86_64-linux-gnu/libc.so.6",
		"/usr/lib/libc.so.6",
		"/lib/libc.so.6",
	)
}

// dnsQName parses the question name from a raw DNS query message (12-byte header
// then length-prefixed labels) into a dotted hostname, or "" if malformed.
func dnsQName(b []uint8) string {
	if len(b) < 13 {
		return ""
	}
	i := 12
	var sb strings.Builder
	for i < len(b) {
		l := int(b[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(b) {
			return ""
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		for j := 0; j < l; j++ {
			c := b[i+j]
			if c < 0x20 || c > 0x7e {
				return "" // not a printable hostname
			}
			sb.WriteByte(byte(c))
		}
		i += l
	}
	if sb.Len() == 0 {
		return ""
	}
	return sb.String()
}

// dockerCgroupRe extracts a 64-hex container id from a cgroup path line.
var dockerCgroupRe = regexp.MustCompile(`[0-9a-f]{64}`)

func containerIDForPID(pid uint32) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	if m := dockerCgroupRe.Find(data); m != nil {
		return string(m)
	}
	return ""
}

func ipv4(addr uint32) string {
	// addr is network byte order (big-endian) as read from the kernel.
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, addr)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func ntohs(p uint16) uint16 {
	return (p<<8)&0xff00 | p>>8
}

func cstr(b []uint8) string {
	if i := bytes.IndexByte(byteSlice(b), 0); i >= 0 {
		b = b[:i]
	}
	return string(byteSlice(b))
}

func byteSlice(b []uint8) []byte {
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = byte(v)
	}
	return out
}
