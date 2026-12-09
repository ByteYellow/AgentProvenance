//go:build linux && (amd64 || arm64)

package sensor

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type budgetRead struct {
	ID       string `json:"operation_id"`
	Start    string `json:"syscall_start_ns"`
	End      string `json:"monotonic_ns"`
	Duration string `json:"syscall_duration_ns"`
	Process  string `json:"process_instance_id"`
	Thread   string `json:"thread_instance_id"`
	PID      uint32 `json:"pid"`
	TID      uint32 `json:"tid"`
	Kind     string `json:"event_type"`
	Schema   string `json:"workspace_capture"`
	Outcome  string `json:"syscall_outcome"`
	Result   int64  `json:"syscall_result"`
	Errno    int    `json:"errno"`
	File     string `json:"workspace_file_inode"`
	Parent   string `json:"workspace_parent_inode"`
	Type     string `json:"workspace_object_type"`
	Path     string `json:"path"`
	Relative string `json:"workspace_relative_path"`
	Run      string `json:"workspace_capture_run_id"`
	Root     string `json:"workspace_root_inode"`
	Mount    uint32 `json:"workspace_mount_id"`
	Cgroup   string `json:"cgroup_id"`
}

type budgetPool struct{ ops, lines, bytes int }

type budgetProbe struct {
	t             *testing.T
	s             *workspaceReadCapture
	r             *cgroupResolver
	want          map[string]budgetRead
	last          uint64
	open, missing budgetPool
}

func newBudgetProbe(t *testing.T, args ...string) *budgetProbe {
	t.Helper()
	var opts WorkspaceReadOptions
	flags := flag.NewFlagSet("workspace", flag.ContinueOnError)
	opts.RegisterFlags(flags)
	if err := flags.Parse(args); err != nil {
		t.Fatal(err)
	}
	opts.Root, opts.RunID, opts.Cgroup = "/work", "budget-test", "/synthetic-cgroup"
	s := newWorkspaceReadCapture(opts.WithDefaults())
	s.capability = WorkspaceReadCapability{RunID: opts.RunID, CgroupID: "23", RootInode: "18", MountID: 42}
	r := newCgroupResolver()
	r.lastRefresh = time.Now()
	r.refreshInterval = time.Hour
	r.byID[23] = "abcd"
	return &budgetProbe{t: t, s: s, r: r, want: make(map[string]budgetRead)}
}

func budgetEvent(i int, missing bool) (sensorbpfSensorEvent, string) {
	start := uint64(1000000 + i*1000)
	e := sensorbpfSensorEvent{Kind: eventWorkspaceOpen, Pid: 200, Tid: 201, Ppid: 199,
		ProcessStartNs: 800, ThreadStartNs: 900, ParentStartNs: 700, CgroupId: 23, ScopeId: 42,
		SyscallKind: eventOpen, SyscallNr: unix.SYS_OPENAT, Dirfd: -100, SyscallStartNs: start, KtimeNs: start + uint64(300+i%7),
		RawExitStatus: unix.S_IFREG, SyscallResult: int64(3 + i%11), Conn: uint64(50 + i), Dport: 1}
	leaf := fmt.Sprintf("module%05d.go", i)
	copy(e.Comm[:], "reader")
	copy(e.Path[:], leaf)
	component, rel := leaf, leaf
	if missing {
		component, rel = "modules", "modules/"+leaf
		e.RawExitStatus, e.SyscallResult, e.Conn = unix.S_IFDIR, -int64(unix.ENOENT), 45
	}
	e.Daddr = uint32(copy(e.Args[:], component) + 1)
	return e, rel
}

// An empty expected path marks an input which must never reach the wire.
func (p *budgetProbe) send(e sensorbpfSensorEvent, rel string) {
	if rel != "" {
		start := strconv.FormatUint(e.SyscallStartNs, 10)
		thread := fmt.Sprintf("%s:%d:%d", sensorBootID(), e.Tid, e.ThreadStartNs)
		row := budgetRead{ID: fmt.Sprintf("syscall-v1:%s:%d:%d:%s", thread, e.Pid, e.ProcessStartNs, start),
			Start: start, End: strconv.FormatUint(e.KtimeNs, 10), Duration: strconv.FormatUint(e.KtimeNs-e.SyscallStartNs, 10),
			PID: e.Pid, TID: e.Tid, Thread: thread, Process: fmt.Sprintf("%s:%d:%d", sensorBootID(), e.Pid, e.ProcessStartNs),
			Relative: rel, Path: "/work/" + rel, Run: "budget-test", Root: "18", Mount: 42, Cgroup: "23", Result: e.SyscallResult}
		if e.SyscallResult < 0 {
			row.Kind, row.Schema, row.Outcome, row.Errno, row.Parent = "syscall_result", WorkspaceMissingSchema, "failure", int(unix.ENOENT), strconv.FormatUint(e.Conn, 10)
		} else {
			row.Kind, row.Schema, row.Outcome, row.Type, row.File = "file_open", WorkspaceOpenSchema, "success", "regular_file", strconv.FormatUint(e.Conn, 10)
		}
		p.want[start] = row
	}
	p.s.capture(e, p.r, procTaskIDs{}, p.emit)
}

func (p *budgetProbe) emit(v any) {
	line := v.(json.RawMessage)
	rows, err := ExpandWorkspaceBatch(line)
	if err != nil {
		p.t.Fatalf("expand workspace batch: %v", err)
	}
	if rows == nil {
		raw, err := UnpackWorkspaceRow(line)
		if err != nil {
			p.t.Fatal(err)
		}
		rows = [][]byte{raw}
	}
	var first budgetRead
	for i, raw := range rows {
		var got budgetRead
		if err := json.Unmarshal(raw, &got); err != nil {
			p.t.Fatal(err)
		}
		want, ok := p.want[got.Start]
		if !ok || got != want {
			p.t.Fatalf("unexpected, duplicate or altered operation: want %+v, got %+v", want, got)
		}
		ns, _ := strconv.ParseUint(got.Start, 10, 64)
		if ns <= p.last {
			p.t.Fatalf("operation reordered: %d after %d", ns, p.last)
		}
		p.last = ns
		delete(p.want, got.Start)
		if i == 0 {
			first = got
		} else if got.Schema != first.Schema || got.Process != first.Process {
			p.t.Fatalf("frame crossed pool or process lifetime at %d", ns)
		}
	}
	pool := &p.open
	if first.Schema == WorkspaceMissingSchema {
		pool = &p.missing
	}
	pool.ops += len(rows)
	pool.lines++
	pool.bytes += len(line) + 1
}

func (p *budgetProbe) flush() {
	p.s.flushScan(p.emit)
	if uint64(p.open.ops) != p.s.kept || uint64(p.open.bytes) != p.s.bytes ||
		uint64(p.missing.ops) != p.s.missingKept || uint64(p.missing.bytes) != p.s.missingBytes {
		p.t.Fatalf("wire/ledger mismatch: open=%+v vs %d/%d; missing=%+v vs %d/%d",
			p.open, p.s.kept, p.s.bytes, p.missing, p.s.missingKept, p.s.missingBytes)
	}
}

func TestWorkspaceShortBatchEncoding(t *testing.T) {
	for _, missing := range []bool{false, true} {
		p := newBudgetProbe(t)
		for i := range 2500 {
			p.send(budgetEvent(i, missing))
		}
		p.flush()
		next := 2500
		for _, n := range []int{2, 3, 4, 5} {
			for range n {
				p.send(budgetEvent(next, missing))
				next++
			}
			prefix := columnPrefix
			if !missing && n <= 4 {
				prefix = batchPrefix
			}
			frames := 0
			p.s.flushScan(func(v any) {
				frames++
				if !bytes.HasPrefix(v.(json.RawMessage), []byte(prefix)) {
					t.Errorf("missing=%t n=%d: expected %s", missing, n, prefix)
				}
				p.emit(v)
			})
			if frames != 1 || len(p.want) != 0 {
				t.Fatalf("missing=%t n=%d: frames=%d pending=%d", missing, n, frames, len(p.want))
			}
		}
		p.flush()
	}
}

func TestWorkspaceBudgetBatchENOENTCapacity(t *testing.T) {
	const limit, budget, hotLimit = 16384, 4 << 20, 16384 * 7 / 8
	p := newBudgetProbe(t)
	if p.s.config.MaxEvents != limit || p.s.config.MissingMaxBytes != budget {
		t.Fatal("expected the implicit balanced lookup budget")
	}
	logPhase := func(name string, want, denied int) {
		p.flush()
		t.Logf("%s: kept=%d wire_lines=%d wire_bytes=%d count_excluded=%d byte_excluded=%d",
			name, p.missing.ops, p.missing.lines, p.missing.bytes, p.s.missingEventBudget, p.s.missingByteBudget)
		if p.missing.ops != want || p.missing.bytes > budget || p.s.missingEventBudget != uint64(denied) || p.s.missingByteBudget != 0 {
			t.Errorf("%s: want %d operations within 4 MiB, %d count exclusions, zero byte exclusions", name, want, denied)
		}
	}
	for i := range 14000 {
		p.send(budgetEvent(i, true))
	}
	logPhase("one lifetime / 14000", 14000, 0)
	for i := 14000; i < 16000; i++ {
		p.send(budgetEvent(i, true))
	}
	logPhase("one lifetime / 16000", hotLimit, 16000-hotLimit)
	// Reuse the same PID in 52 later lifetimes, each entitled to its first 32.
	for i := range 16000 - hotLimit {
		e, rel := budgetEvent(16000+i, true)
		e.ProcessStartNs += uint64(i/32 + 1)
		e.ThreadStartNs += uint64(i/32 + 1)
		p.send(e, rel)
	}
	logPhase("late lifetimes / 16000 retained", 16000, 16000-hotLimit)
	p.send(budgetEvent(18000, false))
	p.flush()
	if p.open.ops != 1 {
		t.Fatal("lookup pressure consumed the ordinary pool")
	}
}

func TestWorkspaceBudgetBatchSeparatePools(t *testing.T) {
	p := newBudgetProbe(t)
	i := 0
	// Warm both streams, then switch between them with partial batches pending.
	for group, n := range []int{2105, 2105, 7, 7, 7, 7} {
		for range n {
			p.send(budgetEvent(i, group%2 == 1))
			i++
		}
	}
	p.flush()
	if p.open.ops != 2119 || p.missing.ops != 2119 {
		t.Fatalf("mixed scan lost reads: open=%+v missing=%+v", p.open, p.missing)
	}
}

func TestWorkspaceReadSingletonDeadline(t *testing.T) {
	for _, lane := range []string{"open", "missing"} {
		t.Run(lane, func(t *testing.T) {
			p := newBudgetProbe(t)
			for i := range 2500 {
				p.send(budgetEvent(i, lane == "missing"))
			}
			p.flush()
			p.send(budgetEvent(2500, lane == "missing"))
			if len(p.want) != 1 {
				t.Fatal("expected a single pending read above the high-water mark")
			}

			hot := make(chan sensorbpfSensorEvent, 2)
			hot <- sensorbpfSensorEvent{Kind: eventExec, KtimeNs: 123}
			input := sensorInput{count: 2, batchDeadline: time.After(5 * time.Millisecond)}
			input.lanes[0].events = hot
			input.lanes[1].events = make(chan sensorbpfSensorEvent)
			guard := time.AfterFunc(3*time.Second, func() { hot <- sensorbpfSensorEvent{} })
			defer guard.Stop()
			var frames, protected int
			for range 2 {
				e, err := input.next()
				switch {
				case err == errBatchDue:
					p.s.flushScan(func(v any) {
						row := v.(json.RawMessage)
						if !bytes.HasPrefix(row, []byte(framePrefix)) {
							t.Fatal("high-water singleton was not a v1 dictionary frame")
						}
						frames++
						p.emit(v)
					})
				case err == nil && e.Kind == eventExec && e.KtimeNs == 123:
					protected++
				default:
					t.Fatalf("unexpected input kind=%d: %v", e.Kind, err)
				}
			}
			if frames != 1 || protected != 1 || len(p.want) != 0 || input.batchDeadline != nil {
				t.Fatalf("frames=%d protected=%d pending=%d", frames, protected, len(p.want))
			}
			p.flush()
		})
	}
}

func TestWorkspaceBudgetBatchExplicitLimits(t *testing.T) {
	p := newBudgetProbe(t, "--workspace-read-max-events=64")
	for i := range 80 {
		p.send(budgetEvent(i, true))
	}
	for i := 80; i < 160; i++ {
		p.send(budgetEvent(i, false))
	}
	p.flush()
	if p.open.ops != 64 || p.missing.ops != 64 || p.s.eventBudget != 16 || p.s.missingEventBudget != 16 {
		t.Fatalf("per-operation limits: open=%+v missing=%+v count_excluded=%d/%d", p.open, p.missing, p.s.eventBudget, p.s.missingEventBudget)
	}
	p = newBudgetProbe(t, "--workspace-read-missing-max-bytes=4096")
	for i := range 256 {
		p.send(budgetEvent(i, true))
	}
	p.send(budgetEvent(256, false))
	p.flush()
	if p.missing.ops == 0 || p.missing.bytes > 4096 || p.s.missingByteBudget != uint64(256-p.missing.ops) || p.s.missingByteBudget == 0 || p.open.ops != 1 {
		t.Fatalf("explicit byte limit: missing=%+v byte_excluded=%d open=%+v", p.missing, p.s.missingByteBudget, p.open)
	}
}

func TestWorkspaceBudgetBatchPrivacyIdentity(t *testing.T) {
	p := newBudgetProbe(t, "--workspace-read-exclude=hidden")
	for i := range 2501 {
		p.send(budgetEvent(i, true))
	}
	for i := range 5 {
		e, _ := budgetEvent(2501+i, true)
		switch i {
		case 0: // The raw argument is private even if its final component is not.
			clear(e.Path[:])
			copy(e.Path[:], ".ssh/plain")
		case 1:
			clear(e.Args[:])
			e.Daddr = uint32(copy(e.Args[:], "hidden") + 1)
		case 2:
			e.CgroupId++
		case 3:
			e.ScopeId++
		case 4:
			e.ThreadStartNs = 0
		}
		p.send(e, "")
	}
	for i := 2506; i < 2541; i++ {
		e, rel := budgetEvent(i, true)
		e.ProcessStartNs++
		e.ThreadStartNs++
		p.send(e, rel)
	}
	p.send(budgetEvent(2541, false))
	p.send(budgetEvent(2542, true))
	p.flush()
	if p.s.privacy != 2 || p.s.malformed != 3 || p.missing.ops != 2537 || p.open.ops != 1 {
		t.Fatalf("privacy=%d malformed=%d missing=%+v open=%+v", p.s.privacy, p.s.malformed, p.missing, p.open)
	}
}
