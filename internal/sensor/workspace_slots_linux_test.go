//go:build linux && (amd64 || arm64)

package sensor

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
)

type slotFrame struct {
	pid     uint32
	n       int
	missing bool
}

type slotFixture struct {
	*budgetProbe
	next     int
	expected map[string]sensorbpfSensorEvent
	frames   []slotFrame
}

func newSlotFixture(t *testing.T) *slotFixture {
	f := &slotFixture{budgetProbe: newBudgetProbe(t), expected: make(map[string]sensorbpfSensorEvent)}
	// Start after the protected prefixes without spending the test warming up readers.
	s := f.s
	s.bytes, s.missingBytes = uint64(s.config.MaxBytes/8), uint64(s.config.MissingMaxBytes/8)
	s.openReserve.kept, s.lookupReserve.kept = make(map[readProcess]uint8), make(map[readProcess]uint8)
	return f
}

func (f *slotFixture) add(worker int, generation uint64, missing bool) {
	e, rel := budgetEvent(f.next, missing)
	f.next++
	e.Pid += uint32(worker)
	e.Tid = e.Pid
	e.ProcessStartNs += uint64(worker) + generation*100
	e.ThreadStartNs = e.ProcessStartNs
	key := readProcess{e.Pid, e.ProcessStartNs}
	f.s.openReserve.kept[key], f.s.lookupReserve.kept[key] = readReserveInitial, readReserveInitial
	f.expected[rel] = e
	f.s.capture(e, f.r, procTaskIDs{}, f.deliver)
}

func (f *slotFixture) deliver(value any) {
	f.t.Helper()
	raw := value.(json.RawMessage)
	rows, err := ExpandWorkspaceBatch(raw)
	if err != nil {
		f.t.Fatal(err)
	}
	if rows == nil {
		one, err := UnpackWorkspaceRow(raw)
		if err != nil {
			f.t.Fatal(err)
		}
		rows = [][]byte{one}
	}
	var frame slotFrame
	var previous uint64
	for _, row := range rows {
		var r budgetRead
		if err := json.Unmarshal(row, &r); err != nil {
			f.t.Fatal(err)
		}
		e, ok := f.expected[r.Relative]
		if !ok || r.PID != e.Pid || r.TID != e.Tid || r.Result != e.SyscallResult ||
			r.Start != strconv.FormatUint(e.SyscallStartNs, 10) || r.End != strconv.FormatUint(e.KtimeNs, 10) ||
			r.Process != fmt.Sprintf("%s:%d:%d", sensorBootID(), e.Pid, e.ProcessStartNs) || e.SyscallStartNs <= previous {
			f.t.Fatalf("unexpected operation: %+v", r)
		}
		previous = e.SyscallStartNs
		delete(f.expected, r.Relative)
		frame = slotFrame{r.PID, len(rows), r.Schema == WorkspaceMissingSchema}
	}
	f.frames = append(f.frames, frame)
}

func TestWorkspaceInterleavedSlotBoundary(t *testing.T) {
	f := newSlotFixture(t)
	for round := 0; round < 3; round++ {
		for worker := 0; worker < 4; worker++ {
			for range 3 {
				f.add(worker, 0, false)
			}
		}
		f.add(4, 0, true)
	}
	if len(f.frames) != 0 {
		t.Fatalf("interleaved readers prematurely wrote %d frames", len(f.frames))
	}
	f.s.flushScan(f.deliver)
	want := []slotFrame{{200, 9, false}, {201, 9, false}, {202, 9, false}, {203, 9, false}, {204, 3, true}}
	if len(f.frames) != len(want) || len(f.expected) != 0 {
		t.Fatalf("boundary frames=%v pending=%d", f.frames, len(f.expected))
	}
	for i := range want {
		if f.frames[i] != want[i] {
			t.Fatalf("frames=%v", f.frames)
		}
	}
	f.add(0, 1, false)
	f.s.flushScan(f.deliver)
	if len(f.expected) != 0 || f.frames[len(f.frames)-1] != (slotFrame{200, 1, false}) {
		t.Fatal("post-boundary tail not delivered separately")
	}
}

func TestWorkspaceScanLRUEviction(t *testing.T) {
	f := newSlotFixture(t)
	for _, worker := range []int{0, 1, 2, 3, 0, 4} {
		f.add(worker, 0, false)
	}
	if len(f.frames) != 1 || f.frames[0] != (slotFrame{201, 1, false}) {
		t.Fatalf("eviction frames=%v", f.frames)
	}
	f.s.flushScan(f.deliver)
	if len(f.expected) != 0 {
		t.Fatalf("remaining operations: %d", len(f.expected))
	}
}

func TestWorkspaceSlotsPIDReuseAndPoolSwitch(t *testing.T) {
	f := newSlotFixture(t)
	f.add(0, 0, false)
	f.add(1, 0, false)
	f.add(0, 0, false)
	f.add(0, 1, false)
	f.add(0, 1, true)
	f.add(2, 0, false)
	f.add(0, 1, false)
	want := []slotFrame{{200, 2, false}, {200, 1, false}, {200, 1, true}}
	if len(f.frames) != len(want) {
		t.Fatalf("generation or pool switch: %v", f.frames)
	}
	for i := range want {
		if f.frames[i] != want[i] {
			t.Fatalf("frames=%v", f.frames)
		}
	}
	f.s.flushScan(f.deliver)
	if len(f.expected) != 0 || f.s.pendingScans != 0 {
		t.Fatal("dirty slots after drain")
	}
}
