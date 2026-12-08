//go:build linux && (amd64 || arm64)

package sensor

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestDefaultReadScan(t *testing.T) {
	t.Run("single", func(t *testing.T) { checkDefaultScan(t, 1) })
	t.Run("siblings", func(t *testing.T) { checkDefaultScan(t, 4) })
}

func TestExplicitReadLimitsAndOtherProfilesRemainPerOperation(t *testing.T) {
	for _, opts := range []WorkspaceReadOptions{
		{Profile: WorkspaceBalanced, MaxEvents: 16384},
		{Profile: WorkspaceBalanced, SpreadOver: time.Minute},
		{Profile: WorkspaceSplit}, {Profile: WorkspaceCompact}, {Profile: WorkspaceAggregate}, {Profile: "legacy"},
	} {
		if newWorkspaceReadCapture(opts).batchReads {
			t.Fatalf("batched explicit or legacy settings: %+v", opts)
		}
	}
}

func TestPendingScanTimerDoesNotConsumeEvidence(t *testing.T) {
	hot := make(chan sensorbpfSensorEvent, 1)
	hot <- sensorbpfSensorEvent{Kind: eventExec, KtimeNs: 123}
	due := make(chan time.Time, 1)
	due <- time.Now()
	s := sensorInput{count: 2, batchDeadline: due}
	s.lanes[0].events = hot
	s.lanes[1].events = make(chan sensorbpfSensorEvent)
	if _, err := s.next(); err != errBatchDue || s.batchDeadline != nil {
		t.Fatalf("timer: %v", err)
	}
	if e, err := s.next(); err != nil || e.Kind != eventExec || e.KtimeNs != 123 {
		t.Fatalf("lost protected event: %v", err)
	}
}

func checkDefaultScan(t *testing.T, workers int) {
	const operations = 25725
	s := newWorkspaceReadCapture(WorkspaceReadOptions{Root: "/work"}.WithDefaults())
	s.capability = WorkspaceReadCapability{CgroupID: "23", MountID: 42, RunID: "scan", RootInode: "18"}
	r := newCgroupResolver()
	r.lastRefresh = time.Now()
	r.byID[23] = "abcd"
	e := sensorbpfSensorEvent{Kind: eventWorkspaceOpen, Pid: 200, Tid: 201, Ppid: 199, CgroupId: 23,
		ProcessStartNs: 800, ParentStartNs: 700, ThreadStartNs: 900, SyscallNr: unix.SYS_OPENAT, SyscallKind: eventOpen,
		Dirfd: -100, ScopeId: 42, SyscallResult: 5, RawExitStatus: unix.S_IFDIR, OpFlags: unix.O_DIRECTORY, Dport: 1}
	var physical, size, decoded int
	emit := func(v any) {
		row := v.(json.RawMessage)
		physical++
		size += len(row) + 1
		rows, err := ExpandWorkspaceBatch(row)
		if err != nil {
			t.Fatal(err)
		}
		if rows == nil {
			one, err := UnpackWorkspaceRow(row)
			if err != nil {
				t.Fatal(err)
			}
			rows = [][]byte{one}
		}
		for _, data := range rows {
			var m struct {
				PID    int    `json:"pid"`
				ID     string `json:"operation_id"`
				Start  string `json:"syscall_start_ns"`
				Inode  string `json:"workspace_file_inode"`
				Result int    `json:"syscall_result"`
			}
			if err := json.Unmarshal(data, &m); err != nil || m.PID != 200+decoded%workers || m.ID == "" || m.Start != strconv.Itoa(1000000+decoded*1000) ||
				m.Inode != strconv.Itoa(decoded+1) || m.Result != 5 {
				t.Fatalf("altered operation %d: %+v: %v", decoded, m, err)
			}
			decoded++
		}
	}
	for i := range operations {
		e.Pid = uint32(200 + i%workers)
		e.Tid = e.Pid
		e.ProcessStartNs = 800 + uint64(i%workers)
		e.ThreadStartNs = e.ProcessStartNs
		name := fmt.Sprintf("module%05d", i)
		e.Daddr = uint32(len(name) + 1)
		copy(e.Args[:], name)
		copy(e.Path[:], name)
		e.Conn = uint64(i + 1)
		e.SyscallStartNs = uint64(1000000 + i*1000)
		e.KtimeNs = e.SyscallStartNs + 300
		s.capture(e, r, procTaskIDs{}, emit)
	}
	s.flushScan(emit)
	t.Logf("retained=%d wire_records=%d wire_bytes=%d dropped_count=%d dropped_bytes=%d", s.kept, physical, size, s.eventBudget, s.byteBudget)
	if s.kept != operations || decoded != operations || uint64(physical) != s.wireRecords || physical > s.config.MaxEvents || size > s.config.MaxBytes || uint64(size) != s.bytes {
		t.Fatal("directory scan did not fit the default stream")
	}
}
