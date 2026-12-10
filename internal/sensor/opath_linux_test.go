//go:build linux && (amd64 || arm64)

package sensor

import (
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSensitiveOPathPreservesEntryResultAndRetry(t *testing.T) {
	for _, nr := range []int64{unix.SYS_OPENAT, unix.SYS_OPENAT2} {
		e := sensorbpfSensorEvent{Kind: eventOpen, SyscallKind: eventOpen, SyscallNr: nr, ExitCode: 1,
			OpFlags: unix.O_PATH | unix.O_CLOEXEC, Dirfd: -100, Pid: 41, Tid: 42,
			ProcessStartNs: 10, ThreadStartNs: 20, SyscallStartNs: 100, KtimeNs: 110}
		copy(e.Path[:], "/work/.env")
		if nr == unix.SYS_OPENAT2 {
			e.OpFlags |= 1 << 60 // retain the full ABI value even on a failed openat2
			e.OpenResolve = 8
		}
		r := newCgroupResolver()
		entry := normalize(e, r)
		e.Kind, e.KtimeNs = eventSyscallResult, 150
		e.SyscallResult = -2
		result := normalize(e, r)
		e.Kind, e.Dport, e.Conn = eventOpen, 1, uint64(e.SyscallResult)
		retry := normalize(e, r)
		for stage, row := range map[string]map[string]any{"attempt": entry, "result": result, "attempt_and_result": retry} {
			want := "file_open"
			if stage == "result" {
				want = "syscall_result"
			}
			if row["event_type"] != want || row["observation_stage"] != stage || row["mode"] != "metadata" ||
				row["operation"] != "file_lookup" || row["open_flags"] != strconv.FormatUint(e.OpFlags, 10) ||
				row["path"] != "/work/.env" || row["operation_id"] == nil || row["operation_id"] != entry["operation_id"] {
				t.Fatalf("nr=%d stage=%s: lost lookup evidence: %+v", nr, stage, row)
			}
			if nr == unix.SYS_OPENAT2 && (row["open_resolve"] != "8" || row["dirfd"] != int32(-100)) {
				t.Fatalf("lost openat2 parameters: %+v", row)
			}
			if stage != "attempt" && (row["syscall_result"] != int64(-2) || row["errno"] != int64(2) || row["syscall_duration_ns"] != "50") {
				t.Fatalf("lost lookup outcome: %+v", row)
			}
		}
		if entry["syscall_result"] != nil || retry["path_observation"] != "syscall_exit_retry" {
			t.Fatalf("mixed entry and retry: %+v %+v", entry, retry)
		}
		e.SyscallStartNs = 0
		short := normalize(e, r)
		if short["observation_stage"] != "attempt_and_result" || short["syscall_result"] != int64(-2) || short["syscall_duration_ns"] != nil {
			t.Fatalf("retry without starting clock: %+v", short)
		}
	}
}

func TestSensitiveOPathKeepsFilterAndWriteBoundary(t *testing.T) {
	r := newCgroupResolver()
	e := sensorbpfSensorEvent{Kind: eventOpen, SyscallKind: eventOpen, ExitCode: 1, OpFlags: unix.O_PATH}
	copy(e.Path[:], "/work/ordinary")
	for _, kind := range []uint32{eventOpen, eventSyscallResult} {
		e.Kind = kind
		if row := normalize(e, r); row != nil {
			t.Fatalf("ordinary path escaped filter: %+v", row)
		}
	}
	clear(e.Path[:])
	copy(e.Path[:], "/work/.env")
	e.Kind = eventOpen
	for _, bits := range []uint64{unix.O_WRONLY, unix.O_RDWR, unix.O_CREAT, unix.O_TRUNC} {
		e.OpFlags, e.ExitCode = unix.O_PATH|bits, 0
		if row := normalize(e, r); row["mode"] != "write" || row["operation"] == "file_lookup" {
			t.Fatalf("write flags %#x downgraded: %+v", bits, row)
		}
		e.ExitCode = 1
		if row := normalize(e, r); row["mode"] == "metadata" {
			t.Fatalf("conflicting flags %#x accepted as metadata", bits)
		}
	}
}
