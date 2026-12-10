//go:build darwin

package runtimehandoff

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func currentNativeTID() uint64 {
	// SYS_THREAD_SELFID (372 on macOS) returns the unique kernel Mach thread ID.
	tid, _, _ := syscall.Syscall(syscall.SYS_THREAD_SELFID, 0, 0, 0)
	return uint64(tid)
}

func monotonicNowNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}

func openAppendNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
}
