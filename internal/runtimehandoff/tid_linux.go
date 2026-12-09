//go:build linux

package runtimehandoff

import "golang.org/x/sys/unix"

func currentNativeTID() uint64 {
	return uint64(unix.Gettid())
}

func monotonicNowNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}
