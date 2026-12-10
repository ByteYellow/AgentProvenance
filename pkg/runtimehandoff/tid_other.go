//go:build !linux && !darwin

package runtimehandoff

import (
	"os"
	"time"
)

var startRef = time.Now()

func currentNativeTID() uint64 { return 0 }

func monotonicNowNS() uint64 {
	return uint64(time.Since(startRef).Nanoseconds()) + 1
}

func openAppendNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
}
