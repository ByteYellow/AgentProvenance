//go:build !linux && !darwin

package runtimehandoff

import "time"

var startRef = time.Now()

func currentNativeTID() uint64 { return 0 }

func monotonicNowNS() uint64 {
	return uint64(time.Since(startRef).Nanoseconds()) + 1
}
