//go:build !linux

package record

import (
	"fmt"
	"os"
)

func OpenRecoveredScope(_ ExecutionScope) (*RecoveredScope, error) {
	return nil, fmt.Errorf("kernel scope recovery requires Linux cgroup v2")
}

func OpenOwnedScopeCgroup(_ ExecutionScope) (*os.File, error) {
	return nil, fmt.Errorf("owned cgroup descriptors require Linux cgroup v2")
}
