//go:build linux

package record

import (
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

func startCommand(cmd *exec.Cmd, scope *ExecutionScope, observe bool) error {
	if !observe || scope.RecoveryAnchor == nil {
		return cmd.Start()
	}
	// The sensor uses initial-namespace PIDs and kernel monotonic time. Until
	// both can be translated, other namespaces get the existing scope evidence.
	// These inode IDs are PROC_PID_INIT_INO and PROC_TIME_INIT_INO in Linux.
	pidNS, _ := os.Readlink("/proc/self/ns/pid")
	timeNS, _ := os.Readlink("/proc/self/ns/time")
	if pidNS != "pid:[4026531836]" || timeNS != "time:[4026531834]" {
		return cmd.Start()
	}
	machine, _ := os.ReadFile("/proc/1/root/etc/machine-id")
	host := strings.ToLower(strings.TrimSpace(string(machine)))
	if host == "" {
		return cmd.Start()
	}
	var before, after unix.Timespec
	first := unix.ClockGettime(unix.CLOCK_MONOTONIC, &before)
	err := cmd.Start()
	last := unix.ClockGettime(unix.CLOCK_MONOTONIC, &after)
	if err == nil && first == nil && last == nil && before.Nano() > 0 && after.Nano() >= before.Nano() {
		scope.SpawnWindow = &SpawnWindow{HostID: host, Before: uint64(before.Nano()), After: uint64(after.Nano())}
	}
	return err
}
