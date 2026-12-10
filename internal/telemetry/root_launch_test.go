package telemetry

import (
	"fmt"
	"testing"
)

func TestControlledSpawnRequiresSameKernelLifetime(t *testing.T) {
	const boot = "49e77a65-bb42-4e91-8e7d-6a9be2c7b3f1"
	s := SpawnIdentity{StartEventID: "s", HostID: "node-a", BootID: boot, PID: 42, Before: 100, After: 110}
	for _, tc := range []struct {
		name, host, boot, observation string
		pid, birth, fork              int
		want                          bool
	}{
		{"root", "node-a", boot, "kernel_fork", 42, 102, 104, true},
		{"previous PID lifetime", "node-a", boot, "kernel_fork", 42, 90, 102, false},
		{"same PID after return", "node-a", boot, "kernel_fork", 42, 112, 114, false},
		{"other process", "node-a", boot, "kernel_fork", 43, 102, 104, false},
		{"other host", "node-b", boot, "kernel_fork", 42, 102, 104, false},
		{"other boot", "node-a", "22222222-3333-4444-8888-123456789abc", "kernel_fork", 42, 102, 104, false},
		{"sampling", "node-a", boot, "procfs", 42, 102, 104, false},
		{"invalid fork clock", "node-a", boot, "kernel_fork", 42, 103, 102, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := map[string]any{"observation": tc.observation, "host_id": tc.host, "boot_id": tc.boot,
				"process_start_ns": fmt.Sprint(tc.birth), "monotonic_ns": fmt.Sprint(tc.fork),
				"process_instance_id": fmt.Sprintf("%s:%d:%d", tc.boot, tc.pid, tc.birth)}
			got := s.matchBirth("f", raw)
			if (got != nil) != tc.want {
				t.Fatalf("unexpected root receipt: %+v", got)
			}
		})
	}
}
