package sensor

import (
	"context"
	"errors"
	"os"
	"sync"
)

var ErrWorkspaceReadsUnavailable = errors.New("executor workspace read capture is unavailable")

type workspaceEnroll func(context.Context, string, string, string, *os.File) (WorkspaceReadCapability, func() (map[string]any, error), error)

// WorkspaceReadScopes connects one native executor to its running Sensor.
// Enrollment accepts only an already owned cgroup descriptor, not a PID.
type WorkspaceReadScopes struct {
	mu     sync.Mutex
	enroll workspaceEnroll
}

func (s *WorkspaceReadScopes) bind(enroll workspaceEnroll) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enroll != nil {
		return errors.New("workspace scopes already belong to a sensor")
	}
	s.enroll = enroll
	return nil
}

func (s *WorkspaceReadScopes) unbind() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enroll = nil
}

// The returned close function is idempotent. At normal completion, call it
// after draining the checkpoint so its accounting includes queued records.
func (s *WorkspaceReadScopes) Enroll(ctx context.Context, runID, root, cgroupID string, cgroup *os.File) (WorkspaceReadCapability, func() (map[string]any, error), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return WorkspaceReadCapability{}, nil, err
	}
	if s.enroll == nil {
		return WorkspaceReadCapability{}, nil, ErrWorkspaceReadsUnavailable
	}
	return s.enroll(ctx, runID, root, cgroupID, cgroup)
}
