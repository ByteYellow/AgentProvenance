// Package uvhandoff observes a cooperative, bounded libuv worker epoch. It is
// opt-in and never searches for processes, images, marker libraries or files.
package uvhandoff

import (
	"errors"
	"fmt"
	"strings"
)

var (
	ErrUnsupported = errors.New("unsupported libuv handoff profile")
	ErrUnavailable = errors.New("libuv handoff observation unavailable")
	ErrIncomplete  = errors.New("incomplete libuv handoff epoch")
)

// StartTicks is field 22 from the authorized process's /proc/PID/stat.
// File is one existing regular file directly inside Workspace, not a pattern.
type Scope struct {
	RunID, BootID, Workspace, File, Marker string
	PID                                    int
	StartTicks                             uint64
	// Optional trusted dispatch receipts fixed before the workload is released.
	Dispatches []Dispatch
}

type Dispatch struct {
	Token      uint32
	ToolCallID string
}

func dispatchIndex(entries []Dispatch) (map[uint32]string, error) {
	if len(entries) > 1024 {
		return nil, errors.New("too many dispatch receipts")
	}
	index := make(map[uint32]string, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, d := range entries {
		if d.Token == 0 || d.Token == ^uint32(0) || d.ToolCallID == "" || len(d.ToolCallID) > 256 ||
			strings.TrimSpace(d.ToolCallID) != d.ToolCallID || strings.ContainsAny(d.ToolCallID, "\r\n\x00") ||
			index[d.Token] != "" || seen[d.ToolCallID] {
			return nil, fmt.Errorf("invalid or conflicting dispatch receipt for token %d", d.Token)
		}
		index[d.Token] = d.ToolCallID
		seen[d.ToolCallID] = true
	}
	return index, nil
}

type Row struct {
	InWorker                bool   `json:",omitempty"`
	ThreadBirthNS           uint64 `json:",omitempty"`
	ThreadID                uint32
	OpenStartNS, Generation uint64
	FD                      int32
	Flags                   uint32 `json:",omitempty"`
	// Zero means no observed handoff. Nonzero is the cooperative dispatch
	// token, not an independently verified tool-call ID.
	Token      uint32
	ToolCallID string `json:",omitempty"`
}

// WriteIntent reports whether the observed openat flags request write access,
// creation, truncation, or append (POSIX O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND).
func (r Row) WriteIntent() bool {
	return r.Flags&(1|2|0100|01000|02000) != 0
}

type Batch struct {
	ProcessBirthNS                                                      uint64 `json:",omitempty"`
	MountID, WorkspaceInode, FileInode                                  uint64
	RunID, BootID, ImageSHA256, NodeVersion, File                       string
	PID                                                                 int
	StartTicks, Submissions, QueueBridge, Takes, Returns, AddressReuses uint64
	Rows                                                                []Row
}

// The controller must stop issuing work, await callbacks, then seal via the
// marker before Finish. Close abandons a batch. Neither operation resumes it.
type Capture interface {
	Finish() (Batch, error)
	Close()
}

type profile struct {
	version                             string
	put, queue, take, done, queueOffset uint64
}

// Linux ELF file offsets, independently resolved from each image's executable
// LOAD segment. No version, symbol-pattern or architecture fallback.
var profiles = map[string]profile{
	"ebaf02f4cae1bc12b64920702fb2eb6691d96345438f4732505d6c0105c52580": {"24.23.0", 21825552, 21826096, 21824420, 21824424, 88},
	"7e422ec3e5f0aa49f40ad56762e6f0595f994440364f53847431b5e78fffcf8d": {"26.8.1", 22497820, 22498812, 22499640, 22499644, 88},
	"af8a513b7d886f8d673095537b603f7c0ab5084090daeaf5c554e95a0f6c211e": {"26.14.0", 25650324, 25651316, 25652144, 25652148, 88},
}
