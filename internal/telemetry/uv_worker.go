package telemetry

import (
	"encoding/json"
	"strings"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

type WorkerObservation struct {
	Operation   string `json:"operation"`
	TID         uint32 `json:"tid"`
	ThreadBirth uint64 `json:"thread_birth_boottime_ns"`
	Start       uint64 `json:"syscall_start_monotonic_ns"`
	Generation  uint64 `json:"request_generation"`
	FD          int32  `json:"installed_fd"`
	InWorker    bool   `json:"inside_libuv_worker"`
	OpenFlags   uint32 `json:"open_flags,omitempty"`
	WriteIntent bool   `json:"write_intent,omitempty"`
}

func applyUVReadback(item *CorrelationEvidence, e EventRecord) {
	item.Binding, item.NativeLaunch = nil, nil
	item.ResolvedContext.ToolCallID = ""
	item.Match = CorrelationMatch{Status: "unresolved", Method: c.ResidentExecutorMethod, Reason: "no locally checked worker dispatch"}
	h := item.Attribution.Hops
	if len(h) != 2 || h[1].Grade != c.Verified || h[1].Origin != c.Independent {
		return
	}
	var op c.UVEffect
	if json.Unmarshal([]byte(e.Payload), &op) != nil || c.UVEventID(c.UVOpen, []byte(e.Payload)) != e.ID {
		return
	}
	writeIntent := op.Flags&(1|2|0100|01000|02000) != 0
	opName := "openat"
	if writeIntent {
		opName = "openat_write"
	}
	item.WorkerObservation = &WorkerObservation{opName, op.Thread, op.ThreadBirth, op.At, op.Generation, op.FD, op.InWorker, op.Flags, writeIntent}
	switch item.Attribution.Grade {
	case c.Bound:
		item.ResolvedContext.ToolCallID = strings.TrimPrefix(h[0].From, "tool/")
		item.Match.Status, item.Match.Reason = "resolved", "product dispatch matched the observed submission generation"
	case c.Ambiguous:
		item.Match.Status, item.Match.Reason, item.Match.Ambiguous, item.Match.CandidateCount = "ambiguous", "multiple outstanding dispatches on the observed worker", true, len(op.Registrations)
	}
}
