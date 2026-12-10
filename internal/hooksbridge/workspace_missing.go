package hooksbridge

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/sensor"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

type lookupEvidence struct {
	thread, operation string
	precision         time.Duration
	missing           bool
}

func (e *correlationEvent) readLookupEvidence(layers []map[string]any, run string) {
	for _, raw := range layers {
		if _, ok := raw["process_start_ns"]; !ok {
			continue
		}
		// Count an attempt or duplicate result even if it cannot be an anchor.
		e.lookup.operation, _ = raw["operation_id"].(string)
		tid, _ := nativeUint(raw["tid"])
		birth, _ := nativeUint(raw["thread_start_ns"])
		precision, _ := nativeUint(raw["realtime_coarse_resolution_ns"])
		thread, _ := raw["thread_instance_id"].(string)
		if e.nativeTick == 0 || tid == 0 || birth < e.nativeBirth || birth > e.nativeTick ||
			precision == 0 || precision > uint64(time.Second) || thread == "" ||
			thread != fmt.Sprintf("%s:%d:%d", raw["boot_id"], tid, birth) {
			return
		}
		e.lookup.thread, e.lookup.precision = thread, time.Duration(precision)
		if !e.result || raw["workspace_capture"] != sensor.WorkspaceMissingSchema || raw["workspace_capture_run_id"] != run ||
			e.syscallStart < birth || e.syscallStart >= e.nativeTick ||
			e.lookup.operation != fmt.Sprintf("syscall-v1:%s:%d:%d:%d", thread, e.scope.pid, e.nativeBirth, e.syscallStart) {
			return
		}
		duration, ok := nativeUint(raw["syscall_duration_ns"])
		if !ok || duration > math.MaxInt64 || duration != e.nativeTick-e.syscallStart {
			return
		}
		// Reuse the ingest contract for read-only flags, verified parent and ENOENT.
		body, err := json.Marshal(raw)
		e.lookup.missing = err == nil && telemetry.ValidateRawPayload(e.typ, string(body)) == nil
		return
	}
}

type lookupLifetime struct {
	scope      processScope
	exec, exit *correlationEvent
	owner      string
	blocked    bool
}

func (l *lookupLifetime) observe(e *correlationEvent, link correlationLink) {
	if l.scope != e.scope || e.nativeTick == 0 || e.ambiguousExec {
		l.blocked = true
	}
	for _, owner := range []string{e.assignedCall, link.call} {
		if owner != "" {
			if l.owner != "" && l.owner != owner {
				l.blocked = true
			}
			l.owner = owner
		}
	}
	switch e.typ {
	case "execve":
		l.blocked = l.blocked || l.exec != nil
		l.exec = e
	case "process_exit":
		l.blocked = l.blocked || l.exit != nil
		l.exit = e
	}
}

func (l *lookupLifetime) closed() bool {
	return l != nil && !l.blocked && l.exec != nil && l.exit != nil && l.exec.nativeTick < l.exit.nativeTick
}

func sameLookupThread(e, exec *correlationEvent) bool {
	return e.scope == exec.scope && e.ppid == exec.ppid && e.parentInstance == exec.parentInstance &&
		e.lookup.thread != "" && e.lookup.thread == exec.lookup.thread
}

// associateProcesses already checked competing commands active at exec.
// Check later dispatches once per direct anchor, including equivalent quoting.
func lookupRedispatched(exec, end *correlationEvent, calls []correlationCall, literals map[string][]string) bool {
	for _, c := range calls {
		if c.start.After(exec.at) && !c.start.After(end.at) && exec.matchesCommand(c.command, literals) {
			return true
		}
	}
	return false
}

// Only fill holes between two existing direct-command edges. Never use these
// derived edges to establish a launch, a new owner or a later image's identity.
func workspaceMissingLinks(tx *sql.Tx, run string, calls []correlationCall, events []correlationEvent, links []correlationLink,
	supplement func() ([]correlationEvent, error), report *CorrelationReport) ([]correlationLink, error) {
	if !report.InputComplete || report.UnclockedCalls != 0 || report.InvalidEvents != 0 || len(links) == 0 {
		return nil, nil
	}
	linked := make(map[string]correlationLink, len(links))
	for _, l := range links {
		linked[l.event] = l
	}
	direct := map[string]int{}
	later := map[string]*correlationEvent{}
	for i := range events {
		e := &events[i]
		l := linked[e.id]
		if l.prefix != correlation.AppProcessEdgePrefix {
			continue
		}
		switch e.typ {
		case "execve":
			if l.anchor == e.id {
				direct[l.call]++
			}
		case "file_open", "file_write", "file_unlink", "file_rename", "network_connect":
			if old := later[l.anchor]; e.lookup.thread != "" && (old == nil || old.nativeTick < e.nativeTick) {
				later[l.anchor] = e
			}
		}
	}
	if len(later) == 0 {
		return nil, nil
	}
	extra, err := supplement()
	if err != nil || !report.InputComplete || report.InvalidEvents != 0 || len(extra) == 0 {
		return nil, err
	}
	// A PID bucket can only veto: observe requires the full scope, including
	// the birth identity, to stay identical for every row on this host/boot.
	type processKey struct {
		origin string
		pid    int64
	}
	lives := map[processKey]*lookupLifetime{}
	operations := map[string]int{}
	for _, rows := range [][]correlationEvent{events, extra} {
		for i := range rows {
			e := &rows[i]
			if e.scope.source != "agentprov_ebpf" || e.scope.instance == "" {
				continue
			}
			if op := e.lookup.operation; op != "" {
				operations[op]++
			}
			k := processKey{e.scope.origin, e.scope.pid}
			if lives[k] == nil {
				lives[k] = &lookupLifetime{scope: e.scope}
			}
			lives[k].observe(e, linked[e.id])
		}
	}
	byCall := map[string]correlationCall{}
	for _, c := range calls {
		byCall[c.id] = c
	}
	budget := int64(maxCorrelationBytes)
	declared := map[string]bool{}
	literals := map[string][]string{}
	var out []correlationLink
	for i := range extra {
		e := &extra[i]
		if !e.lookup.missing || operations[e.lookup.operation] != 1 || e.assignedCall != "" || linked[e.id].call != "" {
			continue
		}
		child := lives[processKey{e.scope.origin, e.scope.pid}]
		if !child.closed() {
			continue
		}
		exec := child.exec
		l := linked[exec.id]
		c, ok := byCall[l.call]
		end := later[exec.id]
		if !ok || l.prefix != correlation.AppProcessEdgePrefix || l.anchor != exec.id || direct[c.id] != 1 ||
			exec.oneShot || exec.image == nil || !exec.image.complete || exec.assignedCall != "" ||
			end == nil || !sameLookupThread(end, exec) || !sameLookupThread(e, exec) ||
			exec.ppid == exec.scope.pid || !correlation.RelatedProcessLifetime(exec.parentInstance, exec.scope.instance) {
			continue
		}
		parent := lives[processKey{exec.scope.origin, exec.ppid}]
		if !parent.closed() || !parent.exec.oneShot || parent.scope.instance != exec.parentInstance ||
			captureScope(parent.scope) != captureScope(exec.scope) || parent.owner != "" && parent.owner != c.id ||
			parent.exec.nativeTick >= exec.nativeBirth || exec.nativeTick >= e.syscallStart ||
			e.nativeTick >= end.nativeTick || end.nativeTick >= min(child.exit.nativeTick, parent.exit.nativeTick) {
			continue
		}
		// Charge the coarse clock uncertainty against both ends, never widen
		// the call window or admit a syscall that began before the exec.
		entry := e.at.Add(-time.Duration(e.nativeTick - e.syscallStart)).Add(-e.lookup.precision)
		result := e.at.Add(e.lookup.precision)
		if entry.Before(c.start) || entry.Before(exec.at.Add(exec.lookup.precision)) ||
			result.After(c.end) || result.After(end.at.Add(-end.lookup.precision)) {
			continue
		}
		valid, checked := declared[c.id]
		if !checked {
			d, err := nativeDeclaration(tx, run, c.id, &budget)
			if err != nil {
				return nil, err
			}
			if budget < 0 {
				report.Issues = append(report.Issues, "workspace_missing_input_limit")
				return nil, nil
			}
			valid = d.harness == "claude" && d.command == c.command && !d.at.After(exec.at) &&
				len(launchWords(c.command)) != 0 && !lookupRedispatched(exec, end, calls, literals)
			declared[c.id] = valid
		}
		if valid {
			out = append(out, correlationLink{c.id, e.id, exec.id, correlation.WorkspaceMissingEdgePrefix})
		}
	}
	return out, nil
}
