package hooksbridge

import (
	"encoding/json"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/correlation"
)

// Native counters are encoded as decimal strings by the sensor. Some imports
// retain them as JSON numbers; neither representation may pass through float64.
func nativeUint(v any) (uint64, bool) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		s = x.String()
	default:
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && n != 0
}

func readNativeGeneration(e *correlationEvent, layers []map[string]any) {
	if e.scope.instance == "" || e.scope.cgroup == "" {
		return
	}
	parts := strings.Split(e.scope.instance, ":")
	for _, r := range layers {
		if _, present := r["process_start_ns"]; !present {
			continue
		}
		birth, ok := nativeUint(r["process_start_ns"])
		tick, clock := nativeUint(r["monotonic_ns"])
		if !ok || !clock || tick < birth || strconv.FormatUint(birth, 10) != parts[2] ||
			strArg(r, "host_id") == "" || !strings.EqualFold(strArg(r, "boot_id"), parts[0]) ||
			correlation.CanonicalProcessInstance(strArg(r, "process_instance_id"), e.scope.pid) != e.scope.instance ||
			(strArg(r, "cgroup_id") != "" && strArg(r, "cgroup_id") != e.scope.cgroup) {
			return
		}
		e.nativeTick = tick
		e.nativeBirth = birth
		e.exitOK = e.typ == "process_exit" && r["termination"] == "exit" &&
			r["exit_code"] == json.Number("0") && r["raw_exit_status"] == json.Number("0")
		e.kernelFork = e.typ == "process_observed" && strArg(r, "observation") == "kernel_fork" &&
			correlation.RelatedProcessLifetime(e.parentInstance, e.scope.instance)
		e.syscallStart, _ = nativeUint(r["syscall_start_ns"])
		if e.typ == "execve" {
			precision := uint64(1)
			if raw, exists := r["realtime_coarse_resolution_ns"]; exists {
				var valid bool
				precision, valid = nativeUint(raw)
				if !valid || precision > math.MaxInt64 {
					return
				}
			}
			if tick-birth > math.MaxInt64-precision {
				return
			}
			e.birthLower = e.at.Add(-time.Duration(tick - birth + precision))
			// The sensor's execve event comes from sched_process_exec, after
			// the image switch. A long-running shared interpreter isn't a seed.
			a, _ := r["argv"].([]any)
			e.image = readNativeImage(r, a)
			e.imageWithoutArgs = kernelImageOnly(r, layers, e.command)
			if len(a) >= 3 {
				shell, _ := a[0].(string)
				flag, _ := a[1].(string)
				cmd, _ := a[2].(string)
				isShell := func(s string) bool {
					switch path.Base(s) {
					case "bash", "dash", "sh", "zsh":
						return true
					}
					return false
				}
				line := shell + " " + flag + " " + cmd
				e.oneShot = isShell(shell) && isShell(strArg(r, "path")) && (flag == "-c" || flag == "-lc") && cmd != "" &&
					(e.command == line || (len(a) > 3 && strings.HasPrefix(e.command, line+" ")))
			}
		}
		if e.typ == "syscall_result" && strArg(r, "observation_stage") == "result" {
			switch strArg(r, "operation") {
			case "file_open", "network_connect", "process_exec":
				e.result = true
			}
		}
		return
	}
}

func kernelImageOnly(raw map[string]any, layers []map[string]any, command string) string {
	image, _ := raw["path"].(string)
	source, tagged := raw["exec_arguments_source"]
	display := source == correlation.NativeImageDisplayFallback
	if image == "" || tagged && !display || command != "" && (!display || command != image) {
		return ""
	}
	if display {
		args, ok := raw["argv"].([]any)
		if !ok || len(args) != 1 || args[0] != image || raw["command"] != image {
			return ""
		}
	}
	// In particular, a historical one-argument record without the marker
	// could be genuine. Never infer absence from its value.
	for _, layer := range layers {
		if _, ok := layer["argv_truncated"]; ok {
			return ""
		}
		if _, ok := layer["cmdline"]; ok {
			return ""
		}
		if v, ok := layer["command"]; ok && (!display || v != image) {
			return ""
		}
		if v, ok := layer["argv"]; ok {
			a, ok := v.([]any)
			if !display || !ok || len(a) != 1 || a[0] != image {
				return ""
			}
		}
	}
	return image
}

type nativeGenerationKey struct{ origin, instance string }
type nativeSeed struct {
	root     correlationEvent
	call     correlationCall
	stop     uint64
	conflict bool
}

func nativeGenerationLinks(calls []correlationCall, events []correlationEvent, known []correlationLink, supplement func() ([]correlationEvent, error), terminal *terminalEvidence, report *CorrelationReport) ([]correlationLink, error) {
	byCall := make(map[string]correlationCall, len(calls))
	for _, c := range calls {
		byCall[c.id] = c
	}
	linked := make(map[string]correlationLink, len(known))
	for _, l := range known {
		linked[l.event] = l
	}
	seeds := map[nativeGenerationKey]*nativeSeed{}
	launches := map[string]int{}
	for _, e := range events {
		l, ok := linked[e.id]
		if !ok || l.anchor != e.id || !e.oneShot || e.nativeTick == 0 {
			continue
		}
		call, exists := byCall[l.call]
		if !exists || e.birthLower.Before(call.start) {
			continue
		}
		k := nativeGenerationKey{e.scope.origin, e.scope.instance}
		launches[l.call]++
		if prior := seeds[k]; prior != nil {
			prior.conflict = true
			continue
		}
		seeds[k] = &nativeSeed{root: e, call: call}
	}
	if len(seeds) == 0 {
		return nil, nil
	}
	extra, err := supplement()
	if err != nil || !report.InputComplete {
		return nil, err
	}
	spans, issue, err := agentcontext.ReadCodexTerminalSpans(terminal.tx, terminal.run)
	if err != nil {
		return nil, err
	}
	if issue != "" {
		report.Issues = append(report.Issues, issue)
	}

	for _, rows := range [][]correlationEvent{events, extra} {
		for _, e := range rows {
			s := seeds[nativeGenerationKey{e.scope.origin, e.scope.instance}]
			if s == nil {
				continue
			}
			if (e.assignedCall != "" && e.assignedCall != s.call.id) || (linked[e.id].call != "" && linked[e.id].call != s.call.id) {
				s.conflict = true
			}
			if e.typ == "process_exit" || e.ambiguousExec || e.scope != s.root.scope {
				if e.nativeTick == 0 {
					s.conflict = true
				} else if s.stop == 0 || e.nativeTick < s.stop {
					s.stop = e.nativeTick
				}
			}
			if e.typ == "execve" && e.id != s.root.id && (e.nativeTick == 0 || e.nativeTick == s.root.nativeTick) {
				s.conflict = true
			}
		}
	}
	var out []correlationLink
	for i, rows := range [][]correlationEvent{events, extra} {
		for _, e := range rows {
			if e.assignedCall != "" || linked[e.id].call != "" || e.typ == "process_exit" || (i == 1 && !e.result) {
				continue
			}
			s := seeds[nativeGenerationKey{e.scope.origin, e.scope.instance}]
			if s == nil || s.conflict || launches[s.call.id] != 1 || e.scope != s.root.scope || e.nativeTick <= s.root.nativeTick ||
				(s.stop != 0 && e.nativeTick >= s.stop) || e.at.Before(s.root.at) {
				continue
			}
			prefix := correlation.NativeGenerationEdgePrefix
			if e.at.After(s.call.end) {
				span, ok := spans[s.call.id]
				if !ok || !span.Begin.Equal(s.call.start) || !span.Yield.Equal(s.call.end) || e.at.After(span.End) {
					continue
				}
				prefix = correlation.TerminalEdgePrefix + strconv.Itoa(len(span.Refs)) + "-"
				terminal.used[s.call.id] = terminalSupport{root: s.root.id, refs: span.Refs}
				report.TerminalEdges++
			}
			out = append(out, correlationLink{call: s.call.id, event: e.id, anchor: s.root.id, prefix: prefix})
			if e.typ == "execve" {
				report.MatchedExecs++
			}
		}
	}
	return out, nil
}
