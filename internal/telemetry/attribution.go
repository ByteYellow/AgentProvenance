package telemetry

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

// Derive from in-scope evidence at read time. The original signed payload
// remains byte-for-byte intact. A recorded source is not a signature check.
func explainAttribution(e EventRecord, m CorrelationMatch, binding *CorrelationBinding, launch *NativeLaunchEvidence) c.Attribution {
	if e.EventType == c.ResidentIPCReply {
		return c.MissingResident(e.ID)
	}
	event := "event/" + e.ID
	h := c.Hop{From: "run/" + e.RunID, To: event, Origin: c.Derived, Grade: c.Unknown, Rule: c.AttributionRule, Refs: []string{e.ID}}
	if e.EventType == workspaceCoverageEvent {
		h.Reasons = coverageReasons(e)
		return c.Compose(h)
	}
	if launch != nil && len(launch.ConflictRefs) > 0 {
		h.Grade, h.Reasons = c.Conflict, []c.Diagnostic{c.LifecycleConflict}
		h.Refs = append(h.Refs, launch.ConflictRefs...)
		return c.Compose(h)
	}
	if m.Ambiguous || launch != nil && launch.Status == "ambiguous" {
		h.Grade, h.Reasons = c.Ambiguous, []c.Diagnostic{c.MultipleCandidates}
		method, _, _ := strings.Cut(m.Method, ":")
		if m.Ambiguous && (method == "process_id" || method == "kernel_process_instance") {
			h.Reasons = append(h.Reasons, c.SharedWorker)
		}
		return c.Compose(h)
	}
	if launch != nil && launch.Status == "inferred" && launch.Instance != "" && launch.Call != "" {
		if e.ToolCallID != "" && launch.Call != e.ToolCallID || e.SessionID != "" && launch.Session != e.SessionID {
			h.Grade, h.Reasons = c.Conflict, []c.Diagnostic{c.LifecycleConflict}
			return c.Compose(h)
		}
		return explainLaunch(launch, event, e.ID)
	}
	if launch != nil {
		h.Reasons = []c.Diagnostic{c.MissingDispatch}
	} else if e.ToolCallID == "" || m.ScopeOnly || m.Status == "unresolved" {
		h.Reasons = []c.Diagnostic{c.MissingIdentity}
	} else if m.Status == "provided" || e.BindingSource == "ai_asserted" {
		h.From, h.Origin, h.Grade = "tool/"+e.ToolCallID, c.Agent, c.Inferred
	} else if m.Reconstructed || binding == nil || m.BindingID == "" || binding.ToolCallID == "" || binding.RunID != e.RunID {
		h.Reasons = []c.Diagnostic{c.MissingIdentity}
	} else if binding.ToolCallID != e.ToolCallID || binding.SessionID != "" && e.SessionID != binding.SessionID ||
		e.BindingSource != "" && e.BindingSource != binding.BindingSource || binding.ProcessID != "" && e.ProcessID != binding.ProcessID {
		h.Grade, h.Reasons = c.Conflict, []c.Diagnostic{c.LifecycleConflict}
	} else {
		h.From, h.Grade = "tool/"+e.ToolCallID, c.Inferred
		h.Refs = append(h.Refs, binding.ID)
		if binding.BindingSource == "control_plane" || binding.BindingSource == "control_exec" {
			h.Origin = c.Executor
			// Only an exact, recorded dispatch key is a binding. A PID
			// window and process ancestry are always inferences.
			if strings.HasPrefix(m.Method, "process_id:") && binding.ProcessID != "" && e.BindingSource == binding.BindingSource {
				h.Verification, h.Grade = "checked", c.Bound
			}
		} else if binding.BindingSource == "resident_executor" || binding.BindingSource == "jupyter_kernel" || binding.BindingSource == "browser_context" {
			h.Mechanism = c.MechanismResident
			h.Origin = c.Harness
		}
	}
	return c.Compose(h)
}

func explainLaunch(l *NativeLaunchEvidence, event, id string) c.Attribution {
	process := "process/" + l.Instance
	launch := c.Hop{From: "tool/" + l.Call, To: process, Grade: c.Inferred, Origin: c.Harness, Rule: l.Rule, Refs: []string{l.Declaration, l.Root, l.Client}}
	launch.Mechanism = "subprocess"
	if l.Executor != nil {
		launch.Origin = c.Executor
		launch.Invocation = "ipc"
		launch.Refs = append(launch.Refs, l.Executor.Registration)
		launch.Refs = append(launch.Refs, l.Executor.DispatchRefs...)
	}
	path := []c.Hop{launch}
	if l.PerformingInstance != "" {
		child := "process/" + l.PerformingInstance
		path = append(path, c.Hop{From: process, To: child, Coordinates: c.Coordinates{Mechanism: "subprocess"}, Grade: c.Inferred, Origin: c.Derived,
			Rule: l.Rule, Refs: []string{l.Root, l.Corroboration}})
		process = child
	}
	// The sensor witnesses the performing lifetime. The semantic join
	// above stays inferred even if every link in that lifetime agrees.
	return c.Compose(append(path, c.Hop{From: process, To: event, Grade: c.Verified, Origin: c.Independent,
		Verification: "checked", Rule: l.Rule, Refs: []string{id, l.Root}})...)
}

func coverageReasons(e EventRecord) []c.Diagnostic {
	if ValidateWorkspaceScope(e) != nil {
		return []c.Diagnostic{c.Degraded}
	}
	raw, _ := decodePayloadObject(e.Payload)
	var reasons []c.Diagnostic
	for key := range raw {
		if v, _ := numberField(raw, key); v <= 0 {
			continue
		}
		if strings.HasSuffix(key, "_budget_excluded") {
			if !slices.Contains(reasons, c.BudgetExhausted) {
				reasons = append(reasons, c.BudgetExhausted)
			}
		}
		switch key {
		case "context_loss", "ring_loss", "missing_lookup_ring_loss", "codec_errors", "protected_failures", "ordinary_failures", "invalid_record", "aggregate_suppressed", "fd_result_mismatch", "unfinished_at_task_exit", "unfinished_at_shutdown", "directory_budget_excluded", "lookup_budget_excluded", "repeat_budget_excluded":
			if !slices.Contains(reasons, c.Degraded) {
				reasons = append(reasons, c.Degraded)
			}
		}
	}
	slices.Sort(reasons)
	return reasons
}

func registrationReasons(issues []string) []c.Diagnostic {
	var reasons []c.Diagnostic
	for _, issue := range issues {
		var code c.Diagnostic
		switch issue {
		case "no_executor_receipts", "registered_launch_support_missing", "missing_or_conflicting_dispatch":
			code = c.MissingDispatch
		case "dedicated_worker_not_unique", "launch_child_not_unique":
			code = c.MultipleCandidates
		case "conflicting_process_ownership", "execution_modified":
			code = c.LifecycleConflict
		default:
			code = c.Degraded
		}
		if !slices.Contains(reasons, code) {
			reasons = append(reasons, code)
		}
	}
	return reasons
}

// AttachAttribution adds only a compact, reference-free summary to a replay
// page. Never load a receiver's private executor pins into a portable view.
func AttachAttribution(db *sql.DB, events []EventRecord) error {
	if len(events) == 0 {
		return nil
	}
	launches, err := nativeLaunchReadback(db, events)
	if err != nil {
		return err
	}
	edgeMechs, err := derivedMechanismReadback(db, events)
	if err != nil {
		return err
	}
	for page := range slices.Chunk(events, 512) {
		matches := make([]CorrelationMatch, len(page))
		var ids []string
		for i, e := range page {
			if !strings.Contains(e.Payload, "\"correlation\"") {
				continue
			}
			matches[i], _ = recordedCorrelation(e.Payload)
			if id := matches[i].BindingID; id != "" && e.ToolCallID != "" {
				ids = append(ids, id)
			}
		}
		bindings := map[string]*CorrelationBinding{}
		if len(ids) > 0 {
			keys, err := json.Marshal(ids)
			if err != nil {
				return err
			}
			rows, err := db.Query(`SELECT id,run_id,session_id,tool_call_id,process_id,binding_source
				FROM execution_context_bindings WHERE id IN (SELECT value FROM json_each(?))`, string(keys))
			if err != nil {
				return err
			}
			for rows.Next() {
				var b CorrelationBinding
				if err := rows.Scan(&b.ID, &b.RunID, &b.SessionID, &b.ToolCallID, &b.ProcessID, &b.BindingSource); err != nil {
					rows.Close()
					return err
				}
				bindings[b.ID] = &b
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
		}
		for i, e := range page {
			if c.IsResidentFile(e.ID, e.EventType) && edgeMechs[e.ID] != nil {
				summary := edgeMechs[e.ID].AttributionSummary
				page[i].Attribution = &summary
				continue
			}
			if e.CorrelationMethod == "" && launches[e.ID] == nil && edgeMechs[e.ID] == nil && e.EventType != workspaceCoverageEvent && e.EventType != c.ResidentIPCReply {
				continue
			}
			m := matches[i]
			m.Reconstructed = m.Method != e.CorrelationMethod
			m.Method = e.CorrelationMethod
			m.Status = matchStatus(e, m)
			var chain c.Attribution
			if dm := edgeMechs[e.ID]; dm != nil && (launches[e.ID] == nil || c.IsUVEffect(e.EventType)) {
				chain = *dm
			} else {
				b := bindings[m.BindingID]
				if b != nil && (e.RunID == "" || b.RunID != e.RunID) {
					b = nil
				}
				chain = explainAttribution(e, m, b, launches[e.ID])
			}
			summary := chain.AttributionSummary
			page[i].Attribution = &summary
		}
	}
	return nil
}

func derivedMechanismReadback(db *sql.DB, events []EventRecord) (map[string]*c.Attribution, error) {
	out := map[string]*c.Attribution{}
	byRun := map[string][]string{}
	byID := map[string]EventRecord{}
	for _, e := range events {
		if e.RunID == "" || e.ID == "" {
			continue
		}
		if c.IsResidentFile(e.ID, e.EventType) {
			a := c.VerifyResidentFile(db, e.RunID, e.ID)
			out[e.ID] = &a
			continue
		}
		byRun[e.RunID] = append(byRun[e.RunID], "runtime_event/"+e.ID)
		byID[e.ID] = e
	}
	for runID, targets := range byRun {
		for chunk := range slices.Chunk(targets, 512) {
			raw, err := json.Marshal(chunk)
			if err != nil {
				return nil, err
			}
			rows, err := db.Query(`SELECT id, from_id, to_id, COALESCE(source_event_id,''), edge_type
				FROM graph_edges WHERE run_id=? AND (edge_type='agent_syscall'
				AND (id LIKE ? OR id LIKE ? OR id LIKE ?) OR edge_type=?)
				AND to_id IN (SELECT value FROM json_each(?))`,
				runID, c.ClaudeInProcessEdgePrefix+"%", c.ResidentExecutorEdgePrefix+"%", c.RuntimeHandoffEdgePrefix+"%", c.ResidentIPCEdge, string(raw))
			if err != nil {
				return nil, err
			}
			type derivedEdge struct{ id, call, target, anchor, kind string }
			var edges []derivedEdge
			for rows.Next() {
				var edge derivedEdge
				if err := rows.Scan(&edge.id, &edge.call, &edge.target, &edge.anchor, &edge.kind); err != nil {
					rows.Close()
					return nil, err
				}
				edges = append(edges, edge)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return nil, err
			}
			for _, edge := range edges {
				evID := strings.TrimPrefix(edge.target, "runtime_event/")
				ev := byID[evID]
				if ev.EventType == c.ResidentIPCReply && edge.kind != c.ResidentIPCEdge {
					continue
				}
				if out[evID] != nil {
					a := c.Compose(c.Hop{From: "run/" + runID, To: "event/" + evID, Grade: c.Conflict, Origin: c.Derived, Rule: c.AttributionRule, Refs: []string{evID}, Reasons: []c.Diagnostic{c.MultipleCandidates}})
					out[evID] = &a
				} else if edge.kind == c.ResidentIPCEdge {
					budget := int64(2 * 65536)
					a := c.VerifyResidentIPC(db, runID, evID, edge.call, edge.anchor, &budget)
					if a.Grade == c.Unknown && ev.EventType == c.ResidentIPCReply {
						a, err = c.UnpinnedResidentReply(db, runID, evID)
						if err != nil {
							return nil, err
						}
					}
					out[evID] = &a
				} else if strings.HasPrefix(edge.id, c.ClaudeInProcessEdgePrefix) {
					procID := ev.ProcessID
					if procID == "" && ev.PID > 0 {
						procID = fmt.Sprintf("pid:%d", ev.PID)
					}
					a := c.ExplainInProcessFile(edge.call, procID, evID, edge.anchor)
					out[evID] = &a
				} else if strings.HasPrefix(edge.id, c.ResidentExecutorEdgePrefix) {
					a := c.ResidentWindow(db, runID, evID, edge.call, edge.anchor)
					if strings.HasPrefix(edge.id, c.ResidentDispatchPrefix) {
						a = c.MissingResident(evID)
					}
					out[evID] = &a
				} else if strings.HasPrefix(edge.id, c.RuntimeHandoffEdgePrefix) {
					a := c.VerifyRuntimeHandoff(db, runID, evID, edge.call, edge.anchor)
					out[evID] = &a
				}
			}
		}
	}
	// A local worker admission (or its absence) is authoritative for this
	// event family, including when an imported edge claims a stronger grade.
	for _, e := range events {
		if c.IsUVEffect(e.EventType) {
			a := c.UVAttribution(db, e.RunID, e.ID, e.EventType)
			out[e.ID] = &a
		}
	}
	return out, nil
}
