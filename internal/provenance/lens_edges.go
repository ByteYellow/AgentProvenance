package provenance

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

func graphLensEdges(db *sql.DB, runID string) ([]GraphLensEdge, error) {
	rows, err := db.Query(`SELECT e.id, e.from_id, e.to_id, e.edge_type, COALESCE(e.source_event_id,''), e.created_at,
		COALESCE(d.rule_version,''), COALESCE(d.confidence,0), COALESCE(d.association,'{}'), COALESCE(ep.payload,'{}'),
		CASE WHEN e.edge_type='native_terminal_receipt' THEN EXISTS(SELECT 1 FROM provenance_objects o WHERE o.hash=e.to_id AND o.run_id=e.run_id AND o.object_type='agent_context') ELSE 0 END,
		CASE WHEN e.edge_type='native_shell_launch_proof' AND e.id LIKE '`+correlation.ClaudeSequenceEdgePrefix+`proof-%' THEN
			COALESCE((SELECT s.event_type FROM events s
				JOIN events parent ON parent.run_id=s.run_id AND parent.id=substr(e.from_id,15) AND parent.source=s.source AND parent.event_type='execve'
				JOIN events child ON child.run_id=s.run_id AND child.id=substr(e.to_id,15) AND child.source=s.source AND child.event_type='execve'
				WHERE s.run_id=e.run_id AND s.id=e.source_event_id AND s.source='agentprov_ebpf'
				AND s.cgroup_id=parent.cgroup_id AND s.cgroup_id=child.cgroup_id AND (s.event_type!='process_exit' OR s.pid=parent.pid)), '')
		ELSE '' END
		FROM graph_edges e LEFT JOIN intent_diffs d ON d.run_id=e.run_id AND d.id=CASE e.edge_type
			WHEN 'intent_contract' THEN e.to_id WHEN 'intent_diff_effect' THEN e.from_id ELSE '' END
		LEFT JOIN events ep ON ep.run_id=e.run_id AND ep.id=e.source_event_id AND ep.source='endpoint_capture'
		WHERE e.run_id = ? ORDER BY e.created_at ASC, e.id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var edges []GraphLensEdge
	proofs := make(map[string][]GraphLensEdge)
	sequenceSources := map[string]string{}
	type terminalKey struct{ call, exec string }
	receipts := map[terminalKey]map[string]bool{}
	for rows.Next() {
		var edge GraphLensEdge
		var intentRule, associationJSON, endpointPayload string
		var intentConfidence float64
		var indexed bool
		var sourceType string
		if err := rows.Scan(&edge.ID, &edge.FromID, &edge.ToID, &edge.EdgeType, &edge.SourceEventID, &edge.CreatedAt, &intentRule, &intentConfidence, &associationJSON, &endpointPayload, &indexed, &sourceType); err != nil {
			return nil, err
		}
		if err := endpointEdgeMetadata(&edge, endpointPayload); err != nil {
			return nil, err
		}
		if intentRule != "" {
			edge.Derived, edge.DerivationRule = true, intentRule
			edge.Confidence = graphConfidence(intentConfidence)
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID}
			var association struct {
				Status       string   `json:"status"`
				EvidenceRefs []string `json:"evidence_refs"`
			}
			if err := json.Unmarshal([]byte(associationJSON), &association); err != nil {
				return nil, fmt.Errorf("intent edge %s: %w", edge.ID, err)
			}
			if association.Status != "" {
				edge.Data = map[string]any{"association_status": association.Status}
			}
			for _, ref := range association.EvidenceRefs {
				if ref != edge.FromID && ref != edge.ToID {
					edge.EvidenceRefs = append(edge.EvidenceRefs, ref)
				}
			}
		}
		if edge.EdgeType == correlation.NativeShellProofType && correlation.IsClaudeShellProof(edge.ID) {
			edge.Derived, edge.DerivationRule = true, correlation.AppProcessRule(edge.ID)
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID, "runtime_event/" + edge.SourceEventID}
			if edge.DerivationRule == correlation.ClaudeSequenceMethod {
				sequenceSources[edge.ID] = sourceType
			}
			if edge.SourceEventID != "" && strings.HasPrefix(edge.FromID, "runtime_event/") && strings.HasPrefix(edge.ToID, "runtime_event/") {
				proofs[edge.ToID] = append(proofs[edge.ToID], edge)
			}
		}
		switch edge.EdgeType {
		case correlation.LaunchEffect, correlation.LaunchDeclaration, correlation.LaunchInput, correlation.LaunchParent:
			if strings.HasPrefix(edge.ID, correlation.NativeLaunchPrefix) {
				edge.Derived, edge.DerivationRule = true, correlation.NativeLaunchRule
			}
		case correlation.LaunchChildEffect:
			if strings.HasPrefix(edge.ID, correlation.NativeChildLaunchPrefix) {
				edge.Derived, edge.DerivationRule = true, correlation.NativeChildLaunchRule
			} else if strings.HasPrefix(edge.ID, correlation.LegacyChildLaunchPrefix) {
				edge.Derived, edge.DerivationRule = true, correlation.LegacyChildLaunchRule
			}
		}
		if edge.DerivationRule == correlation.NativeLaunchRule || edge.DerivationRule == correlation.NativeChildLaunchRule || edge.DerivationRule == correlation.LegacyChildLaunchRule {
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID}
			ref := "runtime_event/" + edge.SourceEventID
			if edge.SourceEventID != "" && !slices.Contains(edge.EvidenceRefs, ref) {
				edge.EvidenceRefs = append(edge.EvidenceRefs, ref)
			}
		}
		if edge.EdgeType == correlation.TerminalProofType && strings.HasPrefix(edge.ID, correlation.TerminalEdgePrefix+"ref-") {
			edge.Derived, edge.DerivationRule = true, correlation.TerminalMethod
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID}
			if edge.SourceEventID != "" {
				edge.EvidenceRefs = append(edge.EvidenceRefs, "runtime_event/"+edge.SourceEventID)
			}
			if indexed {
				k := terminalKey{edge.FromID, edge.SourceEventID}
				if receipts[k] == nil {
					receipts[k] = map[string]bool{}
				}
				receipts[k][edge.ToID] = true
			}
		}
		if rule := correlation.AppProcessRule(edge.ID); edge.EdgeType == "agent_syscall" && rule != "" {
			edge.Derived, edge.DerivationRule = true, rule
			edge.Confidence = graphConfidence(correlation.AppProcessConfidence)
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID}
			if strings.HasPrefix(edge.ID, correlation.ResidentExecutorEdgePrefix) && edge.SourceEventID != "" {
				edge.EvidenceRefs = append(edge.EvidenceRefs, edge.SourceEventID)
			} else if edge.SourceEventID != "" && edge.ToID != "runtime_event/"+edge.SourceEventID {
				edge.EvidenceRefs = append(edge.EvidenceRefs, "runtime_event/"+edge.SourceEventID)
			}
		}
		if edge.EdgeType == edgeLLMCaused && (strings.HasPrefix(edge.ID, llmCommandEdgePrefix) || strings.HasPrefix(edge.ID, "llm-command-v2-")) {
			edge.Derived, edge.DerivationRule = true, llmCommandRule
			if strings.HasPrefix(edge.ID, "llm-command-v2-") {
				edge.DerivationRule = "agentprov.intent_command_scope/v2"
			}
			edge.Confidence = graphConfidence(llmCommandConfidence)
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID}
			if edge.SourceEventID != "" {
				edge.EvidenceRefs = append(edge.EvidenceRefs, "runtime_event/"+edge.SourceEventID)
			}
		}
		if edge.EdgeType == "llm_call" && (strings.HasPrefix(edge.ID, tlsPairEdgePrefix) || strings.HasPrefix(edge.ID, "tls-pair-v3-") || strings.HasPrefix(edge.ID, "tls-pair-v2-") || strings.HasPrefix(edge.ID, "tls-pair-v1-")) {
			edge.Derived, edge.DerivationRule = true, tlsPairRule
			prefix := tlsPairEdgePrefix
			if strings.HasPrefix(edge.ID, "tls-pair-v3-") {
				prefix, edge.DerivationRule = "tls-pair-v3-", "agentprov.tls_connection_exchange/v3"
			}
			if strings.HasPrefix(edge.ID, "tls-pair-v2-") {
				prefix, edge.DerivationRule = "tls-pair-v2-", "agentprov.tls_connection_exchange/v2"
			}
			if strings.HasPrefix(edge.ID, "tls-pair-v1-") {
				prefix, edge.DerivationRule = "tls-pair-v1-", "agentprov.tls_connection_exchange/v1"
			}
			edge.Confidence = graphConfidence(1)
			if strings.HasPrefix(edge.ID, prefix+"http1_serial-") {
				edge.Confidence = graphConfidence(0.8)
			}
			edge.EvidenceRefs = []string{edge.FromID, edge.ToID}
		}
		edges = append(edges, edge)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	edges = checkedUVEdges(db, runID, edges)
	edges = checkedRuntimeHandoffEdges(db, runID, edges)
	selected := edges[:0]
	for _, e := range edges {
		switch e.EdgeType {
		case correlation.ResidentFileEdge:
			id := strings.TrimPrefix(e.ToID, "runtime_event/")
			a := correlation.VerifyResidentFile(db, runID, id)
			if a.Grade != correlation.Bound || a.Hops[0].From != "tool/"+e.FromID || e.ID != "edge-"+id || e.ToID != "runtime_event/"+id {
				continue
			}
			e.Derived, e.DerivationRule = true, a.Hops[len(a.Hops)-1].Rule
			e.Data = map[string]any{"grade": a.Grade}
			e.EvidenceRefs = []string{e.FromID, e.ToID, "runtime_event/" + e.SourceEventID}
		case "agent_syscall":
			if id, ok := strings.CutPrefix(e.ToID, "runtime_event/"); ok && correlation.IsResidentFile(id, "") {
				continue
			}
			if strings.HasPrefix(e.ID, correlation.ResidentExecutorEdgePrefix) &&
				(strings.HasPrefix(e.ID, correlation.ResidentDispatchPrefix) || correlation.ResidentWindow(db, runID, strings.TrimPrefix(e.ToID, "runtime_event/"), e.FromID, e.SourceEventID).Grade != correlation.Inferred) {
				continue
			}
		}
		selected = append(selected, e)
	}
	edges = selected
	for i := range edges {
		e := &edges[i]
		if e.EdgeType == correlation.ResidentIPCEdge {
			budget := int64(2 * 65536)
			a := correlation.VerifyResidentIPC(db, runID, strings.TrimPrefix(e.ToID, "runtime_event/"), e.FromID, e.SourceEventID, &budget)
			if a.Grade == correlation.Bound {
				e.Derived, e.DerivationRule = true, correlation.ResidentIPCRule
				e.Data = map[string]any{"grade": a.Grade}
				for _, h := range a.Hops {
					for _, ref := range h.Refs {
						if !slices.Contains(e.EvidenceRefs, ref) {
							e.EvidenceRefs = append(e.EvidenceRefs, ref)
						}
					}
				}
			}
		}
		if e.EdgeType == "agent_syscall" && e.DerivationRule == correlation.TerminalMethod {
			field, _, _ := strings.Cut(strings.TrimPrefix(e.ID, correlation.TerminalEdgePrefix), "-")
			need, _ := strconv.Atoi(field)
			have := len(receipts[terminalKey{e.FromID, e.SourceEventID}])
			status := "receipt_chain_incomplete"
			if need >= 4 && have == need {
				status = "receipt_chain_indexed"
			}
			// The original call has one portable proof edge per retained record.
			// Do not repeat all record hashes on every resulting syscall edge.
			e.Data = map[string]any{"support_status": status, "expected_receipt_records": need, "indexed_receipt_records": have}
		}
		if e.EdgeType != "agent_syscall" || !correlation.IsClaudeShellMethod(e.DerivationRule) {
			continue
		}
		matches := proofs["runtime_event/"+e.SourceEventID]
		if len(matches) != 1 || matches[0].DerivationRule != e.DerivationRule {
			e.Data = map[string]any{"support_status": "launcher_proof_missing_or_ambiguous"}
			continue
		}
		refs := matches[0].EvidenceRefs
		if e.DerivationRule == correlation.ClaudeSequenceMethod {
			// The last exec is corroborated by the first exec's exit.
			// The preceding proof supplies the shell and its client.
			first := proofs[matches[0].FromID]
			if len(first) != 1 || first[0].DerivationRule != e.DerivationRule || sequenceSources[matches[0].ID] != "process_exit" || sequenceSources[first[0].ID] != "execve" {
				e.Data = map[string]any{"support_status": "launcher_proof_missing_or_ambiguous"}
				continue
			}
			refs = append(refs, first[0].EvidenceRefs...)
		}
		for _, ref := range refs {
			if !slices.Contains(e.EvidenceRefs, ref) {
				e.EvidenceRefs = append(e.EvidenceRefs, ref)
			}
		}
	}
	return slices.DeleteFunc(edges, func(e GraphLensEdge) bool {
		return e.EdgeType == correlation.ResidentIPCEdge && e.DerivationRule != correlation.ResidentIPCRule
	}), nil
}

func filterGraphLensEdges(lens, focus, detail string, nodes map[string]GraphLensNode, events map[string]lensEvent, edges []GraphLensEdge) []GraphLensEdge {
	var out []GraphLensEdge
	focus = strings.TrimSpace(focus)
	focusIDs := map[string]bool{}
	if focus != "" {
		focusIDs[focus] = true
	}
	for _, edge := range edges {
		if !edgeMatchesLens(lens, detail, edge, nodes, events) {
			continue
		}
		if focus != "" && !edgeTouchesFocus(edge, focusIDs, focus) {
			continue
		}
		if focus != "" {
			focusIDs[edge.FromID] = true
			focusIDs[edge.ToID] = true
		}
		out = append(out, edge)
	}
	return out
}

func edgeTouchesFocus(edge GraphLensEdge, focusIDs map[string]bool, focus string) bool {
	if edge.FromID == focus || edge.ToID == focus || strings.Contains(edge.FromID, focus) || strings.Contains(edge.ToID, focus) {
		return true
	}
	if (focusIDs[edge.FromID] || focusIDs[edge.ToID]) && isSecurityChainEdge(edge.EdgeType) {
		return true
	}
	return false
}

func isSecurityChainEdge(edgeType string) bool {
	switch edgeType {
	case "runtime_event_policy_decision", "policy_decision_risk_signal", "risk_signal_response_action":
		return true
	default:
		return false
	}
}

func edgeMatchesLens(lens, detail string, edge GraphLensEdge, nodes map[string]GraphLensNode, events map[string]lensEvent) bool {
	// The raw lens carries physical launch proof; keep summary lenses uncluttered.
	if (edge.DerivationRule == correlation.NativeLaunchRule || edge.DerivationRule == correlation.NativeChildLaunchRule || edge.DerivationRule == correlation.LegacyChildLaunchRule) && detail != "raw" {
		return false
	}
	from := nodes[edge.FromID]
	to := nodes[edge.ToID]
	fromEvent := events[edge.FromID]
	toEvent := events[edge.ToID]
	// Intent-diff artifacts belong ONLY to the "intent" lens (and the raw full
	// graph). Their intent_contract edge starts at a tool_call node, which several
	// lenses (agent-intent, trust-origin, ...) include by endpoint kind -- without
	// this guard the diff nodes leak into those lenses and clutter their summaries.
	isIntentArtifact := strings.HasPrefix(edge.EdgeType, "intent_") || from.Kind == "intent_diff" || to.Kind == "intent_diff"
	if isIntentArtifact && lens != "intent" && detail != "raw" {
		return false
	}
	if detail != "raw" && !edgeIsMaterializedSignal(edge, from, to, fromEvent, toEvent) {
		return false
	}
	switch lens {
	case "security":
		return strings.Contains(edge.EdgeType, "policy") || strings.Contains(edge.EdgeType, "risk") || strings.Contains(edge.EdgeType, "response") ||
			isSecurityKind(from.Kind) || isSecurityKind(to.Kind) || riskForLensEvent(fromEvent) != "" || riskForLensEvent(toEvent) != ""
	case "process":
		return strings.Contains(edge.EdgeType, "process") || from.Kind == "process" || to.Kind == "process" || strings.HasPrefix(edge.FromID, "runtime_process/") || strings.HasPrefix(edge.ToID, "runtime_process/")
	case "file-artifact":
		return strings.Contains(edge.EdgeType, "file") || strings.Contains(edge.EdgeType, "artifact") || from.Kind == "file" || to.Kind == "file" || from.Kind == "artifact" || to.Kind == "artifact" ||
			strings.HasPrefix(edge.FromID, "workspace_file/") || strings.HasPrefix(edge.ToID, "workspace_file/") ||
			edge.EdgeType == correlation.UVEdge || edge.EdgeType == correlation.ResidentFileEdge
	case "network-egress":
		return isNetworkEvent(fromEvent.Type) || isNetworkEvent(toEvent.Type) || strings.Contains(edge.EdgeType, "network") || strings.Contains(edge.EdgeType, "egress") || strings.Contains(edge.EdgeType, "llm_call")
	case "data-flow-taint":
		return edge.Derived || strings.Contains(edge.EdgeType, "sensitive_data_flow") || strings.Contains(edge.EdgeType, "sensitive_source") ||
			isSourceEvent(fromEvent.Type, fromEvent.Path) || isSourceEvent(toEvent.Type, toEvent.Path) || isTaintSinkEvent(fromEvent) || isTaintSinkEvent(toEvent)
	case "agent-intent":
		// The LLM-story lens: the llm_call chain (request/response/decided/caused)
		// and each agent's tool calls. Excludes (a) the broad ingest-time
		// llm_intent_caused, which links the response to every action in the window,
		// and (b) the runtime_* event/process plumbing -- both drown the story and
		// both stay in the DB + default/raw lens for full observability.
		if strings.HasPrefix(edge.EdgeType, "runtime_") {
			return false
		}
		return (strings.Contains(edge.EdgeType, "llm_") && edge.EdgeType != "llm_intent_caused") ||
			strings.HasPrefix(edge.EdgeType, "agent_") ||
			from.Kind == "tool_call" || to.Kind == "tool_call"
	case "orchestration":
		// Multi-agent structure: delegation (agent_spawn), peer influence
		// (agent_message + the objectified body), and each agent's tool calls
		// (incl. the refused Attempt-A node).
		return strings.HasPrefix(edge.EdgeType, "agent_") || from.Kind == "agent" || to.Kind == "agent" ||
			strings.HasPrefix(edge.FromID, "agent/") || strings.HasPrefix(edge.ToID, "agent/") ||
			from.Risk == "refused" || to.Risk == "refused"
	case "intent":
		// The declared-vs-actual story: each contract's scope (its tool call /
		// agent) -> the diff verdict -> the observed effects that back it, plus the
		// agent structure that gives the diff its intent origin -- delegation
		// (agent_spawn, 主从), peer influence (agent_message, 对等), and each
		// agent's tool calls. Delegation was missing, so a multi-agent run read as
		// all-peer.
		return strings.HasPrefix(edge.EdgeType, "intent_") ||
			from.Kind == "intent_diff" || to.Kind == "intent_diff" ||
			edge.EdgeType == "agent_spawn" || edge.EdgeType == "agent_message" || edge.EdgeType == "agent_tool_call"
	case "substrate":
		return strings.HasPrefix(edge.EdgeType, "producer_") || strings.Contains(edge.EdgeType, "cgroup") ||
			strings.Contains(edge.EdgeType, "workload") || strings.Contains(edge.EdgeType, "scope_") ||
			strings.HasPrefix(from.Kind, "substrate_") || strings.HasPrefix(to.Kind, "substrate_")
	case "trust-origin":
		return from.TrustOrigin != "" || to.TrustOrigin != "" || from.Kind == "artifact" || to.Kind == "artifact" || from.Kind == "tool_call" || to.Kind == "tool_call"
	case "sandbox-boundary":
		return isBoundaryEvent(fromEvent.Type) || isBoundaryEvent(toEvent.Type) || strings.Contains(edge.EdgeType, "snapshot") || strings.Contains(edge.EdgeType, "attempt")
	default:
		return true
	}
}

func edgeIsMaterializedSignal(edge GraphLensEdge, from, to GraphLensNode, fromEvent, toEvent lensEvent) bool {
	if edge.Derived {
		return true
	}
	if isStructuralEdge(edge.EdgeType) {
		return true
	}
	if fromEvent.ID != "" || toEvent.ID != "" {
		return eventIsGraphSignal(fromEvent) || eventIsGraphSignal(toEvent)
	}
	if isGraphValueNode(from) || isGraphValueNode(to) {
		return true
	}
	return eventIsGraphSignal(fromEvent) || eventIsGraphSignal(toEvent)
}

func isStructuralEdge(edgeType string) bool {
	switch edgeType {
	case "runtime_tool_call_process", "runtime_tool_call_file",
		"runtime_process_file", "runtime_attempt_file",
		"runtime_event_policy_decision", "policy_decision_risk_signal", "risk_signal_response_action",
		// Legacy llm_intent_caused (nearby response -> syscall) is not rendered.
		// New llm_caused associations require an identified exchange and a unique
		// scoped command match; the old temporal edge supplies no causal anchor.
		"llm_call", "llm_request", "llm_response", "llm_caused",
		"attempt_snapshot", "snapshot_parent", "promotion_winner",
		"agent_spawn", "agent_message", "agent_tool_call", "agent_syscall", correlation.ResidentIPCEdge, correlation.ResidentFileEdge,
		"intent_contract", "intent_diff_effect", "endpoint_egress_payload", "sensitive_source_payload", "payload_egress_attempt", "confirmed_sensitive_data_flow", "candidate_sensitive_data_flow", "endpoint_execution_reference":
		return true
	default:
		return strings.Contains(edgeType, "policy") || strings.Contains(edgeType, "risk") ||
			strings.Contains(edgeType, "response") || strings.Contains(edgeType, "artifact")
	}
}

func isGraphValueNode(node GraphLensNode) bool {
	switch node.Kind {
	case "tool_call", "process", "artifact", "file", "policy_decision", "risk_signal", "response_action", "attempt", "snapshot", "agent", "message", "relay", "llm_call", "llm_prompt", "llm_completion", "intent_diff":
		return true
	default:
		return false
	}
}

func eventIsGraphSignal(ev lensEvent) bool {
	if ev.ID == "" {
		return false
	}
	if riskForLensEvent(ev) != "" || isNetworkEvent(ev.Type) || isSourceEvent(ev.Type, ev.Path) || isBoundaryEvent(ev.Type) {
		return true
	}
	switch ev.Type {
	case "execve", "file_write", "file_create", "file_modify", "artifact_export", "tool_call", "llm_call", "llm_intent", "process_start":
		return true
	default:
		return false
	}
}

func sortedLensNodes(nodes map[string]GraphLensNode, used map[string]bool) []GraphLensNode {
	out := make([]GraphLensNode, 0, len(used))
	for id := range used {
		node, ok := nodes[id]
		if !ok {
			node = inferLensNode(id)
		}
		out = append(out, node)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func egressGroupNode(edge GraphLensEdge) GraphLensNode {
	label := "risky egress group"
	destinations := stringsFromEdgeData(edge.Data, "destinations")
	if len(destinations) > 0 {
		label = "risky egress: " + destinations[0]
		if len(destinations) > 1 {
			label += fmt.Sprintf(" +%d", len(destinations)-1)
		}
	}
	return GraphLensNode{
		ID:          edge.ToID,
		Kind:        "egress_group",
		Subtype:     "risky_egress",
		Label:       label,
		Risk:        "high",
		TrustOrigin: "derived_summary",
		Data: map[string]any{
			"source_count":     valueFromMap(edge.Data, "source_count"),
			"sink_count":       valueFromMap(edge.Data, "sink_count"),
			"destinations":     destinations,
			"sensitive_paths":  stringsFromEdgeData(edge.Data, "sensitive_paths"),
			"derivation_rule":  edge.DerivationRule,
			"confidence":       edge.Confidence,
			"evidence_ref_cnt": len(edge.EvidenceRefs),
		},
	}
}

func lensEdgePriority(e GraphLensEdge, nodes map[string]GraphLensNode) int {
	rare := map[string]bool{"file": true, "artifact": true, "policy_decision": true, "response_action": true, "risk_signal": true}

	if e.Derived {
		return 0
	}
	et := e.EdgeType
	for _, s := range []string{"policy", "risk", "response", "artifact", "taint", "data_flow", "file", "llm_"} {
		if strings.Contains(et, s) {
			return 0
		}
	}
	for _, id := range []string{e.FromID, e.ToID} {
		if n, ok := nodes[id]; ok && rare[n.Kind] {
			return 0
		}
	}
	return 1
}

// A stable pass for each of the two ranks gives the same prefix as a stable
// sort, without reordering the focus list or sorting edges outside the limit.
func splitAndLimitLensEdges(edges []GraphLensEdge, priorities []int, limit int) ([]GraphLensEdge, []GraphLensEdge, bool) {
	truncated := limit > 0 && len(edges) > limit
	canonical := []GraphLensEdge{}
	derived := []GraphLensEdge{}
	for rank := 0; rank <= 1; rank++ {
		for i, priority := range priorities {
			if priority != rank {
				continue
			}
			if edges[i].Derived {
				derived = append(derived, edges[i])
			} else {
				canonical = append(canonical, edges[i])
			}
			if truncated && len(canonical)+len(derived) == limit {
				return canonical, derived, true
			}
		}
	}
	return canonical, derived, truncated
}

func buildGraphLensOverlays(nodes map[string]GraphLensNode, selected []GraphLensNode, overlays []string) []GraphLensOverlay {
	if len(overlays) == 0 {
		return nil
	}
	want := map[string]bool{}
	for _, overlay := range overlays {
		want[overlay] = true
	}
	var out []GraphLensOverlay
	for _, node := range selected {
		full := nodes[node.ID]
		if want["risk"] || want["security"] {
			if full.Risk != "" {
				out = append(out, GraphLensOverlay{TargetID: node.ID, Kind: "risk", Label: full.Risk, Severity: full.Risk})
			}
		}
		if want["trust"] && full.TrustOrigin != "" {
			out = append(out, GraphLensOverlay{TargetID: node.ID, Kind: "trust_origin", Label: full.TrustOrigin})
		}
	}
	return out
}

func cleanOverlays(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			part = strings.ToLower(strings.TrimSpace(part))
			if part == "" || seen[part] {
				continue
			}
			seen[part] = true
			out = append(out, part)
		}
	}
	return out
}

func graphLensRules(lens string) []string {
	switch lens {
	case "security":
		return []string{"risk rule groups", "policy/risk/response path on focus", "high-risk runtime events"}
	case "process":
		return []string{"process groups by tool_call", "event bursts", "raw detail for full process tree"}
	case "file-artifact":
		return []string{"file path groups", "artifact lineage", "raw detail for individual files"}
	case "network-egress":
		return []string{"network_connect", "metadata_ip", "private_cidr", "dns_query", "tls_read/write"}
	case "data-flow-taint":
		return []string{"secret/file source events", "network sink events", "derived possible_sensitive_data_flow"}
	case "agent-intent":
		return []string{"causal DAG over real evidence: prompt → response → caused exec → send msg"}
	case "orchestration":
		return []string{"agent_spawn (delegation)", "agent_message (peer, body objectified)", "each agent's tool calls incl. refused proposals"}
	case "intent":
		return []string{"contract scope → diff verdict → observed effects", "declared_vs_effect_mismatch / refused_bypass / coverage_gap", "conditional on each action's declared contract, not a global rule"}
	case "substrate":
		return []string{"producer profile → node sensor → workload group → cgroup binding → run", "aggregated by source/scope/cgroup/event type", "pod nodes from bind-cgroup metadata enrichment (k8s api asserted)"}
	case "trust-origin":
		return []string{"trust_origin annotations", "agent/tool/artifact nodes"}
	case "sandbox-boundary":
		return []string{"boundary/tamper/privilege events", "snapshot/attempt edges"}
	default:
		return []string{"run overview groups", "filtered high-value telemetry", "raw detail for full graph"}
	}
}

func graphLensLayout(lens string) string {
	switch lens {
	case "security":
		return "risk_overview"
	case "process":
		return "process_groups"
	case "file-artifact":
		return "file_groups"
	case "network-egress":
		return "egress_map"
	case "data-flow-taint":
		return "source_to_sink"
	case "agent-intent":
		return "intent_to_action"
	case "orchestration":
		return "agent_topology"
	case "intent":
		return "contract_vs_effect"
	case "substrate":
		return "substrate_topology"
	case "trust-origin":
		return "origin_overlay"
	case "sandbox-boundary":
		return "boundary_map"
	default:
		return "run_overview"
	}
}

func inferLensNode(id string) GraphLensNode {
	switch {
	case strings.HasPrefix(id, "runtime_event/"):
		return GraphLensNode{ID: id, Kind: "runtime_event", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "runtime_process/"):
		return GraphLensNode{ID: id, Kind: "runtime_process", Label: lensShortRef(id), TrustOrigin: "runtime_observed"}
	case strings.HasPrefix(id, "workspace_file/"):
		return GraphLensNode{ID: id, Kind: "file", Label: strings.TrimPrefix(id, "workspace_file/"), TrustOrigin: "workspace_state"}
	case strings.HasPrefix(id, "runtime_file/"):
		parts := strings.SplitN(id, "/", 4)
		label := id
		if len(parts) == 4 {
			label = parts[3]
		}
		return GraphLensNode{ID: id, Kind: "file", Label: label, TrustOrigin: "runtime_observed"}
	case strings.HasPrefix(id, "agent/"):
		return GraphLensNode{ID: id, Kind: "agent", Label: strings.TrimPrefix(id, "agent/"), TrustOrigin: "agent_asserted"}
	case strings.HasPrefix(id, "llm_call/"):
		return GraphLensNode{ID: id, Kind: "llm_call", Label: "LLM call", TrustOrigin: "content_addressed"}
	case strings.HasPrefix(id, "diff/"):
		return GraphLensNode{ID: id, Kind: "intent_diff", Label: "intent diff", TrustOrigin: "derived_summary"}
	case strings.HasPrefix(id, "egress_group/"):
		return GraphLensNode{ID: id, Kind: "egress_group", Subtype: "risky_egress", Label: "risky egress group", Risk: "high", TrustOrigin: "derived_summary"}
	case strings.HasPrefix(id, "policy_decision/"):
		return GraphLensNode{ID: id, Kind: "policy_decision", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "risk_signal/"):
		return GraphLensNode{ID: id, Kind: "risk_signal", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "response_action/"):
		return GraphLensNode{ID: id, Kind: "response_action", Label: lensShortRef(id)}
	// App-context entities referenced only as edge endpoints (no table-backed
	// typed node -- e.g. telemetry-ingested runs, or rollout/record-attempt ids
	// that aren't materialized as their own graph node). Type them by their
	// ids.New prefix so they render with a real kind and are counted, instead of
	// falling to a generic "unknown" gray node. This fallback only runs for
	// endpoints not already created from a table, so it never double-counts.
	case strings.HasPrefix(id, "tool-") || strings.HasPrefix(id, "tool_call/"):
		return GraphLensNode{ID: id, Kind: "tool_call", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "record-attempt-") || strings.HasPrefix(id, "attempt-"):
		return GraphLensNode{ID: id, Kind: "attempt", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "rollout-"):
		return GraphLensNode{ID: id, Kind: "rollout", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "session-"):
		return GraphLensNode{ID: id, Kind: "session", Label: lensShortRef(id)}
	case strings.HasPrefix(id, "proc-") || strings.HasPrefix(id, "process-"):
		return GraphLensNode{ID: id, Kind: "process", Label: lensShortRef(id)}
	default:
		return GraphLensNode{ID: id, Kind: "unknown", Label: lensShortRef(id)}
	}
}
