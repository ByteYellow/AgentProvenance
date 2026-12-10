package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

type residentBinding struct {
	id         string
	sessionID  string
	executorID string // process_instance_id or fallback pid string
	pid        int64
	source     string
	start, end string
}

// RegisterResidentExecutorBinding idempotently records a session-scoped
// resident executor binding (jupyter_kernel, browser_context, or
// resident_executor) so CorrelateSyscallsTx can resolve requests on that worker.
func RegisterResidentExecutorBinding(tx *sql.Tx, runID, sessionID, processID, bindingSource, startedAt string) (string, error) {
	runID = strings.TrimSpace(runID)
	sessionID = strings.TrimSpace(sessionID)
	processID = strings.TrimSpace(processID)
	if runID == "" || sessionID == "" || processID == "" {
		return "", nil
	}
	switch bindingSource {
	case "resident_executor", "jupyter_kernel", "browser_context":
	default:
		return "", nil
	}
	sum := sha256.Sum256([]byte(strings.Join([]string{runID, sessionID, processID, bindingSource}, "\x00")))
	id := "bind-resident-" + hex.EncodeToString(sum[:12])
	if _, err := tx.Exec(`INSERT OR IGNORE INTO execution_context_bindings(id,run_id,session_id,tool_call_id,process_id,binding_source,started_at,created_at)
		VALUES(?,?,?,'',?,?,?,?)`, id, runID, sessionID, processID, bindingSource, startedAt, startedAt); err != nil {
		return "", err
	}
	return id, nil
}

func residentBindingsForRun(tx *sql.Tx, run string) ([]residentBinding, error) {
	rows, err := tx.Query(
		"SELECT id, session_id, process_id, binding_source, started_at, ended_at "+
			"FROM execution_context_bindings WHERE run_id=? AND process_id!='' AND session_id!='' AND tool_call_id='' "+
			"AND binding_source IN ('resident_executor','jupyter_kernel','browser_context')", run)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []residentBinding
	for rows.Next() {
		var b residentBinding
		if err := rows.Scan(&b.id, &b.sessionID, &b.executorID, &b.source, &b.start, &b.end); err != nil {
			return nil, err
		}
		if pid, err := strconv.ParseInt(b.executorID, 10, 64); err == nil && pid > 0 {
			b.pid = pid
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func residentRequestsBySession(tx *sql.Tx, run string, calls []correlationCall, sessions map[string]bool, report *CorrelationReport) (map[string][]correlation.ResidentRequest, error) {
	byCall := map[string]correlationCall{}
	for _, c := range calls {
		byCall[c.id] = c
	}
	rows, err := tx.Query(
		"SELECT e.tool_call_id, e.session_id, e.source_key, e.object_hash, COALESCE(g.to_id,e.tool_call_id) "+
			"FROM agent_context_entries e "+
			"LEFT JOIN graph_edges g ON g.run_id=e.run_id AND g.from_id=e.object_hash AND g.edge_type='context_tool_call' "+
			"WHERE e.run_id=? AND e.kind='tool_call' AND e.tool_call_id!='' ORDER BY e.id LIMIT ?",
		run, maxCorrelationCalls+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string][]correlation.ResidentRequest{}
	seen := map[string]bool{}
	budget := int64(maxCorrelationBytes)
	for count := 1; rows.Next(); count++ {
		if count > maxCorrelationCalls {
			report.InputComplete = false
			report.Issues = append(report.Issues, "resident_executor_input_limit")
			return nil, nil
		}
		var native, cid, sess, srcKey, objHash string
		if err := rows.Scan(&native, &sess, &srcKey, &objHash, &cid); err != nil {
			return nil, err
		}
		if !sessions[sess] {
			continue
		}
		if seen[cid] {
			report.InputComplete = false
			report.Issues = append(report.Issues, "resident_request_identity_conflict")
			return nil, nil
		}
		c, ok := byCall[cid]
		if !ok {
			continue
		}
		seen[cid] = true
		receipt := correlation.ReadResidentReceipt(tx, run, objHash, &budget)
		if budget < 0 {
			report.InputComplete = false
			report.Issues = append(report.Issues, "resident_executor_input_limit")
			return nil, nil
		}
		inv := correlation.InvocationIPC
		if receipt.CallID != native || receipt.Session != sess {
			report.InputComplete = false
			report.Issues = append(report.Issues, "resident_declaration_unavailable")
			return nil, nil
		}
		if receipt.Harness == "jupyter" || receipt.Harness == "browser" {
			inv = correlation.InvocationRPC
		}
		reqID := srcKey
		if reqID == "" {
			reqID = cid
		}
		out[sess] = append(out[sess], correlation.ResidentRequest{
			ToolCallID:  cid,
			RequestID:   reqID,
			Start:       c.start,
			End:         c.end,
			HandoffRef:  receipt.HandoffRef,
			EvidenceRef: objHash,
			Origin:      correlation.Harness,
			Invocation:  inv,
			Location:    correlation.LocationLocal,
			Rule:        correlation.ResidentExecutorMethod,
		})
	}
	return out, rows.Err()
}

// residentExecutorLinks attributes runtime events emitted by a bound resident
// executor process (T3: Jupyter kernel, browser context, shared worker) using
// correlation.ResolveResidentOperation. Concurrent requests without explicit
// handoff_ref abstain as Ambiguous (counted in report.ResidentAmbiguous).
func residentExecutorLinks(tx *sql.Tx, run string, calls []correlationCall, events []correlationEvent, known []correlationLink, supplement func() ([]correlationEvent, error), report *CorrelationReport) ([]correlationLink, error) {
	if len(calls) == 0 || !report.InputComplete || report.UnclockedCalls > 0 {
		return nil, nil
	}
	bindings, err := residentBindingsForRun(tx, run)
	if err != nil || len(bindings) == 0 {
		return nil, err
	}
	sessions := map[string]bool{}
	byInstance := map[string]residentBinding{}
	byPID := map[int64]residentBinding{}
	ambiguousInstance := map[string]bool{}
	ambiguousPID := map[int64]bool{}
	for _, b := range bindings {
		sessions[b.sessionID] = true
		if b.pid > 0 {
			if prev, exists := byPID[b.pid]; exists && prev.sessionID != b.sessionID {
				ambiguousPID[b.pid] = true
			}
			byPID[b.pid] = b
		} else {
			if prev, exists := byInstance[b.executorID]; exists && prev.sessionID != b.sessionID {
				ambiguousInstance[b.executorID] = true
			}
			byInstance[b.executorID] = b
		}
	}
	reqsBySession, err := residentRequestsBySession(tx, run, calls, sessions, report)
	if err != nil || !report.InputComplete || len(reqsBySession) == 0 {
		return nil, err
	}
	extra, err := supplement()
	if err != nil || !report.InputComplete {
		return nil, err
	}
	linked := map[string]string{}
	for _, l := range known {
		linked[l.event] = l.call
	}

	var out []correlationLink
	for _, group := range [][]correlationEvent{events, extra} {
		for i := range group {
			e := &group[i]
			if linked[e.id] != "" || e.assignedCall != "" || e.typ == "process_exit" || e.scope.source != "agentprov_ebpf" {
				continue
			}
			var b residentBinding
			var found bool
			if e.scope.instance != "" && !ambiguousInstance[e.scope.instance] {
				b, found = byInstance[e.scope.instance]
			}
			if ambiguousInstance[e.scope.instance] || ambiguousPID[e.scope.pid] {
				continue
			}
			if pidBinding, ok := byPID[e.scope.pid]; found && ok && pidBinding.sessionID != b.sessionID {
				continue
			}
			if !found && e.scope.pid > 0 {
				b, found = byPID[e.scope.pid]
			}
			if !found || !correlation.WithinResidentLifetime(e.at, b.start, b.end) {
				continue
			}
			baseReqs := reqsBySession[b.sessionID]
			if len(baseReqs) == 0 {
				continue
			}
			execID := b.executorID
			if e.scope.instance != "" {
				execID = e.scope.instance
			}
			reqs := make([]correlation.ResidentRequest, len(baseReqs))
			for j, r := range baseReqs {
				r.ExecutorID = execID
				reqs[j] = r
			}
			dec := correlation.ResolveResidentOperation(correlation.ResidentOperation{
				EventID:    e.id,
				ExecutorID: execID,
				At:         e.at,
				HandoffRef: e.handoffRef,
			}, reqs)
			if dec.ToolCallID != "" {
				out = append(out, correlationLink{
					call:   dec.ToolCallID,
					event:  e.id,
					anchor: b.id,
					prefix: correlation.ResidentExecutorEdgePrefix,
				})
				linked[e.id] = dec.ToolCallID
				report.ResidentEdges++
			} else if dec.Attribution.Grade == correlation.Ambiguous {
				report.ResidentAmbiguous++
			}
		}
	}
	return out, nil
}
