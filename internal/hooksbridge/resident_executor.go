package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/provenance"
)

type residentBinding struct {
	id         string
	sessionID  string
	executorID string // process_instance_id or fallback pid string
	pid        int64
	source     string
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
		"SELECT id, COALESCE(session_id,''), COALESCE(process_id,''), COALESCE(binding_source,''), COALESCE(tool_call_id,'') "+
			"FROM execution_context_bindings WHERE run_id=? AND COALESCE(process_id,'')!=''", run)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []residentBinding
	for rows.Next() {
		var b residentBinding
		var toolCallID string
		if err := rows.Scan(&b.id, &b.sessionID, &b.executorID, &b.source, &toolCallID); err != nil {
			return nil, err
		}
		if b.sessionID == "" || toolCallID != "" {
			continue
		}
		switch b.source {
		case "resident_executor", "jupyter_kernel", "browser_context":
		default:
			continue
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
		"SELECT e.tool_call_id, e.session_id, COALESCE(e.source_key,''), COALESCE(e.object_hash,''), COALESCE(r.harness,'') "+
			"FROM agent_context_entries e "+
			"LEFT JOIN (SELECT DISTINCT source_id, harness FROM agent_context_reports WHERE run_id=?) r ON r.source_id=e.source_id "+
			"WHERE e.run_id=? AND e.kind='tool_call' AND e.tool_call_id!='' LIMIT ?",
		run, run, maxCorrelationCalls+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string][]correlation.ResidentRequest{}
	seen := map[string]bool{}
	budget := int64(maxCorrelationBytes)
	for rows.Next() {
		var cid, sess, srcKey, objHash, harness string
		if err := rows.Scan(&cid, &sess, &srcKey, &objHash, &harness); err != nil {
			return nil, err
		}
		if !sessions[sess] || seen[cid] {
			continue
		}
		c, ok := byCall[cid]
		if !ok {
			continue
		}
		seen[cid] = true
		handoffRef, err := readResidentHandoffRef(tx, run, objHash, &budget)
		if err != nil {
			return nil, err
		}
		if budget < 0 {
			report.InputComplete = false
			report.Issues = append(report.Issues, "resident_executor_input_limit")
			return nil, nil
		}
		origin := correlation.Harness
		if handoffRef != "" {
			origin = correlation.Executor
		}
		inv := correlation.InvocationIPC
		if harness == "jupyter" || harness == "browser" {
			inv = correlation.InvocationRPC
		}
		reqID := srcKey
		if reqID == "" {
			reqID = cid
		}
		out[sess] = append(out[sess], correlation.ResidentRequest{
			ToolCallID: cid,
			RequestID:  reqID,
			Start:      c.start,
			End:        c.end,
			HandoffRef: handoffRef,
			Origin:     origin,
			Invocation: inv,
			Location:   correlation.LocationLocal,
			Rule:       correlation.ResidentExecutorMethod,
		})
	}
	return out, rows.Err()
}

func readResidentHandoffRef(tx *sql.Tx, run, objectHash string, budget *int64) (string, error) {
	if objectHash == "" {
		return "", nil
	}
	var e agentcontext.Entry
	if provenance.ReadObjectPayload(tx, run, objectHash, &e) != nil ||
		e.SchemaVersion != agentcontext.SchemaVersion || e.RunID != run ||
		e.Content.State != "stored" || e.Content.Redacted ||
		e.Content.Ref == "" || e.Content.Bytes == nil || *e.Content.Bytes <= 0 || *e.Content.Bytes > 65536 {
		return "", nil
	}
	*budget -= *e.Content.Bytes
	if *budget < 0 {
		return "", nil
	}
	page, err := provenance.ReadTextContentPage(tx, run, e.Content.Ref, 0, *e.Content.Bytes)
	if err != nil || page.Redacted || page.HasMore || page.TotalBytes != *e.Content.Bytes || int64(len(page.Content)) != page.TotalBytes {
		return "", nil
	}
	digest := sha256.Sum256([]byte(page.Content))
	if hex.EncodeToString(digest[:]) != page.SHA256 || page.SHA256 != e.Content.SHA256 {
		return "", nil
	}
	var fields map[string]any
	if json.Unmarshal([]byte(page.Content), &fields) != nil {
		return "", nil
	}
	for _, k := range []string{"handoff_ref", "parent_msg_id", "msg_id", "request_id"} {
		if v, ok := fields[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), nil
		}
	}
	return "", nil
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
			if !found && e.scope.pid > 0 && !ambiguousPID[e.scope.pid] {
				b, found = byPID[e.scope.pid]
			}
			if !found {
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
