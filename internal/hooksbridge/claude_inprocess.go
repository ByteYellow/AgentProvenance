package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/provenance"
)

type claudeFileCall struct {
	call     correlationCall
	tool     string // "Read", "Write", "Edit"
	filePath string
	session  string
}

func isInProcessFileEvent(e *correlationEvent) (isWrite bool, ok bool) {
	if e == nil || e.scope.source != "agentprov_ebpf" || e.scope.instance == "" || e.filePath == "" {
		return false, false
	}
	switch e.typ {
	case "file_write", "file_rename", "file_unlink":
		return true, true
	case "file_open":
		return e.fileMode == "write", true
	case "syscall_result":
		if !e.result {
			return false, false
		}
		return e.fileMode == "write", true
	default:
		return false, false
	}
}

func cleanAbsoluteFilePath(raw string) (string, bool) {
	if raw == "" || !path.IsAbs(raw) || strings.ContainsAny(raw, "\x00\r\n") {
		return "", false
	}
	clean := path.Clean(raw)
	if clean == "/" || clean != raw {
		return "", false
	}
	return clean, true
}

// claudeInProcessFileCalls loads verified Claude built-in Read/Write/Edit tool
// declarations with clean absolute file paths. Ambiguous or multi-session IDs
// are excluded so callers fail closed.
func claudeInProcessFileCalls(tx *sql.Tx, run string, calls []correlationCall, report *CorrelationReport) (map[string]claudeFileCall, map[string]string, error) {
	byCall := map[string]correlationCall{}
	for _, c := range calls {
		byCall[c.id] = c
	}
	rows, err := tx.Query(
		"SELECT e.tool_call_id, e.session_id, e.tool_name, e.object_hash "+
			"FROM agent_context_entries e "+
			"LEFT JOIN (SELECT DISTINCT source_id, harness FROM agent_context_reports WHERE run_id=?) r ON r.source_id=e.source_id "+
			"WHERE e.run_id=? AND e.kind='tool_call' AND e.tool_call_id!='' "+
			"LIMIT ?", run, run, maxCorrelationCalls+1)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	type rowInfo struct {
		session, tool, hash string
		count               int
	}
	seen := map[string]rowInfo{}
	for rows.Next() {
		var cid, sess, tool, hash string
		if err := rows.Scan(&cid, &sess, &tool, &hash); err != nil {
			return nil, nil, err
		}
		cur := seen[cid]
		cur.count++
		if cur.count == 1 {
			cur.session, cur.tool, cur.hash = sess, tool, hash
		} else if cur.session != sess || cur.tool != tool || cur.hash != hash {
			cur.session, cur.tool, cur.hash = "", "", ""
		}
		seen[cid] = cur
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if len(seen) > maxCorrelationCalls {
		report.InputComplete = false
		report.Issues = append(report.Issues, "claude_inprocess_input_limit")
		return nil, nil, nil
	}

	// Verify harness='claude' per tool_call_id via a single grouped query.
	hRows, err := tx.Query(
		"SELECT e.tool_call_id FROM agent_context_entries e "+
			"LEFT JOIN (SELECT DISTINCT source_id, harness FROM agent_context_reports WHERE run_id=?) r ON r.source_id=e.source_id "+
			"WHERE e.run_id=? AND e.kind='tool_call' AND e.tool_call_id!='' GROUP BY e.tool_call_id "+
			"HAVING count(DISTINCT e.session_id)=1 AND min(CASE WHEN e.session_id!='' AND r.harness='claude' THEN 1 ELSE 0 END)=1 LIMIT ?",
		run, run, maxCorrelationCalls+1)
	if err != nil {
		return nil, nil, err
	}
	defer hRows.Close()
	claudeIDs := map[string]bool{}
	for hRows.Next() {
		var cid string
		if err := hRows.Scan(&cid); err != nil {
			return nil, nil, err
		}
		claudeIDs[cid] = true
	}
	if err := hRows.Err(); err != nil {
		return nil, nil, err
	}

	toolNames := map[string]string{}
	fileCalls := map[string]claudeFileCall{}
	budget := int64(maxCorrelationBytes)
	for cid, info := range seen {
		if !claudeIDs[cid] || info.tool == "" || info.session == "" {
			continue
		}
		toolNames[cid] = info.tool
		if info.tool != "Read" && info.tool != "Write" && info.tool != "Edit" {
			continue
		}
		call, ok := byCall[cid]
		if !ok {
			continue
		}
		fp, ok, err := readDeclaredFilePath(tx, run, info.hash, &budget)
		if err != nil {
			return nil, nil, err
		}
		if budget < 0 {
			report.InputComplete = false
			report.Issues = append(report.Issues, "claude_inprocess_input_limit")
			return nil, nil, nil
		}
		if !ok {
			continue
		}
		fileCalls[cid] = claudeFileCall{call: call, tool: info.tool, filePath: fp, session: info.session}
	}
	return fileCalls, toolNames, nil
}

func readDeclaredFilePath(tx *sql.Tx, run, objectHash string, budget *int64) (string, bool, error) {
	if objectHash == "" {
		return "", false, nil
	}
	var e agentcontext.Entry
	if provenance.ReadObjectPayload(tx, run, objectHash, &e) != nil ||
		e.SchemaVersion != agentcontext.SchemaVersion || e.RunID != run ||
		e.Content.State != "stored" || e.Content.Redacted ||
		e.Content.Ref == "" || e.Content.Bytes == nil || *e.Content.Bytes <= 0 || *e.Content.Bytes > 65536 {
		return "", false, nil
	}
	*budget -= *e.Content.Bytes
	if *budget < 0 {
		return "", false, nil
	}
	page, err := provenance.ReadTextContentPage(tx, run, e.Content.Ref, 0, *e.Content.Bytes)
	if err != nil || page.Redacted || page.HasMore || page.TotalBytes != *e.Content.Bytes || int64(len(page.Content)) != page.TotalBytes {
		return "", false, nil
	}
	digest := sha256.Sum256([]byte(page.Content))
	if hex.EncodeToString(digest[:]) != page.SHA256 || page.SHA256 != e.Content.SHA256 {
		return "", false, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(page.Content), &fields) != nil {
		return "", false, nil
	}
	if _, hasCmd := fields["command"]; hasCmd {
		return "", false, nil
	}
	var rawPath string
	if json.Unmarshal(fields["file_path"], &rawPath) != nil {
		return "", false, nil
	}
	clean, ok := cleanAbsoluteFilePath(rawPath)
	return clean, ok, nil
}

// claudeInProcessLinks attributes T2-L1 file operations emitted directly by
// the unique Claude client process to verified Read/Write/Edit tool calls when
// no competing in-process tool can access the same path concurrently.
func claudeInProcessLinks(tx *sql.Tx, run string, calls []correlationCall, events []correlationEvent, known []correlationLink, supplement func() ([]correlationEvent, error), report *CorrelationReport) ([]correlationLink, error) {
	if len(calls) == 0 || !report.InputComplete || report.UnclockedCalls > 0 {
		return nil, nil
	}
	clientByScope := map[processScope]map[processScope]*correlationEvent{}
	for i := range events {
		e := &events[i]
		if !nativeClient(e, "claude") || e.scope.source != "agentprov_ebpf" || e.scope.instance == "" {
			continue
		}
		capScope := captureScope(e.scope)
		if clientByScope[capScope] == nil {
			clientByScope[capScope] = map[processScope]*correlationEvent{}
		}
		clientByScope[capScope][e.scope] = e
	}
	if len(clientByScope) == 0 {
		return nil, nil
	}
	// Keep only scopes with a unique Claude client process.
	uniqueClients := map[processScope]*correlationEvent{}
	for _, procs := range clientByScope {
		if len(procs) != 1 {
			continue
		}
		for procScope, clientEvt := range procs {
			uniqueClients[procScope] = clientEvt
		}
	}
	if len(uniqueClients) == 0 {
		return nil, nil
	}

	fileCalls, toolNames, err := claudeInProcessFileCalls(tx, run, calls, report)
	if err != nil || !report.InputComplete || len(fileCalls) == 0 {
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
			if linked[e.id] != "" || e.assignedCall != "" {
				continue
			}
			clientEvt, ok := uniqueClients[e.scope]
			if !ok {
				continue
			}
			isWrite, ok := isInProcessFileEvent(e)
			if !ok {
				continue
			}
			cleanPath, ok := cleanAbsoluteFilePath(e.filePath)
			if !ok {
				continue
			}
			var matched []claudeFileCall
			for _, fc := range fileCalls {
				if e.at.Before(fc.call.start) || e.at.After(fc.call.end) {
					continue
				}
				if fc.filePath != cleanPath {
					continue
				}
				if isWrite && fc.tool == "Read" {
					continue
				}
				matched = append(matched, fc)
			}
			if len(matched) == 0 {
				continue
			}
			if len(matched) > 1 {
				report.InProcessAmbiguous++
				continue
			}
			winner := matched[0]
			// Fail closed if any competing in-process call overlaps e.at.
			competing := false
			for _, other := range calls {
				if other.id == winner.call.id || e.at.Before(other.start) || e.at.After(other.end) {
					continue
				}
				otherTool := toolNames[other.id]
				if otherTool == "Bash" {
					// Bash executes in a child process (different process_instance_id),
					// never directly on the Claude client process scope.
					continue
				}
				if otherFC, ok := fileCalls[other.id]; ok {
					// Another verified Read/Write/Edit on a different clean path does not compete.
					if otherFC.session == winner.session && otherFC.filePath != cleanPath {
						continue
					}
					competing = true
					break
				}
				if (otherTool == "Grep" || otherTool == "Glob") && isWrite {
					// Read-only search tools do not perform file mutations.
					continue
				}
				// Any other overlapping in-process tool (including Grep/Glob during a read,
				// or an unverified/unknown tool) keeps this event ambiguous.
				competing = true
				break
			}
			if competing {
				report.InProcessAmbiguous++
				continue
			}
			out = append(out, correlationLink{
				call:   winner.call.id,
				event:  e.id,
				anchor: clientEvt.id,
				prefix: correlation.ClaudeInProcessEdgePrefix,
			})
			linked[e.id] = winner.call.id
			report.InProcessEdges++
		}
	}
	return out, nil
}
