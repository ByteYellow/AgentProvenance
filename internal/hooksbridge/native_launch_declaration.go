package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/provenance"
)

type launchDeclaration struct {
	harness, ref, body, command string
	tool, session, source       string
	at                          time.Time
}

// Read the original retained tool input, not a nearby hook's command or stdout.
// Duplicate native call IDs, redacted/omitted inputs and prior-session records
// cannot identify a particular physical launch.
func nativeDeclaration(tx *sql.Tx, run, call string, budget *int64) (launchDeclaration, error) {
	d, err := retainedNativeInput(tx, run, call, budget)
	if d.harness == "claude" && d.tool != "Bash" {
		return launchDeclaration{}, err
	}
	return d, err
}

func retainedNativeInput(tx *sql.Tx, run, call string, budget *int64) (launchDeclaration, error) {
	rows, err := tx.Query("SELECT e.id,e.source_id,e.session_id,e.tool_name,e.object_hash,e.recorded_at,"+
		"coalesce(r.harness,''),coalesce(r.status,''),coalesce(o.size_bytes,0) FROM agent_context_entries e "+
		"LEFT JOIN agent_context_reports r ON r.id=(SELECT id FROM agent_context_reports WHERE run_id=e.run_id AND source_id=e.source_id ORDER BY created_at DESC,id DESC LIMIT 1) "+
		"LEFT JOIN provenance_objects o ON o.run_id=e.run_id AND o.hash=e.object_hash AND o.object_type='agent_context' "+
		"WHERE e.run_id=? AND e.tool_call_id=? AND e.kind='tool_call' LIMIT 2", run, call)
	if err != nil {
		return launchDeclaration{}, err
	}
	var id, src, session, tool, ref, at, harness, status string
	var size int64
	n := 0
	for rows.Next() {
		if err = rows.Scan(&id, &src, &session, &tool, &ref, &at, &harness, &status, &size); err != nil {
			rows.Close()
			return launchDeclaration{}, err
		}
		n++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return launchDeclaration{}, err
	}
	if n != 1 || status != "ok" || session == "" || size <= 0 || size > 1<<20 ||
		!(harness == "claude" && (tool == "Bash" || tool == "Read" || tool == "Grep" || tool == "Glob") || harness == "codex" && (tool == "exec_command" || tool == "functions.exec_command")) {
		return launchDeclaration{}, nil
	}
	*budget -= size
	if *budget < 0 {
		return launchDeclaration{}, nil
	}
	var e agentcontext.Entry
	if provenance.ReadObjectPayload(tx, run, ref, &e) != nil || e.SchemaVersion != agentcontext.SchemaVersion || e.ID != id || e.RunID != run || e.ToolCallID != call ||
		e.Kind != "tool_call" || e.ToolName != tool || e.Source.Channel != "transcript" || e.Source.Harness != harness || e.Source.ID != src || e.Source.SessionID != session ||
		e.ExecutionScope != agentcontext.CurrentExecution || e.RecordedAt != at || e.Content.State != "stored" || e.Content.Redacted ||
		e.Content.Ref == "" || e.Content.Bytes == nil || *e.Content.Bytes <= 0 || *e.Content.Bytes > 65536 {
		return launchDeclaration{}, nil
	}
	*budget -= *e.Content.Bytes
	if *budget < 0 {
		return launchDeclaration{}, nil
	}
	page, err := provenance.ReadTextContentPage(tx, run, e.Content.Ref, 0, *e.Content.Bytes)
	if err != nil || page.Redacted || page.HasMore || page.TotalBytes != *e.Content.Bytes || int64(len(page.Content)) != page.TotalBytes {
		return launchDeclaration{}, nil
	}
	digest := sha256.Sum256([]byte(page.Content))
	if hex.EncodeToString(digest[:]) != page.SHA256 || page.SHA256 != e.Content.SHA256 {
		return launchDeclaration{}, nil
	}
	var input struct {
		Cmd     string `json:"cmd"`
		Command string `json:"command"`
	}
	if json.Unmarshal([]byte(page.Content), &input) != nil {
		return launchDeclaration{}, nil
	}
	command := input.Command
	if harness == "codex" {
		command = input.Cmd
	} else if tool == "Grep" || tool == "Glob" {
		if !nativeSearchInput(tool, page.Content) {
			return launchDeclaration{}, nil
		}
		command = tool // proposedEvent uses only the tool name for native search.
	} else if tool == "Read" {
		// This declaration can exclude a competing shell, never identify one.
		var fields map[string]json.RawMessage
		var file string
		if json.Unmarshal([]byte(page.Content), &fields) != nil || json.Unmarshal(fields["file_path"], &file) != nil ||
			!path.IsAbs(file) || path.Clean(file) != file || file == "/" || strings.ContainsAny(file, "\x00\r\n") {
			return launchDeclaration{}, nil
		}
		for k := range fields {
			switch k {
			case "file_path", "offset", "limit", "pages":
			default:
				return launchDeclaration{}, nil
			}
		}
		command = "read " + path.Base(file)
	}
	ts, err := time.Parse(time.RFC3339Nano, at)
	if err != nil || command == "" {
		return launchDeclaration{}, nil
	}
	return launchDeclaration{harness, ref, e.Content.Ref, command, tool, session, src, ts}, nil
}

// Unknown fields (including commands), invalid paths and malformed options
// keep the search in contention. Never use it to identify a shell.
func nativeSearchInput(tool, body string) bool {
	var input map[string]any
	if json.Unmarshal([]byte(body), &input) != nil {
		return false
	}
	pattern, _ := input["pattern"].(string)
	if pattern == "" || strings.ContainsRune(pattern, 0) {
		return false
	}
	for k, v := range input {
		s, _ := v.(string)
		if tool != "Grep" && k != "pattern" && k != "path" {
			return false
		}
		switch k {
		case "pattern":
		case "path":
			if !path.IsAbs(s) || path.Clean(s) != s || strings.ContainsAny(s, "\x00\r\n") {
				return false
			}
		case "glob", "type":
			if s == "" || strings.ContainsRune(s, 0) {
				return false
			}
		case "output_mode":
			if s != "content" && s != "files_with_matches" && s != "count" {
				return false
			}
		case "head_limit", "offset", "-A", "-B", "-C", "context":
			if n, ok := v.(float64); !ok || n < 0 || n != float64(int(n)) {
				return false
			}
		case "-i", "-n", "multiline":
			if _, ok := v.(bool); !ok {
				return false
			}
		default:
			return false
		}
	}
	return true
}
