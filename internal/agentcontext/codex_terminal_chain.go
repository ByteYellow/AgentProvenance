package agentcontext

import (
	"database/sql"
	"sort"
	"time"

	"github.com/byteyellow/agentprovenance/internal/provenance"
)

type CodexTerminalSpan struct {
	// Begin and Yield must agree with the separately ingested application call.
	Begin, Yield, End time.Time
	Refs              []string
}

type terminalRecord struct {
	call, tool, kind, source, ref string
	seq                           int64
	at                            time.Time
	receipt                       *CodexTerminalReceipt
}
type terminalPair struct{ begin, result *terminalRecord }
type terminalSession struct {
	source  string
	blocked bool
	calls   map[string]*terminalPair
	routes  dispatchIndex
}

func (p terminalPair) ordered() bool {
	return p.begin != nil && p.result != nil && p.begin.source == p.result.source && p.begin.seq < p.result.seq &&
		p.result.tool == p.begin.tool && !p.begin.at.IsZero() && !p.result.at.IsZero() && !p.result.at.Before(p.begin.at)
}

const MaxTerminalReceiptRefs = 512

// A handle has meaning only within one complete native session. Conflicts,
// interactive writes and missing results invalidate its chain, not prior
// synchronous evidence. Source sequence and recorded time must both agree.
func (s *terminalSession) spans(dest map[string]CodexTerminalSpan) {
	if s.blocked {
		return
	}
	launches := map[string][]terminalPair{}
	polls := map[string][]terminalPair{}
	for _, p := range s.calls {
		if p.begin == nil || p.begin.receipt == nil {
			return
		}
		x := p.begin.receipt
		switch x.Kind {
		case "launch":
			if !p.ordered() || p.result.receipt == nil || p.result.receipt.Kind == "unknown_result" {
				return
			}
			if p.result.receipt.Kind == "running" {
				h := p.result.receipt.Handle
				launches[h] = append(launches[h], *p)
			}
		case "poll", "input", "unknown_poll":
			if !validNativeHandle(x.Handle) {
				return
			}
			polls[x.Handle] = append(polls[x.Handle], *p)
		default:
			return
		}
	}
	for h, starts := range launches {
		if !validNativeHandle(h) || len(starts) != 1 {
			continue
		}
		p := starts[0]
		q := polls[h]
		if len(q) == 0 || 2+2*len(q) > MaxTerminalReceiptRefs {
			continue
		}
		sort.Slice(q, func(i, j int) bool { return q[i].begin.seq < q[j].begin.seq })
		end := p.result
		closed := false
		refs := []string{p.begin.ref, p.result.ref}
		ok := true
		for _, r := range q {
			if _, reportedAsLaunch := s.routes.calls[r.begin.call]; reportedAsLaunch {
				ok = false
				break
			}
			if closed || !r.ordered() || r.begin.seq <= end.seq || r.begin.at.Before(end.at) || r.begin.receipt.Kind != "poll" || r.result.receipt == nil {
				ok = false
				break
			}
			v := r.result.receipt
			switch {
			case v.Kind == "exit" && v.ExitCode != nil:
				closed = true
			case v.Kind == "running" && v.Handle == h:
			default:
				ok = false
			}
			if !ok {
				break
			}
			end = r.result
			refs = append(refs, r.begin.ref, r.result.ref)
		}
		if ok && closed && s.routes.agrees(p.begin.call, h, *end.receipt.ExitCode) {
			dest[p.begin.call] = CodexTerminalSpan{Begin: p.begin.at, Yield: p.result.at, End: end.at, Refs: refs}
		}
	}
}

// ReadCodexTerminalSpans consumes only hash-verified entry metadata, not raw
// stdout. Close index rows before reading their objects on the same transaction.
func ReadCodexTerminalSpans(tx *sql.Tx, run string) (map[string]CodexTerminalSpan, string, error) {
	const limit = 20000
	rows, err := tx.Query(`SELECT e.id,e.source_id,e.session_id,e.tool_call_id,e.kind,e.tool_name,e.object_hash,e.source_sequence,e.recorded_at,
		r.status,COALESCE(o.size_bytes,0),EXISTS(SELECT 1 FROM agent_context_entries x WHERE x.run_id=e.run_id
		AND x.tool_call_id=e.tool_call_id AND (x.session_id!=e.session_id OR (x.source_id!=e.source_id AND NOT (
			x.kind='session' AND x.parser_version=? AND x.status IN ('source_dispatch_started','source_dispatch_completed','source_dispatch_failed')))))
		FROM agent_context_entries e JOIN agent_context_reports r ON r.source_id=e.source_id AND r.run_id=e.run_id AND r.harness='codex'
		AND NOT EXISTS(SELECT 1 FROM agent_context_reports later WHERE later.run_id=r.run_id AND later.source_id=r.source_id
		AND (later.created_at,later.id)>(r.created_at,r.id))
		LEFT JOIN provenance_objects o ON o.run_id=e.run_id AND o.hash=e.object_hash
		WHERE e.run_id=? AND e.tool_call_id!=''
		AND ((e.kind='session' AND e.parser_version=?) OR (e.kind IN ('tool_call','tool_result')
		AND (e.tool_name IN ('exec_command','functions.exec_command','write_stdin','functions.write_stdin')
		OR EXISTS(SELECT 1 FROM agent_context_entries orig WHERE orig.run_id=e.run_id AND orig.tool_call_id=e.tool_call_id
		AND orig.tool_name IN ('exec_command','functions.exec_command','write_stdin','functions.write_stdin')))))
		ORDER BY e.source_id,e.source_sequence,e.source_ordinal,e.id LIMIT ?`, codexAppParser, run, codexAppParser, limit+1)
	if err != nil {
		return nil, "", err
	}
	type item struct {
		id, src, session, call, kind, tool, hash, at, status string
		seq                                                  int64
		conflict                                             bool
	}
	var refs []item
	var total int64
	for rows.Next() {
		var i item
		var size int64
		if err := rows.Scan(&i.id, &i.src, &i.session, &i.call, &i.kind, &i.tool, &i.hash, &i.seq, &i.at, &i.status, &size, &i.conflict); err != nil {
			rows.Close()
			return nil, "", err
		}
		if size <= 0 {
			rows.Close()
			return nil, "codex_terminal_evidence_unavailable", nil
		}
		if size > 64<<20-total || len(refs) >= limit {
			rows.Close()
			return nil, "codex_terminal_input_limit", nil
		}
		total += size
		refs = append(refs, i)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, "", err
	}
	sessions := map[string]*terminalSession{}
	for _, i := range refs {
		var e Entry
		if err := provenance.ReadObjectPayload(tx, run, i.hash, &e); err != nil {
			return nil, "codex_terminal_evidence_unavailable", nil
		}
		if e.SchemaVersion != SchemaVersion || e.ID != i.id || e.RunID != run || e.Source.Harness != "codex" || e.Source.ID != i.src || e.Source.SessionID != i.session ||
			e.ToolCallID != i.call || e.Kind != i.kind || e.ToolName != i.tool || e.RecordedAt != i.at || e.Sequence != i.seq {
			return nil, "codex_terminal_evidence_mismatch", nil
		}
		if e.ExecutionScope == PriorContext {
			continue
		}
		s := sessions[i.session]
		if s == nil {
			s = &terminalSession{calls: map[string]*terminalPair{}}
			sessions[i.session] = s
		}
		if i.kind == "session" {
			if e.Source.Channel != codexAppChannel || e.Source.ParserVersion != codexAppParser || !e.CodexDispatch.valid(e.Status) {
				return nil, "codex_terminal_evidence_mismatch", nil
			}
			if e.ExecutionScope != CurrentExecution || i.session == "" || i.status != "ok" {
				s.blocked = true
			}
			s.routes.observe(i.call, *e.CodexDispatch)
			continue
		}
		if s.source == "" {
			s.source = i.src
		}
		if e.ExecutionScope != CurrentExecution || i.session == "" || s.source != i.src || i.status != "ok" || i.conflict {
			s.blocked = true
			continue
		}
		r := &terminalRecord{call: i.call, kind: e.Kind, tool: nativeTerminalTool(i.tool), source: i.src, ref: i.hash, seq: i.seq, receipt: e.CodexTerminal}
		r.at, err = time.Parse(time.RFC3339Nano, i.at)
		if err != nil || r.tool == "" || !r.receipt.valid(r.kind, r.tool) {
			s.blocked = true
			continue
		}
		p := s.calls[r.call]
		if p == nil {
			p = &terminalPair{}
			s.calls[r.call] = p
		}
		if r.kind == "tool_call" {
			if p.begin != nil {
				s.blocked = true
			}
			p.begin = r
		} else {
			if p.result != nil {
				s.blocked = true
			}
			p.result = r
		}
	}
	out := map[string]CodexTerminalSpan{}
	for _, s := range sessions {
		s.spans(out)
	}
	return out, "", nil
}

func (t *CodexTerminalReceipt) valid(kind, tool string) bool {
	if t == nil || t.SchemaVersion != codexTerminalVersion {
		return false
	}
	switch t.Kind {
	case "launch":
		return kind == "tool_call" && tool == "exec_command" && t.Handle == "" && t.ExitCode == nil
	case "poll", "input", "unknown_poll":
		return kind == "tool_call" && tool == "write_stdin" && t.ExitCode == nil && (validNativeHandle(t.Handle) || t.Kind == "unknown_poll" && t.Handle == "")
	case "running":
		return kind == "tool_result" && validNativeHandle(t.Handle) && t.ExitCode == nil
	case "exit":
		return kind == "tool_result" && t.Handle == "" && t.ExitCode != nil
	case "unknown_result":
		return kind == "tool_result" && t.Handle == "" && t.ExitCode == nil
	default:
		return false
	}
}
