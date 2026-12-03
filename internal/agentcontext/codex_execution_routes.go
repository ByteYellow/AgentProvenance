package agentcontext

import (
	"database/sql"
	"errors"
	"time"

	"github.com/byteyellow/agentprovenance/internal/provenance"
)

// CodexExecutionRoute pairs two native application receipts. The handle is not a PID.
type CodexExecutionRoute struct {
	Call, Turn, StartRef, EndRef string
}

func ReadCodexExecutionRoutes(tx *sql.Tx, run, session string) (map[string]CodexExecutionRoute, error) {
	// Inspect all sessions in this run: a terminal number can be reused by another connection.
	rows, err := tx.Query(`SELECT e.id,e.session_id,e.source_id,e.object_hash,r.status,o.size_bytes
		FROM agent_context_entries e LEFT JOIN agent_context_reports r ON r.source_id=e.source_id AND r.run_id=e.run_id
		AND NOT EXISTS (SELECT 1 FROM agent_context_reports x WHERE x.source_id=r.source_id AND x.run_id=r.run_id AND (x.created_at,x.id)>(r.created_at,r.id))
		LEFT JOIN provenance_objects o ON o.hash=e.object_hash AND o.run_id=e.run_id
		WHERE e.run_id=? AND e.parser_version=? LIMIT 20001`, run, codexAppParser)
	if err != nil {
		return nil, err
	}
	type index struct {
		id, session, source, hash string
		status                    sql.NullString
		size                      sql.NullInt64
	}
	var refs []index
	var bytes int64
	for rows.Next() {
		var i index
		if err = rows.Scan(&i.id, &i.session, &i.source, &i.hash, &i.status, &i.size); err != nil {
			rows.Close()
			return nil, err
		}
		if !i.size.Valid || i.size.Int64 <= 0 || i.size.Int64 > 64<<20-bytes || len(refs) >= 20000 {
			rows.Close()
			return nil, errors.New("native dispatch evidence missing or exceeds input limit")
		}
		bytes += i.size.Int64
		refs = append(refs, i)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	type pair struct {
		route         CodexExecutionRoute
		thread, src   string
		start, end    int64
		begin, finish time.Time
		bad           bool
	}
	byHandle := map[string]*pair{}
	byCall := map[string]string{}
	for _, i := range refs {
		var e Entry
		if err = provenance.ReadObjectPayload(tx, run, i.hash, &e); err != nil {
			return nil, err
		}
		if e.SchemaVersion != SchemaVersion || e.ID != i.id || e.RunID != run || e.Source.ID != i.source ||
			e.Source.SessionID != i.session || e.Source.Harness != "codex" || e.Source.Channel != codexAppChannel || e.Source.ParserVersion != codexAppParser {
			return nil, errors.New("native dispatch entry identity mismatch")
		}
		if e.ExecutionScope == PriorContext {
			continue
		}
		if e.Kind != "session" || !e.CodexDispatch.valid(e.Status) || e.ToolCallID == "" || i.status.String != "ok" || e.ExecutionScope != CurrentExecution {
			return nil, errors.New("incomplete native dispatch source")
		}
		d := e.CodexDispatch
		q := byHandle[d.Handle]
		if q == nil {
			q = &pair{route: CodexExecutionRoute{Call: e.ToolCallID, Turn: d.TurnID}, thread: i.session, src: i.source}
			byHandle[d.Handle] = q
		}
		if i.session != q.thread || q.src != i.source || e.ToolCallID != q.route.Call || d.TurnID != q.route.Turn {
			q.bad = true
		}
		if prev, ok := byCall[e.ToolCallID]; ok && prev != d.Handle {
			q.bad = true
			byHandle[prev].bad = true
		} else {
			byCall[e.ToolCallID] = d.Handle
		}
		at, err := time.Parse(time.RFC3339Nano, e.RecordedAt)
		if err != nil {
			return nil, err
		}
		if d.ExitCode == nil {
			if q.route.StartRef != "" {
				q.bad = true
			}
			q.route.StartRef = i.hash
			q.start = e.Sequence
			q.begin = at
		} else {
			if q.route.EndRef != "" {
				q.bad = true
			}
			q.route.EndRef = i.hash
			q.end = e.Sequence
			q.finish = at
		}
	}
	out := map[string]CodexExecutionRoute{}
	for h, q := range byHandle {
		if !q.bad && q.thread == session && q.route.StartRef != "" && q.route.EndRef != "" && q.start < q.end && !q.finish.Before(q.begin) {
			out[h] = q.route
		}
	}
	return out, nil
}
