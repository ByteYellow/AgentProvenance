package hooksbridge

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/contentread"
	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/store"
)

// ApproveResidentIPC accepts a separately pinned receiver observation. A
// transcript, telemetry import or portable bundle never calls this function.
func ApproveResidentIPC(ctx context.Context, db *sql.DB, run, digest string, raw []byte) (string, error) {
	return ApproveResidentIPCWithTrace(ctx, db, run, digest, raw, nil)
}

func ApproveResidentIPCWithTrace(ctx context.Context, db *sql.DB, run, digest string, raw, trace []byte) (string, error) {
	if len(raw) > 4096 || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return "", errors.New("resident observer digest mismatch")
	}
	x, ok := c.DecodeResidentExchange(raw)
	if !ok || x.Run != run {
		return "", errors.New("invalid resident IPC observation")
	}
	var file c.ResidentFile
	if x.LinuxTraceSHA != "" || trace != nil {
		if fmt.Sprintf("%x", sha256.Sum256(trace)) != x.LinuxTraceSHA {
			return "", errors.New("Linux witness digest mismatch")
		}
		var err error
		file, err = c.ParseResidentFile(trace, run)
		if err != nil {
			return "", err
		}
		if file.Executor != x.Executor || !slices.Contains(file.Requests, x.RequestSHA) {
			return "", errors.New("Linux handoff and receiver disagree")
		}
	}
	id := c.ResidentEventID(raw)
	err := store.WithWriteTx(ctx, db, func(tx *sql.Tx) error {
		var call, req, res string
		err := tx.QueryRow(`SELECT g.to_id,q.object_hash,r.object_hash FROM agent_context_entries q
			JOIN agent_context_entries r ON r.run_id=q.run_id AND r.session_id=q.session_id AND r.tool_call_id=q.tool_call_id AND r.source_id=q.source_id
			JOIN graph_edges g ON g.run_id=q.run_id AND g.from_id=q.object_hash AND g.edge_type='context_tool_call'
			JOIN graph_edges h ON h.run_id=r.run_id AND h.from_id=r.object_hash AND h.edge_type='context_tool_result' AND h.to_id=g.to_id
			WHERE q.run_id=? AND q.session_id=? AND q.tool_call_id=? AND q.kind='tool_call' AND r.kind='tool_result'
			GROUP BY q.run_id HAVING COUNT(*)=1`, run, x.Session, x.Call).Scan(&call, &req, &res)
		if err != nil {
			return fmt.Errorf("unique projected IPC request and reply required: %w", err)
		}
		for _, ref := range []string{req, res} {
			var entry agentcontext.Entry
			if err := contentread.ReadObjectPayload(tx, run, ref, &entry); err != nil {
				return err
			}
			if entry.RunID != run || entry.Source.SessionID != x.Session || entry.ToolCallID != x.Call || agentcontext.ToolNodeID(entry) != call {
				return errors.New("projected IPC call identity mismatch")
			}
		}
		if _, err = tx.Exec(`INSERT INTO local_resident_ipc_pins(run_id,event_id,call_node,executor,request_id,request_ref,reply_ref) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(run_id,event_id) DO NOTHING`, run, id, call, x.Executor, x.RequestID, req, res); err != nil {
			return err
		}
		if _, err = tx.Exec(`INSERT INTO events(id,run_id,session_id,process_id,source,event_type,payload,created_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
			id, run, x.Session, x.Executor, c.ResidentIPCSource, c.ResidentIPCReply, string(raw), x.Received); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
			"edge-"+id, run, call, "runtime_event/"+id, c.ResidentIPCEdge, req, x.Received)
		if err != nil {
			return err
		}
		budget := int64(2 * 65536)
		if c.VerifyResidentIPC(tx, run, id, call, req, &budget).Grade != c.Bound {
			return errors.New("resident observer and retained exchange disagree")
		}
		if trace != nil {
			return admitResidentFile(tx, x, call, trace, file)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

func admitResidentFile(tx *sql.Tx, x c.ResidentExchange, call string, trace []byte, f c.ResidentFile) error {
	id := c.ResidentFileID(x.LinuxTraceSHA)
	for _, row := range []struct{ id, kind, raw string }{
		{f.Witness, c.ResidentFileWitness, string(trace)}, {id, c.ResidentFileWrite, f.Payload()},
	} {
		if _, err := tx.Exec(`INSERT INTO events(id,run_id,session_id,process_id,pid,tgid,ppid,source,event_type,payload,created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, row.id, x.Run, x.Session, f.Process(), f.Child, f.Child, f.Parent, c.ResidentFileSource, row.kind, row.raw, f.At); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM events WHERE id=? AND run_id=? AND session_id=? AND process_id=?
			AND pid=? AND tgid=pid AND ppid=? AND source=? AND event_type=? AND payload=? AND created_at=? AND tool_call_id=''`,
			row.id, x.Run, x.Session, f.Process(), f.Child, f.Parent, c.ResidentFileSource, row.kind, row.raw, f.At).Scan(&n); err != nil || n != 1 {
			return errors.New("conflicting resident file evidence")
		}
	}
	if len(f.Requests) == 1 {
		if _, err := tx.Exec(`INSERT INTO graph_edges(id,run_id,from_id,to_id,edge_type,source_event_id,created_at)
			VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, "edge-"+id, x.Run, call, "runtime_event/"+id, c.ResidentFileEdge, f.Witness, f.At); err != nil {
			return err
		}
		if c.VerifyResidentFile(tx, x.Run, id).Grade != c.Bound {
			return errors.New("resident file edge verification failed")
		}
	}
	return nil
}
