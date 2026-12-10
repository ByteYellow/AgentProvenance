package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

// IngestRuntimeHandoffReceipts validates and persists locally received
// agentprov.runtime_t2_handoff/v1 receipts with local SHA-256 admission pins.
func IngestRuntimeHandoffReceipts(tx *sql.Tx, receipts []correlation.RuntimeHandoffReceipt) ([]string, error) {
	return IngestRuntimeHandoffReceiptsWithPin(tx, receipts, true)
}

// IngestRuntimeHandoffReceiptsWithPin persists runtime_t2_handoff receipts and
// optionally records local_runtime_t2_pins. Unpinned imports remain capped at
// Inferred / Harness on readback.
func IngestRuntimeHandoffReceiptsWithPin(tx *sql.Tx, receipts []correlation.RuntimeHandoffReceipt, localPin bool) ([]string, error) {
	if len(receipts) == 0 {
		return nil, nil
	}
	if localPin {
		if _, err := tx.Exec(correlation.RuntimeHandoffPinDDL); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	ids := make([]string, 0, len(receipts))
	for _, r := range receipts {
		if r.Schema != correlation.RuntimeHandoffSchema || r.RunID == "" || r.CallID == "" || r.Generation == 0 || r.PID <= 0 {
			return nil, errors.New("invalid runtime_t2_handoff receipt")
		}
		if r.Runtime != "python" && r.Runtime != "go" {
			return nil, errors.New("unsupported runtime_t2_handoff runtime")
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		id := correlation.RuntimeHandoffEventType + "-" + hex.EncodeToString(sum[:16])
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO events(id,run_id,session_id,pid,tgid,process_id,source,event_type,payload,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?)`,
			id, r.RunID, r.SessionID, r.PID, r.PID, r.ProcessID,
			"runtime_t2_handoff", correlation.RuntimeHandoffEventType, string(raw), now,
		); err != nil {
			return nil, err
		}
		if localPin {
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO local_runtime_t2_pins(run_id,event_id,sha256) VALUES(?,?,?)`,
				r.RunID, id, correlation.RuntimeHandoffDigest(raw),
			); err != nil {
				return nil, err
			}
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func runtimeHandoffLinks(tx *sql.Tx, runID string, events []correlationEvent, existing []correlationLink, report *CorrelationReport) ([]correlationLink, error) {
	rows, err := tx.Query(
		`SELECT id, payload FROM events WHERE run_id=? AND event_type=? AND length(payload)<=16384 ORDER BY id LIMIT ?`,
		runID, correlation.RuntimeHandoffEventType, maxCorrelationCalls+1,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var receipts []correlation.RuntimeHandoffReceipt
	for count := 1; rows.Next(); count++ {
		if count > maxCorrelationCalls {
			report.InputComplete = false
			report.Issues = append(report.Issues, "runtime_t2_handoff_input_limit")
			return nil, nil
		}
		var id, payload string
		if err := rows.Scan(&id, &payload); err != nil {
			return nil, err
		}
		var r correlation.RuntimeHandoffReceipt
		if json.Unmarshal([]byte(payload), &r) != nil {
			continue
		}
		r.ReceiptID = id
		receipts = append(receipts, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(receipts) == 0 {
		return nil, nil
	}

	claimed := make(map[string]bool, len(existing))
	for _, l := range existing {
		claimed[l.event] = true
	}

	// Load raw payload metadata (tid, monotonic_ns, path) for candidate OS events,
	// unwrapping both flat JSON and wrapped {"raw": ...} eBPF envelopes.
	metaByID := map[string]struct {
		tid         uint64
		monotonicNS uint64
		target      string
	}{}
	evRows, err := tx.Query(
		`SELECT id, payload FROM events WHERE run_id=? AND event_type IN ('file_open','file_write','secret_path','file_rename','file_unlink','network_connect','private_cidr','metadata_ip') AND length(payload)<=65536 ORDER BY id LIMIT ?`,
		runID, maxCorrelationEvents+1,
	)
	if err != nil {
		return nil, err
	}
	defer evRows.Close()
	for count := 1; evRows.Next(); count++ {
		if count > maxCorrelationEvents {
			report.InputComplete = false
			report.Issues = append(report.Issues, "runtime_t2_event_input_limit")
			break
		}
		var id, payload string
		if err := evRows.Scan(&id, &payload); err != nil {
			return nil, err
		}
		tid, monotonicNS, target, ok := correlation.ExtractRuntimeHandoffEventMeta(payload)
		if !ok {
			continue
		}
		metaByID[id] = struct {
			tid         uint64
			monotonicNS uint64
			target      string
		}{tid: tid, monotonicNS: monotonicNS, target: target}
	}
	if err := evRows.Err(); err != nil {
		return nil, err
	}

	var out []correlationLink
	for _, ev := range events {
		if claimed[ev.id] {
			continue
		}
		meta, ok := metaByID[ev.id]
		if !ok || meta.tid == 0 || meta.monotonicNS == 0 {
			continue
		}
		target := ev.filePath
		if target == "" {
			target = meta.target
		}
		dec := correlation.ResolveRuntimeHandoff(correlation.RuntimeHandoffEvent{
			EventID:     ev.id,
			RunID:       runID,
			ProcessID:   ev.scope.instance,
			PID:         int(ev.scope.pid),
			TID:         meta.tid,
			Operation:   ev.typ,
			Target:      target,
			MonotonicNS: meta.monotonicNS,
		}, receipts)
		if dec.Matched {
			out = append(out, correlationLink{
				call:   dec.Receipt.CallID,
				event:  ev.id,
				anchor: dec.Receipt.ReceiptID,
				prefix: correlation.RuntimeHandoffEdgePrefix,
			})
			report.RuntimeT2Edges++
		} else if dec.Attribution.Grade == correlation.Ambiguous {
			report.RuntimeT2Ambiguous++
		}
	}
	return out, nil
}
