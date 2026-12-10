package correlation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/contentread"
)

// Recognize older edges that treated a transcript token as a dispatch receipt.
// These edges do not carry local observer authority.
const ResidentDispatchPrefix = ResidentExecutorEdgePrefix + "dispatch-"

type ResidentReceipt struct {
	CallID     string
	HandoffRef string
	ContentRef string
	Harness    string
	Session    string
	Digest     string
	CodeSHA    string
	CDPURLSHA  string
	CDPFrame   string
}

func WithinResidentLifetime(at time.Time, start, end string) bool {
	s, err := time.Parse(time.RFC3339Nano, start)
	if err != nil || at.IsZero() || at.Before(s) {
		return false
	}
	if end == "" {
		return true
	}
	e, err := time.Parse(time.RFC3339Nano, end)
	return err == nil && !at.After(e)
}

// Re-evaluate a window against the visible binding and competing requests.
func ResidentWindow(db Queryer, run, event, call, binding string) Attribution {
	unknown := MissingResident(event)
	var executor, session, raw, at, bs, be string
	var pid int64
	err := db.QueryRow(`SELECT b.process_id,b.session_id, e.payload,e.pid,e.created_at,b.started_at,b.ended_at FROM execution_context_bindings b
		JOIN events e ON e.run_id=b.run_id AND e.id=? AND e.source='agentprov_ebpf' AND e.tool_call_id='' AND length(e.payload)<=65536
		WHERE b.run_id=? AND b.id=? AND b.tool_call_id='' AND b.binding_source IN ('jupyter_kernel','browser_context','resident_executor')
		AND (e.cgroup_id!='' OR e.container_id!='') AND e.event_type!='process_exit'`,
		event, run, binding).Scan(&executor, &session, &raw, &pid, &at, &bs, &be)
	t, e3 := time.Parse(time.RFC3339Nano, at)
	if err != nil || e3 != nil || pid <= 0 || !WithinResidentLifetime(t, bs, be) || !validResidentJSON([]byte(raw)) {
		return unknown
	}
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return unknown
	}
	child := func(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
	inner := child(m, "payload")
	layers := []map[string]any{child(inner, "raw"), inner, child(m, "raw"), m}
	if _, ok := CaptureOrigin(layers, pid); !ok {
		return unknown
	}
	instance := ""
	for _, l := range layers {
		if v, _ := l["process_instance_id"].(string); v != "" {
			instance = CanonicalProcessInstance(v, pid)
		}
	}
	if executor == "" || (executor != instance && executor != strconv.FormatInt(pid, 10)) {
		return unknown
	}
	rows, err := db.Query(`SELECT t.id,t.started_at,t.ended_at,a.object_hash,a.tool_call_id FROM agent_context_entries a
		LEFT JOIN graph_edges g ON g.run_id=a.run_id AND g.from_id=a.object_hash AND g.edge_type='context_tool_call'
		JOIN tool_calls t ON t.run_id=a.run_id AND t.id=COALESCE(g.to_id,a.tool_call_id)
		WHERE a.run_id=? AND a.kind='tool_call' AND a.session_id=? LIMIT 4097`, run, session)
	if err != nil {
		return unknown
	}
	var active []ResidentRequest
	var selected, native string
	count := 0
	for rows.Next() {
		var id, s, e, r, n string
		if rows.Scan(&id, &s, &e, &r, &n) != nil {
			rows.Close()
			return unknown
		}
		count++
		start, e1 := time.Parse(time.RFC3339Nano, s)
		end, e2 := time.Parse(time.RFC3339Nano, e)
		if e1 != nil || e2 != nil || end.Before(start) || count > 4096 {
			rows.Close()
			return unknown
		}
		if t.Before(start) || t.After(end) {
			continue
		}
		active = append(active, ResidentRequest{ToolCallID: id, RequestID: r, Start: start, End: end, ExecutorID: executor})
		if id == call {
			selected, native = r, n
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil || selected == "" {
		return unknown
	}
	budget := int64(65536)
	receipt := ReadResidentReceipt(db, run, selected, &budget)
	if receipt.CallID != native || receipt.Session != session {
		return unknown
	}
	for i := range active {
		if active[i].ToolCallID == call {
			active[i].HandoffRef = receipt.HandoffRef
		}
	}
	d := ResolveResidentOperation(ResidentOperation{EventID: event, ExecutorID: executor, At: t, HandoffRef: ResidentHandoffRef(layers...)}, active)
	if d.ToolCallID != "" && d.ToolCallID != call {
		return unknown
	}
	return d.Attribution
}

// ReadResidentReceipt follows only same-run, hash-checked retained content.
func ReadResidentReceipt(db contentread.ObjectReader, run, requestRef string, budget *int64) ResidentReceipt {
	return readResidentFrame(db, run, requestRef, "tool_call", "", budget)
}

func readResidentFrame(db contentread.ObjectReader, run, requestRef, kind, protocol string, budget *int64) ResidentReceipt {
	if requestRef == "" {
		return ResidentReceipt{}
	}
	var entry struct {
		SchemaVersion string `json:"schema_version"`
		RunID         string `json:"run_id"`
		Kind          string `json:"kind"`
		ToolCallID    string `json:"tool_call_id"`
		Scope         string `json:"execution_scope"`
		Source        struct {
			Harness string `json:"harness"`
			Session string `json:"session_id"`
		} `json:"source"`
		Content struct {
			State    string `json:"state"`
			Redacted bool   `json:"redacted"`
			Ref      string `json:"ref"`
			Bytes    int64  `json:"bytes"`
			SHA256   string `json:"sha256"`
		} `json:"content"`
	}
	if contentread.ReadObjectPayload(db, run, requestRef, &entry) != nil ||
		entry.SchemaVersion != "agentprovenance.agent_context/v1" || entry.RunID != run ||
		entry.Kind != kind || entry.ToolCallID == "" || entry.Scope != "current_execution" {
		return ResidentReceipt{}
	}
	body := entry.Content
	meta := ResidentReceipt{}
	if protocol == "" {
		meta = ResidentReceipt{CallID: entry.ToolCallID, Harness: entry.Source.Harness, Session: entry.Source.Session}
	}
	if body.State != "stored" || body.Redacted || body.Ref == "" || body.Bytes <= 0 || body.Bytes > 65536 {
		return meta
	}
	*budget -= body.Bytes
	if *budget < 0 {
		return ResidentReceipt{}
	}
	page, err := contentread.ReadTextContentPage(db, run, body.Ref, 0, body.Bytes)
	if err != nil || page.Redacted || page.HasMore || page.TotalBytes != body.Bytes || int64(len(page.Content)) != body.Bytes {
		return ResidentReceipt{}
	}
	digest := sha256.Sum256([]byte(page.Content))
	if hex.EncodeToString(digest[:]) != page.SHA256 || page.SHA256 != body.SHA256 {
		return ResidentReceipt{}
	}
	var fields map[string]any
	decoder := json.NewDecoder(strings.NewReader(page.Content))
	decoder.UseNumber()
	if !validResidentJSON([]byte(page.Content)) || decoder.Decode(&fields) != nil {
		return ResidentReceipt{}
	}
	ref := ResidentHandoffRef(fields)
	if protocol != "" {
		id := residentFrameID(fields, kind, protocol)
		if id == "" {
			return ResidentReceipt{}
		}
		receipt := ResidentReceipt{CallID: entry.ToolCallID, HandoffRef: id, ContentRef: body.Ref,
			Harness: entry.Source.Harness, Session: entry.Source.Session, Digest: body.SHA256}
		if protocol == "jupyter-shell" && kind == "tool_call" {
			content, _ := fields["content"].(map[string]any)
			if code, ok := content["code"].(string); ok {
				sum := sha256.Sum256([]byte(code))
				receipt.CodeSHA = hex.EncodeToString(sum[:])
			}
		}
		if protocol == ResidentCDPDownloadProtocol {
			if kind == "tool_call" {
				params, _ := fields["params"].(map[string]any)
				u, _ := params["url"].(string)
				receipt.CDPURLSHA = traceSHA([]byte(u))
			} else {
				result, _ := fields["result"].(map[string]any)
				receipt.CDPFrame, _ = result["frameId"].(string)
			}
		}
		return receipt
	}
	if ref == "" {
		return meta
	}
	return ResidentReceipt{CallID: entry.ToolCallID, HandoffRef: ref, ContentRef: body.Ref, Harness: entry.Source.Harness, Session: entry.Source.Session}
}

func ResidentHandoffRef(layers ...map[string]any) string {
	for _, layer := range layers {
		for _, key := range []string{"handoff_ref", "parent_msg_id", "msg_id", "request_id"} {
			if v, ok := layer[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}
