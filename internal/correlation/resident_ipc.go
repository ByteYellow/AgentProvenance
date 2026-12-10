package correlation

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/byteyellow/agentprovenance/internal/contentread"
)

const (
	ResidentIPCSource           = "resident_ipc_observer"
	ResidentIPCReply            = "resident_ipc_reply"
	ResidentIPCEdge             = "resident_operation"
	ResidentIPCRule             = "agentprov.resident_ipc_exchange/v1"
	ResidentCDPDownloadProtocol = "cdp-pipe-download"
)

// Written by the receiver of a private transport, not by the worker. Frame
// hashes cover exact JSON bytes without the transport's newline delimiter.
type ResidentExchange struct {
	Schema        string `json:"schema"`
	Protocol      string `json:"protocol"`
	Run           string `json:"run"`
	Session       string `json:"session"`
	Call          string `json:"call"`
	Executor      string `json:"executor"`
	RequestID     string `json:"request_id"`
	RequestSHA    string `json:"request_sha256"`
	ReplySHA      string `json:"reply_sha256"`
	LinuxTraceSHA string `json:"linux_trace_sha256,omitempty"`
	Sent          string `json:"sent_at"`
	Received      string `json:"received_at"`
}

var residentID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}$`)
var residentHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (x ResidentExchange) Valid() bool {
	if x.LinuxTraceSHA != "" && ((x.Protocol != "jsonrpc-stdio" && x.Protocol != "jupyter-shell" &&
		x.Protocol != ResidentCDPDownloadProtocol) || !residentHash.MatchString(x.LinuxTraceSHA)) {
		return false
	}
	switch x.Protocol {
	case "jsonrpc-stdio", "cdp-pipe", "jupyter-shell":
	case ResidentCDPDownloadProtocol:
		if x.LinuxTraceSHA == "" {
			return false
		}
	default:
		return false
	}
	for _, id := range []string{x.Run, x.Session, x.Call, x.Executor, x.RequestID} {
		if !residentID.MatchString(id) {
			return false
		}
	}
	s, err := time.Parse(time.RFC3339Nano, x.Sent)
	r, err2 := time.Parse(time.RFC3339Nano, x.Received)
	return err == nil && err2 == nil && !r.Before(s) && x.Schema == ResidentIPCRule && residentHash.MatchString(x.RequestSHA) && residentHash.MatchString(x.ReplySHA)
}

func ResidentEventID(raw []byte) string { return fmt.Sprintf("resident-ipc-%x", sha256.Sum256(raw)) }

func DecodeResidentExchange(raw []byte) (ResidentExchange, bool) {
	var x ResidentExchange
	if len(raw) > 4096 || !validResidentJSON(raw) {
		return x, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&x) != nil || !x.Valid() {
		return x, false
	}
	return x, true
}

func MissingResident(event string) Attribution {
	return Compose(Hop{From: "resident/unknown", To: "event/" + event, Coordinates: Coordinates{Mechanism: MechanismResident}, Rule: ResidentIPCRule, Refs: []string{event}, Origin: Derived, Grade: Unknown, Reasons: []Diagnostic{MissingDispatch}})
}

// VerifyResidentIPC is shared by edge construction, detailed readback and
// both offline indexes. Only selected table rows and registered CAS objects
// are readable. A portable graph edge is never itself a verifier.
func VerifyResidentIPC(db contentread.ObjectReader, run, event, call, anchor string, budget *int64) Attribution {
	a, _ := verifyResidentIPC(db, run, event, call, anchor, budget)
	return a
}

func verifyResidentIPC(db contentread.ObjectReader, run, event, call, anchor string, budget *int64) (Attribution, ResidentReceipt) {
	unknown := MissingResident(event)
	var raw, session, exec, at, req, res, start, end, wireID string
	err := db.QueryRow(`SELECT e.payload,e.session_id,e.process_id,e.created_at,p.request_ref,p.reply_ref,t.started_at,t.ended_at,p.request_id
		FROM local_resident_ipc_pins p JOIN events e ON e.run_id=p.run_id AND e.id=p.event_id
		JOIN tool_calls t ON t.run_id=p.run_id AND t.id=p.call_node
		WHERE p.run_id=? AND p.event_id=? AND p.call_node=? AND p.request_ref=? AND e.source=? AND e.event_type=?
		AND e.tool_call_id='' AND e.process_id=p.executor AND length(e.payload)<=4096
		AND (SELECT COUNT(*) FROM graph_edges g WHERE g.run_id=e.run_id AND g.to_id='runtime_event/'||e.id
		  AND g.edge_type IN ('resident_operation','agent_syscall'))=1
		AND EXISTS(SELECT 1 FROM graph_edges g WHERE g.run_id=e.run_id AND g.id='edge-'||e.id AND g.edge_type='resident_operation'
		  AND g.from_id=p.call_node AND g.to_id='runtime_event/'||e.id AND g.source_event_id=p.request_ref)
		AND EXISTS(SELECT 1 FROM agent_context_entries a WHERE a.run_id=p.run_id AND a.object_hash=p.request_ref AND a.kind='tool_call')
		AND EXISTS(SELECT 1 FROM agent_context_entries a WHERE a.run_id=p.run_id AND a.object_hash=p.reply_ref AND a.kind='tool_result')
		AND EXISTS(SELECT 1 FROM graph_edges g WHERE g.run_id=p.run_id AND g.from_id=p.request_ref AND g.to_id=t.id AND g.edge_type='context_tool_call')
		AND EXISTS(SELECT 1 FROM graph_edges g WHERE g.run_id=p.run_id AND g.from_id=p.reply_ref AND g.to_id=t.id AND g.edge_type='context_tool_result')`,
		run, event, call, anchor, ResidentIPCSource, ResidentIPCReply).Scan(&raw, &session, &exec, &at, &req, &res, &start, &end, &wireID)
	if err != nil || ResidentEventID([]byte(raw)) != event {
		return unknown, ResidentReceipt{}
	}
	x, ok := DecodeResidentExchange([]byte(raw))
	if !ok || x.Run != run || x.Executor != exec || x.Received != at || x.Session != session || x.RequestID != wireID {
		return unknown, ResidentReceipt{}
	}
	s, e1 := time.Parse(time.RFC3339Nano, start)
	e, e2 := time.Parse(time.RFC3339Nano, end)
	sent, _ := time.Parse(time.RFC3339Nano, x.Sent)
	received, _ := time.Parse(time.RFC3339Nano, x.Received)
	if e1 != nil || e2 != nil || sent.Before(s) || received.After(e) {
		return unknown, ResidentReceipt{}
	}
	a := readResidentFrame(db, run, req, "tool_call", x.Protocol, budget)
	b := readResidentFrame(db, run, res, "tool_result", x.Protocol, budget)
	if a.CallID != x.Call || b.CallID != x.Call || a.Session != session || b.Session != session ||
		a.HandoffRef != x.RequestID || b.HandoffRef != x.RequestID || a.Digest != x.RequestSHA || b.Digest != x.ReplySHA {
		return unknown, ResidentReceipt{}
	}
	coords := Coordinates{Mechanism: MechanismResident, Invocation: InvocationIPC, Location: LocationLocal}
	if x.Protocol != "jsonrpc-stdio" {
		coords.Invocation = InvocationRPC
	}
	a.CDPFrame = b.CDPFrame
	return Compose(Hop{From: "tool/" + call, To: "executor/" + exec, Coordinates: coords, Rule: ResidentIPCRule, Grade: Bound, Origin: Executor, Verification: "checked", Refs: []string{event, req, a.ContentRef}},
		Hop{From: "executor/" + exec, To: "event/" + event, Coordinates: coords, Rule: ResidentIPCRule, Grade: Verified, Origin: Independent, Verification: "checked", Refs: []string{event, res, b.ContentRef}}), a
}

// An unapproved exchange can expose competing request windows, never a
// winner. Only count scoped, retained exchanges with both caller records.
func UnpinnedResidentReply(db *sql.DB, run, event string) (Attribution, error) {
	a := MissingResident(event)
	rows, err := db.Query(`SELECT DISTINCT t.id,t.started_at,t.ended_at,e.created_at FROM events e
		JOIN events peer ON peer.run_id=e.run_id AND peer.session_id=e.session_id AND peer.process_id=e.process_id
		 AND peer.source=e.source AND peer.event_type=e.event_type
		JOIN graph_edges g ON g.run_id=e.run_id AND g.to_id='runtime_event/'||peer.id AND g.edge_type=?
		JOIN tool_calls t ON t.run_id=e.run_id AND t.id=g.from_id
		WHERE e.run_id=? AND e.id=? AND e.event_type=? AND e.source=? AND e.process_id!='' AND e.session_id!=''
		AND EXISTS(SELECT 1 FROM agent_context_entries q WHERE q.run_id=e.run_id AND q.object_hash=g.source_event_id AND q.kind='tool_call')
		AND EXISTS(SELECT 1 FROM graph_edges h JOIN agent_context_entries r ON r.run_id=h.run_id AND r.object_hash=h.from_id
		 WHERE h.run_id=t.run_id AND h.to_id=t.id AND h.edge_type='context_tool_result' AND r.kind='tool_result')
		LIMIT 4097`, ResidentIPCEdge, run, event, ResidentIPCReply, ResidentIPCSource)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	active, count := 0, 0
	for rows.Next() {
		var id, start, end, at string
		if err := rows.Scan(&id, &start, &end, &at); err != nil {
			return a, err
		}
		count++
		if count > 4096 {
			break
		}
		s, e1 := time.Parse(time.RFC3339Nano, start)
		e, e2 := time.Parse(time.RFC3339Nano, end)
		t, e3 := time.Parse(time.RFC3339Nano, at)
		if e1 == nil && e2 == nil && e3 == nil && !t.Before(s) && !t.After(e) {
			active++
		}
		if active == 2 {
			h := a.Hops[0]
			h.Grade = Ambiguous
			h.Reasons = []Diagnostic{MissingDispatch, SharedWorker, MultipleCandidates}
			return Compose(h), nil
		}
	}
	return a, rows.Err()
}
