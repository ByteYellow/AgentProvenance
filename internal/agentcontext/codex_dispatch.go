package agentcontext

import (
	"encoding/json"
	"regexp"
	"strconv"
	"time"
)

const codexAppParser = "codex-app-server/v1"
const codexAppChannel = "codex_app_server"

// ToolCallID, Source.SessionID and RecordedAt are on the enclosing entry.
// The handle belongs to the terminal protocol, not the OS process namespace.
type CodexDispatchReceipt struct {
	SchemaVersion string `json:"schema_version"`
	TurnID        string `json:"turn_id"`
	Handle        string `json:"terminal_handle"`
	ExitCode      *int32 `json:"exit_code,omitempty"`
}

var dispatchID = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)

func (d *CodexDispatchReceipt) valid(status string) bool {
	if d == nil || d.SchemaVersion != "agentprov.codex_dispatch/v1" || !dispatchID.MatchString(d.TurnID) || !validNativeHandle(d.Handle) {
		return false
	}
	switch status {
	case "source_dispatch_started":
		return d.ExitCode == nil
	case "source_dispatch_completed":
		return d.ExitCode != nil && *d.ExitCode == 0
	case "source_dispatch_failed":
		return d.ExitCode != nil && *d.ExitCode != 0
	}
	return false
}

// This index can veto an existing transcript chain, never create one.
// Empty stored identities mean conflicting reports rather than absence.
type dispatchIndex struct {
	calls  map[string]CodexDispatchReceipt
	owners map[string]string
}

func (x *dispatchIndex) observe(call string, d CodexDispatchReceipt) {
	if x.calls == nil {
		x.calls = make(map[string]CodexDispatchReceipt)
		x.owners = make(map[string]string)
	}
	if prev, ok := x.owners[d.Handle]; ok && prev != call {
		x.owners[d.Handle] = ""
	} else {
		x.owners[d.Handle] = call
	}
	if prev, ok := x.calls[call]; ok {
		if prev.Handle != d.Handle || prev.TurnID != d.TurnID || (prev.ExitCode != nil && d.ExitCode != nil && *prev.ExitCode != *d.ExitCode) {
			x.calls[call] = CodexDispatchReceipt{}
			return
		}
		if d.ExitCode == nil {
			d.ExitCode = prev.ExitCode
		}
	}
	x.calls[call] = d
}

func (x *dispatchIndex) agrees(call, handle string, exit int32) bool {
	owner, claimed := x.owners[handle]
	d, seen := x.calls[call]
	return (!claimed || owner == call) && (!seen || d.Handle == handle && (d.ExitCode == nil || *d.ExitCode == exit))
}

func isCodexRPC(top row) bool {
	return top["type"] == nil && (top["method"] != nil || top["id"] != nil && (top["result"] != nil || top["error"] != nil))
}

// Read only server notifications. Never retain arbitrary RPC messages,
// terminal output, permission requests or an application-supplied OS pid.
func (p *parser) codexRPC(top row) bool {
	p.Source.Channel, p.Source.ParserVersion = codexAppChannel, codexAppParser
	method := text(top, "method")
	if top["id"] != nil || top["result"] != nil || top["error"] != nil || (method != "item/started" && method != "item/completed") {
		return true
	}
	params := obj(top["params"])
	item := obj(params["item"])
	if text(item, "type") != "commandExecution" || text(item, "source") != "unifiedExecStartup" {
		return true
	}
	thread, turn, call := text(params, "threadId"), text(params, "turnId"), text(item, "id")
	invalid := func() bool {
		p.issue("invalid_codex_dispatch", "commandExecution")
		*p.counts().Failed++
		return true
	}
	t := &CodexDispatchReceipt{SchemaVersion: "agentprov.codex_dispatch/v1", TurnID: turn, Handle: text(item, "processId")}
	if !dispatchID.MatchString(thread) || !dispatchID.MatchString(call) {
		return invalid()
	}
	key, state := "startedAtMs", text(item, "status")
	if method == "item/completed" {
		key = "completedAtMs"
		if (state != "completed" && state != "failed") || json.Unmarshal(item["exitCode"], &t.ExitCode) != nil {
			return invalid()
		}
	} else {
		if state != "inProgress" || (item["exitCode"] != nil && string(item["exitCode"]) != "null") {
			return invalid()
		}
		state = "started"
	}
	ms, err := strconv.ParseInt(string(params[key]), 10, 64)
	status := "source_dispatch_" + state
	if err != nil || ms <= 0 || ms > 253402300799999 || !t.valid(status) {
		return invalid()
	}
	p.identify(thread)
	before := len(p.Records)
	// Files from separate connections can both start at line one in the same
	// thread. Keep different reported events visible even at that position.
	sourceKey := p.positionKey("dispatch:" + digest([]any{turn, call, status, t.Handle, t.ExitCode, ms}))
	p.add("session", sourceKey, "", call, "", status, time.UnixMilli(ms).UTC().Format(time.RFC3339Nano), nil)
	if len(p.Records) > before {
		p.Records[before].codexDispatch = t
		p.Records[before].MissingReason = "codex_routing_metadata_only"
	}
	return true
}
