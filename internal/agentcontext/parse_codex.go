package agentcontext

import (
	"encoding/json"
	"fmt"
	"strings"
)

func (p *parser) codex(top row) bool {
	rpc := isCodexRPC(top)
	if rpc != (p.Source.Channel == codexAppChannel) && (p.known != 0 || len(p.Records) != 0) {
		p.unsupported = true
		p.issue("mixed_codex_source_formats", "source")
		return false
	}
	if rpc {
		return p.codexRPC(top)
	}
	v, ts := obj(top["payload"]), eventTime(top)
	switch text(top, "type") {
	case "world_state":
		p.add("configuration", p.positionKey("world-state"), "", "", "", "source_world_state", ts, whole(v))
		return true
	case "token_usage_record":
		p.add("session", p.positionKey("usage"), "", "", "", "source_token_usage", ts, whole(v))
		return true
	case "session_meta":
		p.identify(text(v, "id", "session_id"))
		p.Source.Workdir, p.Source.ApplicationVersion = text(v, "cwd"), text(v, "cli_version")
		spawn := obj(obj(obj(v["source"])["subagent"])["thread_spawn"])
		p.Source.ParentSessionID = text(spawn, "parent_thread_id")
		if p.Source.ParentSessionID != "" {
			p.Source.AgentID = p.Source.SessionID
		}
		p.add("configuration", stableKey("session", p.Source.SessionID, p.line), "", "", "", "session_metadata", ts, whole(v))
		return true
	case "turn_context":
		if _, exists := v["cwd"]; exists {
			p.Source.Workdir = text(v, "cwd")
		}
		p.add("configuration", fmt.Sprintf("configuration:%d", p.line), "", "", "", "observed", ts, whole(v))
		return true
	case "response_item":
		id := text(v, "call_id", "id")
		switch text(v, "type") {
		case "message":
			p.add("message", stableKey("message", text(v, "id"), p.line), text(v, "role"), "", "", "observed", ts, v["content"])
		case "function_call", "custom_tool_call", "local_shell_call":
			name := text(v, "name")
			if text(v, "type") == "local_shell_call" {
				name = "local_shell"
			}
			before := len(p.Records)
			p.add("tool_call", stableKey("call", id, p.line), "assistant", id, name, "proposed", ts, content(v, "arguments", "input", "action"))
			if text(v, "type") == "function_call" && len(p.Records) > before {
				p.Records[before].setCodexTerminal()
			}
		case "function_call_output", "custom_tool_call_output", "local_shell_call_output":
			status := codexResultStatus(v)
			before := len(p.Records)
			p.add("tool_result", stableKey("result", id, p.line), "tool", id, "", status, ts, v["output"])
			if text(v, "type") == "function_call_output" && len(p.Records) > before {
				p.Records[before].setCodexTerminal()
			}
			// Spawn returns a child identity, not the end of its execution. The
			// child transcript remains a separate source with parent metadata.
			if isSpawn(p.callNames[id]) {
				result := obj(v["output"])
				if result == nil {
					result = obj(json.RawMessage(text(v, "output")))
				}
				if child := text(result, "agent_id", "thread_id"); child != "" {
					p.add("session", stableKey("child", child, p.line), "", id, "spawn_agent", "started", ts,
						whole(row{"session_id": quoted(child), "parent_session_id": quoted(p.Source.SessionID)}))
				}
			}
		case "reasoning":
			p.add("message", stableKey("reasoning", text(v, "id"), p.line), "assistant", "", "", "source_reasoning", ts, whole(v))
		default:
			return false
		}
		return true
	case "event_msg":
		switch text(v, "type") {
		case "patch_apply_end":
			var success *bool
			if json.Unmarshal(v["success"], &success) != nil || success == nil || obj(v["changes"]) == nil {
				return false
			}
			// The client reports a patch outcome, not an independent file observation.
			p.add("session", p.positionKey("file-change"), "", "", "", "source_file_change", ts, whole(v))
			return true
		case "thread_settings_applied":
			settings := obj(v["thread_settings"])
			if settings == nil {
				return false
			}
			if _, exists := settings["cwd"]; exists {
				p.Source.Workdir = text(settings, "cwd")
			}
			p.add("configuration", p.positionKey("thread-settings"), "", "", "", "observed", ts, whole(settings))
			return true
		case "item_completed":
			item := obj(v["item"])
			switch text(item, "type") {
			case "UserMessage", "AgentMessage":
				role := "assistant"
				if text(item, "type") == "UserMessage" {
					role = "user"
				}
				p.add("message", p.positionKey("completed-message"), role, "", "", "source_message_event", ts, item["content"])
			case "CommandExecution":
				// Execution item IDs are not model tool-call IDs. Preserve the
				// report without inventing a proposed action or a call join.
				p.add("session", p.positionKey("command-execution"), "", "", "", "source_command_execution", ts, whole(v))
			case "FileChange":
				p.add("session", p.positionKey("file-change"), "", "", "", "source_file_change", ts, whole(v))
			case "Reasoning":
				p.add("message", p.positionKey("completed-reasoning"), "assistant", "", "", "source_reasoning_event", ts, whole(v))
			default:
				return false
			}
			return true
		case "user_message", "agent_message":
			// A truncated or event-only source may never contain response_item.
			// Preserve both source forms; equal text does not prove shared identity.
			role := "assistant"
			if text(v, "type") == "user_message" {
				role = "user"
			}
			p.add("message", fmt.Sprintf("message-event:%d", p.line), role, "", "", "source_message_event", ts, v["message"])
			return true
		case "task_started", "task_complete", "turn_aborted", "context_compacted":
			p.add("session", fmt.Sprintf("lifecycle:%d", p.line), "", "", "", text(v, "type"), ts, whole(v))
			return true
		case "agent_reasoning", "agent_reasoning_raw_content":
			p.add("message", fmt.Sprintf("reasoning-event:%d", p.line), "assistant", "", "", "source_reasoning_event", ts, v["text"])
			return true
		case "token_count":
			return true
		default:
			return false
		}
	case "compacted":
		p.add("session", fmt.Sprintf("compaction:%d", p.line), "", "", "", "compacted", ts, whole(v))
		return true
	}
	return false
}

// Interpret typed result envelopes, not words in stdout or arbitrary nested
// JSON from a file/API response. "returned" deliberately does not claim success.
func codexResultStatus(v row) string {
	if flag(v, "is_error") || flag(v, "isError") || nonzeroExit(v) {
		return "error"
	}
	switch text(v, "status") {
	case "error", "failed", "cancelled":
		return "error"
	}
	output := obj(v["output"])
	if output == nil {
		output = obj(json.RawMessage(text(v, "output")))
	}
	if _, present := output["content"]; present && (flag(output, "isError") || flag(output, "is_error")) {
		return "error"
	}
	if _, present := output["output"]; present && nonzeroExit(obj(output["metadata"])) {
		return "error"
	}
	return "returned"
}

func nonzeroExit(v row) bool {
	var code int64
	return json.Unmarshal(v["exit_code"], &code) == nil && code != 0
}

func isSpawn(name string) bool {
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '.' {
			name = name[i+1:]
			break
		}
	}
	return name == "spawn_agent"
}

func quoted(s string) json.RawMessage { b, _ := json.Marshal(s); return b }

func validSessionRelationID(id string) bool {
	return id != "" && len(id) <= 512 && strings.TrimSpace(id) == id
}

// Extract only the typed native envelope, before retention can omit its body.
// Fork lineage is not subagent lineage and must not populate ParentSessionID.
func codexSessionMetadata(src Source, r Record) *SessionMetadata {
	if src.Harness != "codex" || r.Kind != "configuration" || r.Status != "session_metadata" || r.Body == nil {
		return nil
	}
	var body row
	if json.Unmarshal([]byte(*r.Body), &body) != nil || text(body, "id", "session_id") != src.SessionID || !validSessionRelationID(src.SessionID) {
		return nil
	}
	meta := &SessionMetadata{}
	if raw, exists := body["forked_from_id"]; exists {
		if json.Unmarshal(raw, &meta.ForkedFromID) != nil || (meta.ForkedFromID != "" && !validSessionRelationID(meta.ForkedFromID)) {
			return nil
		}
	}
	return meta
}
