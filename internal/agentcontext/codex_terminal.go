package agentcontext

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

const codexTerminalVersion = "agentprov.codex_terminal/v1"

type CodexTerminalReceipt struct {
	SchemaVersion string `json:"schema_version"`
	Kind          string `json:"kind"`
	Handle        string `json:"handle,omitempty"`
	ExitCode      *int32 `json:"exit_code,omitempty"`
}

// Match only the native result's leading transport header. Text after the
// Output delimiter belongs to the program and is never parsed for a handle.
var codexTerminalHeader = regexp.MustCompile("^Chunk ID: [A-Za-z0-9_.-]+\\nWall time: [0-9]+(?:\\.[0-9]+)? seconds\\n(?:Process running with session ID ([1-9][0-9]{0,18})|Process exited with code (-?[0-9]+))\\nOriginal token count: [0-9]+\\n(?:Final output|Output):(?:\\n|$)")

func nativeTerminalTool(s string) string {
	switch s {
	case "exec_command", "functions.exec_command":
		return "exec_command"
	case "write_stdin", "functions.write_stdin":
		return "write_stdin"
	}
	return ""
}
func validNativeHandle(s string) bool {
	n, err := strconv.ParseInt(s, 10, 64)
	return err == nil && n > 0 && s == strconv.FormatInt(n, 10)
}
func (r *Record) setCodexTerminal() {
	tool := nativeTerminalTool(r.ToolName)
	if tool == "" || r.ToolCallID == "" {
		return
	}
	t := &CodexTerminalReceipt{SchemaVersion: codexTerminalVersion}
	r.codexTerminal = t
	if r.Kind == "tool_call" {
		if tool == "exec_command" {
			t.Kind = "launch"
			return
		}
		t.Kind = "unknown_poll"
		if r.Body == nil || len(*r.Body) > 64<<10 {
			return
		}
		var args struct {
			Handle json.RawMessage `json:"session_id"`
			Chars  *string         `json:"chars"`
		}
		if json.Unmarshal([]byte(*r.Body), &args) != nil || !validNativeHandle(string(args.Handle)) {
			return
		}
		t.Handle = string(args.Handle)
		if args.Chars != nil {
			if *args.Chars == "" {
				t.Kind = "poll"
			} else {
				t.Kind = "input"
			}
		}
		return
	}
	t.Kind = "unknown_result"
	if r.Body == nil || r.MediaType != "text/plain" {
		return
	}
	// Require either the real end of the string or a newline at the header
	// delimiter. A truncated scan prefix must not manufacture end-of-string.
	s := *r.Body
	if len(s) > 512 {
		s = s[:512]
		if i := strings.LastIndexByte(s, '\n'); i >= 0 {
			s = s[:i+1]
		} else {
			return
		}
	}
	m := codexTerminalHeader.FindStringSubmatch(s)
	if m == nil {
		return
	}
	if m[1] != "" {
		if r.Status != "error" && validNativeHandle(m[1]) {
			t.Kind = "running"
			t.Handle = m[1]
		}
		return
	}
	exit, err := strconv.ParseInt(m[2], 10, 32)
	if err == nil && (r.Status != "error" || exit != 0) {
		v := int32(exit)
		t.Kind = "exit"
		t.ExitCode = &v
	}
}
