package correlation

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

// Protocol IDs are inspected only in their actual wire position.
func residentFrameID(f map[string]any, kind, protocol string) string {
	if protocol == "jupyter-shell" {
		header, _ := f["header"].(map[string]any)
		if kind == "tool_call" {
			if header["msg_type"] != "execute_request" {
				return ""
			}
		} else {
			if header["msg_type"] != "execute_reply" {
				return ""
			}
			header, _ = f["parent_header"].(map[string]any)
			if header["msg_type"] != "execute_request" {
				return ""
			}
		}
		session, _ := header["session"].(string)
		msg, _ := header["msg_id"].(string)
		if !residentID.MatchString(session) || !residentID.MatchString(msg) || strings.Contains(session, ":") || strings.Contains(msg, ":") {
			return ""
		}
		return session + ":" + msg
	}
	method, hasMethod := f["method"]
	_, result := f["result"]
	_, failure := f["error"]
	name, _ := method.(string)
	if kind == "tool_call" && (name == "" || result || failure) || kind == "tool_result" && (hasMethod || result == failure) {
		return ""
	}
	switch protocol {
	case "jsonrpc-stdio":
		if f["jsonrpc"] == "2.0" {
			id, _ := f["id"].(string)
			return id
		}
	case "cdp-pipe":
		_, r := f["jsonrpc"]
		_, s := f["sessionId"]
		if r || s {
			return ""
		}
		return cdpCommandID(f["id"])
	case ResidentCDPDownloadProtocol:
		id := cdpCommandID(f["id"])
		session, _ := f["sessionId"].(string)
		if _, rpc := f["jsonrpc"]; rpc || id == "" || !residentID.MatchString(session) || strings.Contains(session, ":") {
			return ""
		}
		if kind == "tool_call" {
			params, _ := f["params"].(map[string]any)
			url, _ := params["url"].(string)
			if name != "Page.navigate" || url == "" {
				return ""
			}
		} else {
			result, _ := f["result"].(map[string]any)
			frame, _ := result["frameId"].(string)
			download, _ := result["isDownload"].(bool)
			if !download || !residentID.MatchString(frame) {
				return ""
			}
		}
		return session + ":" + id
	}
	return ""
}

func cdpCommandID(value any) string {
	n, ok := value.(json.Number)
	i, err := n.Int64()
	if ok && err == nil && i > 0 && i <= 2147483647 {
		return n.String()
	}
	return ""
}

// Reject duplicate keys before encoding/json can silently select a value.
func validResidentJSON(raw []byte) bool {
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		t, err := d.Token()
		if err != nil || depth > 64 {
			return false
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return true
		}
		seen := map[string]bool{}
		for d.More() {
			if delim == '{' {
				k, err := d.Token()
				key, ok := k.(string)
				key = strings.ToLower(key)
				if err != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
			}
			if !walk(depth + 1) {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	if !walk(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
