// Package codexexec defines metadata shared by the native stdio observer and the evidence reader.
package codexexec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strconv"
)

const (
	SchemaV1 = "agentprov.codex_executor/v1"
	Schema   = "agentprov.codex_executor/v2"
	RuleV1   = "agentprov.codex_dedicated_executor/v1"
	Rule     = "agentprov.codex_dedicated_executor/v2"
)

type Receipt struct {
	Schema       string       `json:"schema"`
	Connection   string       `json:"connection"`
	State        string       `json:"state"`
	Handle       string       `json:"executor_handle,omitempty"`
	Terminal     string       `json:"terminal_handle,omitempty"`
	Marker       string       `json:"worker_marker,omitempty"`
	Shell        *ShellLaunch `json:"shell_launch,omitempty"`
	PID          int          `json:"worker_pid,omitempty"`
	Ticks        uint64       `json:"worker_start_ticks,omitempty"`
	PIDNamespace string       `json:"pid_namespace,omitempty"`
	Boot         string       `json:"boot_id"`
	Binary       string       `json:"exec_server_sha256"`
	Records      int          `json:"records,omitempty"`
	RecordsHash  string       `json:"records_sha256,omitempty"`
}

var handleRE = regexp.MustCompile(`^([1-9][0-9]{0,9})(?:-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})?$`)

func LogicalHandle(s string) (string, bool) {
	m := handleRE.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	_, err := strconv.ParseInt(m[1], 10, 32)
	return m[1], err == nil
}

// Keep argv[0], including "/codex", below one kernel sensor argument slot.
// Commit to the full executor handle, not just the terminal shared by retries.
func (r Receipt) ExpectedMarker() string {
	id, ok := LogicalHandle(r.Handle)
	b, err := base64.RawURLEncoding.Strict().DecodeString(r.Connection)
	if !ok || err != nil || len(b) != 16 || base64.RawURLEncoding.EncodeToString(b) != r.Connection {
		return ""
	}
	message := r.Schema + "\x00" + r.Connection + "\x00" + r.Handle
	switch r.Schema {
	case SchemaV1:
		if r.Shell != nil {
			return ""
		}
	case Schema:
		if r.Shell != nil {
			if !r.Shell.valid() {
				return ""
			}
			message += "\x00" + r.Shell.Program + "\x00" + r.Shell.Mode
		}
	default:
		return ""
	}
	n, _ := strconv.ParseUint(id, 10, 32)
	h := sha256.Sum256([]byte(message))
	var token [16]byte
	binary.BigEndian.PutUint32(token[:4], uint32(n))
	copy(token[4:], h[:12])
	return base64.RawURLEncoding.EncodeToString(token[:])
}
