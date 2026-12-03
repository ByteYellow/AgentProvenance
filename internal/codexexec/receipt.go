// Package codexexec defines metadata shared by the native stdio observer and the evidence reader.
package codexexec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"regexp"
	"strconv"
)

const Schema = "agentprov.codex_executor/v1"
const Rule = "agentprov.codex_dedicated_executor/v1"

type Receipt struct {
	Schema       string `json:"schema"`
	Connection   string `json:"connection"`
	State        string `json:"state"`
	Handle       string `json:"executor_handle,omitempty"`
	Terminal     string `json:"terminal_handle,omitempty"`
	Marker       string `json:"worker_marker,omitempty"`
	PID          int    `json:"worker_pid,omitempty"`
	Ticks        uint64 `json:"worker_start_ticks,omitempty"`
	PIDNamespace string `json:"pid_namespace,omitempty"`
	Boot         string `json:"boot_id"`
	Binary       string `json:"exec_server_sha256"`
	Records      int    `json:"records,omitempty"`
	RecordsHash  string `json:"records_sha256,omitempty"`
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
func Marker(connection, handle string) string {
	id, ok := LogicalHandle(handle)
	b, err := base64.RawURLEncoding.Strict().DecodeString(connection)
	if !ok || err != nil || len(b) != 16 || base64.RawURLEncoding.EncodeToString(b) != connection {
		return ""
	}
	n, _ := strconv.ParseUint(id, 10, 32)
	h := sha256.Sum256([]byte(Schema + "\x00" + connection + "\x00" + handle))
	var token [16]byte
	binary.BigEndian.PutUint32(token[:4], uint32(n))
	copy(token[4:], h[:12])
	return base64.RawURLEncoding.EncodeToString(token[:])
}
