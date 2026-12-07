package codexexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
)

// MaxRecords is the portable reader's limit, independent of live worker slots.
const MaxRecords = 128

var pidNamespace = regexp.MustCompile(`^pid:\[[1-9][0-9]{0,19}\]$`)

// CheckCanonicalStream refuses fields that the observer never emits. In
// particular, no RPC bodies, commands or environment can travel as receipts.
func CheckCanonicalStream(data []byte, visit func(Receipt, []byte) error) error {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return errors.New("invalid portable executor receipt size or framing")
	}
	for _, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		var r Receipt
		if err := json.Unmarshal(line, &r); err != nil {
			return errors.New("invalid executor metadata")
		}
		expected, err := json.Marshal(r)
		if err != nil || !bytes.Equal(line, expected) || !pidNamespace.MatchString(r.PIDNamespace) {
			return errors.New("noncanonical or unexpected executor metadata")
		}
		switch r.State {
		case "connection_closed":
			if r.Handle != "" || r.Terminal != "" || r.Marker != "" || r.PID != 0 || r.Ticks != 0 || r.Shell != nil {
				return errors.New("unexpected executor footer metadata")
			}
		case "start_accepted", "start_unconfirmed", "handle_reused", "execution_modified":
			if r.Records != 0 || r.RecordsHash != "" {
				return errors.New("unexpected executor start metadata")
			}
		default:
			return errors.New("unsupported executor receipt state")
		}
		if visit != nil {
			if err := visit(r, line); err != nil {
				return err
			}
		}
	}
	return nil
}

// SealedConnection verifies the current live wire format against identity
// obtained independently by the receiving host. Old bundle formats are
// handled by the historical reader, not accepted as new measurements.
func SealedConnection(data []byte, boot, namespace, binary string) (string, error) {
	h := sha256.New()
	var conn string
	n, closed := 0, false
	err := CheckCanonicalStream(data, func(r Receipt, line []byte) error {
		if closed || r.Schema != Schema || r.Boot != boot || r.PIDNamespace != namespace || r.Binary != binary {
			return errors.New("out-of-scope executor receipt")
		}
		if conn == "" {
			raw, err := base64.RawURLEncoding.Strict().DecodeString(r.Connection)
			if err != nil || len(raw) != 16 || base64.RawURLEncoding.EncodeToString(raw) != r.Connection {
				return errors.New("invalid executor connection identity")
			}
			conn = r.Connection
		} else if r.Connection != conn {
			return errors.New("mixed executor connections")
		}
		if r.State == "connection_closed" {
			if r.Records != n || r.RecordsHash != hex.EncodeToString(h.Sum(nil)) {
				return errors.New("executor footer mismatch")
			}
			closed = true
			return nil
		}
		terminal, valid := LogicalHandle(r.Handle)
		if !valid || r.Terminal != terminal || r.PID <= 0 || r.Ticks == 0 || r.Marker == "" || r.Marker != r.ExpectedMarker() || n >= MaxRecords {
			return errors.New("invalid native execution identity")
		}
		n++
		h.Write(line)
		h.Write([]byte{'\n'})
		return nil
	})
	if err != nil {
		return "", err
	}
	if !closed {
		return "", errors.New("missing executor footer")
	}
	return conn, nil
}
