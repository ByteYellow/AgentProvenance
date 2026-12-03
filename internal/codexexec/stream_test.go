package codexexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestHostReceiptRequiresCanonicalSealedScope(t *testing.T) {
	r := Receipt{Schema: Schema, Boot: "boot", PIDNamespace: "pid:[123]", Binary: strings.Repeat("a", 64), Connection: "AAAAAAAAAAAAAAAAAAAAAA"}
	start := r
	start.State = "start_accepted"
	start.Handle = "12"
	start.Terminal = "12"
	start.Marker = start.ExpectedMarker()
	start.PID = 37
	start.Ticks = 42
	line, _ := json.Marshal(start)
	line = append(line, '\n')
	end := r
	end.State = "connection_closed"
	end.Records = 1
	end.RecordsHash = fmt.Sprintf("%x", sha256.Sum256(line))
	footer, _ := json.Marshal(end)
	footer = append(footer, '\n')
	packet := append(bytes.Clone(line), footer...)
	if id, e := SealedConnection(packet, r.Boot, r.PIDNamespace, r.Binary); e != nil || id != r.Connection {
		t.Fatalf("valid connection: %q %v", id, e)
	}
	for _, bad := range [][]byte{line, footer, append(bytes.Clone(packet), footer...), bytes.Replace(packet, []byte("start_accepted"), []byte("start_unconfirmed"), 1),
		bytes.Replace(packet, []byte(`"worker_pid":37`), []byte(`"worker_pid":37,"extra":"body"`), 1), bytes.ReplaceAll(packet, []byte("pid:[123]"), []byte("pid:[234]")),
		bytes.ReplaceAll(packet, []byte(r.Binary), []byte(strings.Repeat("b", 64))), bytes.ReplaceAll(packet, []byte("boot\""), []byte("other\""))} {
		if _, e := SealedConnection(bad, r.Boot, r.PIDNamespace, r.Binary); e == nil {
			t.Fatalf("accepted out-of-scope or incomplete packet: %s", bad)
		}
	}
}
