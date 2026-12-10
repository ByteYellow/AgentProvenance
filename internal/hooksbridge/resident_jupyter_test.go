package hooksbridge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

func TestJupyterFileEvidenceUsesKernelExecutionContext(t *testing.T) {
	db, paths := openTestStore(t)
	ctx := context.Background()
	boot := "00000000-2222-3333-4444-000000000000"
	encode := func(v any) []byte { b, _ := json.Marshal(v); return b }
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	parent := map[string]string{"msg_type": "execute_request", "session": "wire", "msg_id": "execute"}
	req := encode(map[string]any{"header": parent, "content": map[string]string{"code": "write_result()"}})
	reply := encode(map[string]any{"header": map[string]string{"msg_type": "execute_reply"}, "parent_header": parent})
	saveContext(t, db, paths, "run", "claude", fmt.Sprintf(`{"session_id":"s","tool_use_id":"call","tool_name":"notebook_execute","hook_event_name":"PreToolUse","_ts":%q,"tool_input":%s}
{"session_id":"s","tool_use_id":"call","tool_name":"notebook_execute","hook_event_name":"PostToolUse","_ts":%q,"tool_response":%s}
`, correlationTime(1), req, correlationTime(4), reply))
	if _, err := IngestContext(ctx, db, paths, "run"); err != nil {
		t.Fatal(err)
	}
	marker := func(phase, id, code string) string {
		msg := fmt.Sprintf("APJ1:%s:%s:%s", phase, id, digest([]byte(code)))
		return fmt.Sprintf("write(4<pipe:[99]>, %q, %d) = %d", msg, len(msg), len(msg))
	}
	x := c.ResidentExchange{Schema: c.ResidentIPCRule, Protocol: "jupyter-shell", Run: "run", Session: "s",
		Call: "call", Executor: "linux:" + boot + ":41:123", RequestID: "wire:execute", RequestSHA: digest(req),
		ReplySHA: digest(reply), Sent: correlationTime(2), Received: correlationTime(3)}
	admit := func(wire, code string, tid int) (string, error) {
		witness := encode(map[string]any{
			"schema": "agentprov.linux_jupyter_write/v1", "run": "run", "boot_id": boot,
			"kernel_stat": "41 (python) S 22 " + strings.Repeat("0 ", 17) + "123 0", "tid": tid,
			"observed_at": correlationTime(3), "file_sha256": digest([]byte("ok\n")),
			"trace": []string{
				marker("begin", wire, code),
				`openat(AT_FDCWD</tmp>, "/tmp/result.txt", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600) = 7</tmp/result.txt>`,
				`write(7</tmp/result.txt>, "ok\n", 3) = 3`,
				"close(7</tmp/result.txt>) = 0",
				marker("end", wire, code),
			},
		})
		x.LinuxTraceSHA = digest(witness)
		observation := encode(x)
		_, err := ApproveResidentIPCWithTrace(ctx, db, "run", digest(observation), observation, witness)
		return c.ResidentFileID(x.LinuxTraceSHA), err
	}
	effect, err := admit("wire:execute", "write_result()", 41)
	if err != nil {
		t.Fatal(err)
	}
	if a := c.VerifyResidentFile(db, "run", effect); a.Grade != c.Bound {
		t.Fatal(a)
	}
	for _, test := range []struct {
		wire string
		code string
		tid  int
	}{
		{"wire:another", "write_result()", 41},
		{"wire:execute", "write_other()", 41},
		{"wire:execute", "write_result()", 42},
	} {
		if _, err := admit(test.wire, test.code, test.tid); err == nil {
			t.Fatalf("matched an unrelated dispatch: %+v", test)
		}
	}
	if n := queryCount(t, db, "SELECT COUNT(*) FROM local_resident_ipc_pins"); n != 1 {
		t.Fatalf("wrong dispatch left a trust pin: %d", n)
	}
	if _, err := db.Exec(`DELETE FROM local_resident_ipc_pins`); err != nil {
		t.Fatal(err)
	}
	if a := c.VerifyResidentFile(db, "run", effect); a.Grade != c.Unknown {
		t.Fatal(a)
	}
}
