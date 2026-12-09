package hooksbridge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestResidentIPCApprovalAndReadback(t *testing.T) {
	db, paths := openTestStore(t)
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	req := `{"jsonrpc":"2.0","id":"route","method":"probe"}`
	res := `{"jsonrpc":"2.0","id":"route","result":"ok"}`
	hash := func(raw string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(raw))) }
	saveContext(t, db, paths, "run", "claude", fmt.Sprintf(`{"session_id":"s","tool_use_id":"call","tool_name":"probe","hook_event_name":"PreToolUse","_ts":%q,"tool_input":%s}
{"session_id":"s","tool_use_id":"call","tool_name":"probe","hook_event_name":"PostToolUse","_ts":%q,"tool_response":%s}
`, correlationTime(1), req, correlationTime(4), res))
	if _, err := IngestContext(ctx, db, paths, "run"); err != nil {
		t.Fatal(err)
	}
	x := c.ResidentExchange{Schema: c.ResidentIPCRule, Protocol: "jsonrpc-stdio", Run: "run", Session: "s", Call: "call", Executor: "worker-generation", RequestID: "route", RequestSHA: hash(req), ReplySHA: hash(res), Sent: correlationTime(2), Received: correlationTime(3)}
	raw, _ := json.Marshal(x)
	for _, bad := range []func(*c.ResidentExchange){
		func(y *c.ResidentExchange) { y.RequestID = "foreign" },
		func(y *c.ResidentExchange) { y.Protocol = "cdp-pipe" },
		func(y *c.ResidentExchange) { y.Session = "other" },
		func(y *c.ResidentExchange) { y.Received = correlationTime(5) },
		func(y *c.ResidentExchange) { y.ReplySHA = hash("background") },
	} {
		y := x
		bad(&y)
		wire, _ := json.Marshal(y)
		if _, err := ApproveResidentIPC(ctx, db, "run", hash(string(wire)), wire); err == nil {
			t.Fatal("accepted wrong-scope observation", y)
		}
	}
	if queryCount(t, db, `SELECT COUNT(*) FROM local_resident_ipc_pins`) != 0 {
		t.Fatal("failed observation left a pin")
	}
	id, err := ApproveResidentIPC(ctx, db, "run", hash(string(raw)), raw)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := ApproveResidentIPC(ctx, db, "run", hash(string(raw)), raw); err != nil || other != id {
		t.Fatalf("not idempotent: %s %v", other, err)
	}
	check := func(want c.Grade) {
		t.Helper()
		r, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "run", EventID: id})
		if err != nil || len(r.Items) != 1 || r.Items[0].Attribution.Grade != want {
			t.Fatalf("want %s: %+v, %v", want, r.Items, err)
		}
		events, err := telemetry.ListEventsFiltered(db, telemetry.Filter{RunID: "run", Type: c.ResidentIPCReply})
		if err != nil || len(events) != 1 {
			t.Fatal(events, err)
		}
		if err = telemetry.AttachAttribution(db, events); err != nil || events[0].Attribution == nil || events[0].Attribution.Grade != want {
			t.Fatal(events, err)
		}
	}
	check(c.Bound)
	for _, column := range []string{"source", "process_id", "payload", "created_at"} {
		var old string
		if err := db.QueryRow("SELECT "+column+" FROM events WHERE id=?", id).Scan(&old); err != nil {
			t.Fatal(err)
		}
		update := func(v string) {
			if _, err := db.Exec("UPDATE events SET "+column+"=? WHERE id=?", v, id); err != nil {
				t.Fatal(err)
			}
		}
		if column == "payload" {
			update(`{"source":"executor","authentication":"verified"}`)
		} else {
			update("wrong-source")
		}
		check(c.Unknown)
		update(old)
	}
	if _, err := db.Exec(`DELETE FROM local_resident_ipc_pins`); err != nil {
		t.Fatal(err)
	}
	check(c.Unknown)
}
