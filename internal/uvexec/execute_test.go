package uvexec

import (
	"context"
	"strings"
	"testing"
	"time"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
	"github.com/byteyellow/agentprovenance/internal/store"
)

// Synthetic adversarial cases exercise persistence and readback; the separate
// ARM64 acceptance runs the actual process, kernel and callback witness.
func TestLocalEvidenceRequired(t *testing.T) {
	db, err := store.Open(store.ResolvePaths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = store.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	e := epoch{scope: c.UVScope{Run: "r", Session: "s", Epoch: "epoch", Boot: "boot", PID: 100, StartTicks: 5}, calls: []dispatch{{"request", "call", 1}}, begin: 20, end: 40, wall: time.Now(), endWall: time.Now(),
		batch: uvhandoff.Batch{RunID: "r", BootID: "boot", PID: 100, StartTicks: 5, ProcessBirthNS: 50000000, MountID: 1, WorkspaceInode: 2, FileInode: 3, ImageSHA256: strings.Repeat("a", 64),
			Rows: []uvhandoff.Row{{ThreadID: 101, ThreadBirthNS: 50000001, InWorker: true, OpenStartNS: 30, FD: 4, Token: 1, Generation: 2, ToolCallID: "call"}}}}
	res, err := persist(context.Background(), db, e)
	if err != nil {
		t.Fatal(err)
	}
	event := res.Events[0]
	check := func(want c.Grade, effect bool) {
		t.Helper()
		a := c.UVAttribution(db, "r", event, c.UVOpen)
		if a.Grade != want || (len(a.Hops) == 2 && a.Hops[1].Grade == c.Verified) != effect {
			t.Fatalf("got %+v", a)
		}
	}
	check(c.Bound, true)
	if _, err = db.Exec("DELETE FROM local_uv_pins WHERE event_id=?", res.Registrations[0]); err != nil {
		t.Fatal(err)
	}
	check(c.Unknown, true)
	if _, err = db.Exec("UPDATE local_uv_rows SET body=json_set(body,'$.FD',99) WHERE event_id=?", event); err != nil {
		t.Fatal(err)
	}
	check(c.Unknown, false)
	if _, err = db.Exec("UPDATE events SET source='agentprov_ebpf',tool_call_id='call' WHERE id=?", event); err != nil {
		t.Fatal(err)
	}
	check(c.Unknown, false)
}
