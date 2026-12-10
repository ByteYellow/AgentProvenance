package uvexec

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/sensor/uvhandoff"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func TestWriteIntentOpenPersistsVerifiesAndRejectsFlagTamper(t *testing.T) {
	db, err := store.Open(store.ResolvePaths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = store.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	const writeFlags uint32 = 1 | 0100 | 01000 // O_WRONLY|O_CREAT|O_TRUNC
	e := epoch{
		scope:   c.UVScope{Run: "r-write", Session: "s-write", Epoch: "epoch-w", Boot: "boot", PID: 200, StartTicks: 8},
		calls:   []dispatch{{"req-w", "call-w", 1}},
		begin:   100,
		end:     200,
		wall:    time.Now().UTC(),
		endWall: time.Now().UTC(),
		batch: uvhandoff.Batch{
			RunID: "r-write", BootID: "boot", PID: 200, StartTicks: 8, ProcessBirthNS: 80000000,
			MountID: 1, WorkspaceInode: 2, FileInode: 3, ImageSHA256: strings.Repeat("b", 64),
			Rows: []uvhandoff.Row{{
				ThreadID: 201, ThreadBirthNS: 80000001, InWorker: true,
				OpenStartNS: 150, FD: 5, Flags: writeFlags, Token: 1, Generation: 1, ToolCallID: "call-w",
			}},
		},
	}
	if !e.batch.Rows[0].WriteIntent() {
		t.Fatal("expected WriteIntent() true for O_WRONLY|O_CREAT|O_TRUNC")
	}
	res, err := persist(context.Background(), db, e)
	if err != nil {
		t.Fatal(err)
	}
	eventID := res.Events[0]
	a := c.UVAttribution(db, "r-write", eventID, c.UVOpen)
	if a.Grade != c.Bound || len(a.Hops) != 2 || a.Hops[1].Grade != c.Verified {
		t.Fatalf("expected Bound+Verified for write-intent open, got %+v", a)
	}
	report, err := telemetry.BuildCorrelationReport(db, telemetry.CorrelationReportOptions{RunID: "r-write"})
	if err != nil {
		t.Fatal(err)
	}
	var found *telemetry.WorkerObservation
	for _, item := range report.Items {
		if item.Event.ID == eventID {
			found = item.WorkerObservation
		}
	}
	if found == nil || found.Operation != "openat_write" || !found.WriteIntent || found.OpenFlags != writeFlags {
		t.Fatalf("unexpected WorkerObservation: %+v", found)
	}
	// Tampering Flags in local_uv_rows must fail-closed to Unknown.
	if _, err = db.Exec("UPDATE local_uv_rows SET body=json_set(body,'$.Flags',0) WHERE event_id=?", eventID); err != nil {
		t.Fatal(err)
	}
	a = c.UVAttribution(db, "r-write", eventID, c.UVOpen)
	if a.Grade != c.Unknown {
		t.Fatalf("expected Unknown after tampering open_flags, got %+v", a)
	}
}

func TestPreloadBracketsUnmodifiedFSAndLeavesUnmarkedAlone(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	preloadPath := filepath.Join(dir, "preload.cjs")
	markerPath := filepath.Join(dir, "mock_marker.cjs")
	targetPath := filepath.Join(dir, "target.txt")
	scriptPath := filepath.Join(dir, "app.cjs")

	if err := os.WriteFile(preloadPath, []byte(PreloadScript()), 0o600); err != nil {
		t.Fatal(err)
	}
	mockMarker := `'use strict';
const log = [];
globalThis.__markLog = log;
module.exports = function mark(tok) { log.push(tok); };
`
	if err := os.WriteFile(markerPath, []byte(mockMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetPath, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	appCode := `'use strict';
const fs = require('node:fs');
const target = process.env.TARGET_FILE;
const ctx = globalThis.__agentprovUVContext;
async function main() {
  // Unmarked call outside AsyncLocalStorage must NOT emit any token.
  await fs.promises.readFile(target, 'utf8');
  // Concurrent unmodified fs calls inside AsyncLocalStorage scopes.
  await Promise.all([
    ctx.run(11, () => fs.promises.writeFile(target, 'from-11')),
    ctx.run(22, () => fs.promises.readFile(target, 'utf8')),
  ]);
  console.log(JSON.stringify(globalThis.__markLog));
}
main().catch(e => { console.error(e); process.exit(1); });
`
	if err := os.WriteFile(scriptPath, []byte(appCode), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, scriptPath)
	cmd.Env = append(os.Environ(),
		"NODE_OPTIONS=--require "+preloadPath,
		"AGENTPROV_UV_MARKER="+markerPath,
		"TARGET_FILE="+targetPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node preload run failed: %v\n%s", err, string(out))
	}
	var marks []int
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &marks); err != nil {
		t.Fatalf("parse marks %q: %v", string(out), err)
	}
	// Expect exactly two balanced [token, 0] brackets (11 and 22), none for unmarked call.
	if len(marks) != 4 || marks[1] != 0 || marks[3] != 0 {
		t.Fatalf("expected two balanced [token,0] brackets, got %v", marks)
	}
	seen := map[int]bool{marks[0]: true, marks[2]: true}
	if !seen[11] || !seen[22] {
		t.Fatalf("expected tokens 11 and 22, got %v", marks)
	}
}

func TestPreloadLeavesSequentialSameTokenExtraFSCallsUnmarked(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	preloadPath := filepath.Join(dir, "preload.cjs")
	markerPath := filepath.Join(dir, "mock_marker.cjs")
	targetPath := filepath.Join(dir, "target.txt")
	scriptPath := filepath.Join(dir, "app.cjs")

	if err := os.WriteFile(preloadPath, []byte(PreloadScript()), 0o600); err != nil {
		t.Fatal(err)
	}
	mockMarker := `'use strict';
const log = [];
globalThis.__markLog = log;
module.exports = function mark(tok) { log.push(tok); };
`
	if err := os.WriteFile(markerPath, []byte(mockMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetPath, []byte("seed"), 0o600); err != nil {
		t.Fatal(err)
	}
	appCode := `'use strict';
const fs = require('node:fs');
const target = process.env.TARGET_FILE;
const ctx = globalThis.__agentprovUVContext;
async function main() {
  await ctx.run(33, async () => {
    await fs.promises.readFile(target, 'utf8');
    // Second sequential fs call under the same single-use token must NOT re-mark(33).
    await fs.promises.writeFile(target, 'from-33');
  });
  // Separate dispatch token remains markable.
  await ctx.run(44, () => fs.promises.readFile(target, 'utf8'));
  console.log(JSON.stringify(globalThis.__markLog));
}
main().catch(e => { console.error(e); process.exit(1); });
`
	if err := os.WriteFile(scriptPath, []byte(appCode), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, scriptPath)
	cmd.Env = append(os.Environ(),
		"NODE_OPTIONS=--require "+preloadPath,
		"AGENTPROV_UV_MARKER="+markerPath,
		"TARGET_FILE="+targetPath,
	)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("node preload run failed: %v", err)
	}
	var marks []int
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &marks); err != nil {
		t.Fatalf("parse marks %q: %v", string(out), err)
	}
	// Expect exactly [33, 0, 44, 0] — no second mark(33) that would poison BPF epoch.
	if len(marks) != 4 || marks[0] != 33 || marks[1] != 0 || marks[2] != 44 || marks[3] != 0 {
		t.Fatalf("expected [33 0 44 0], got %v", marks)
	}
}
