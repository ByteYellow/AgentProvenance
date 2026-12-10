package aitools

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/hooksbridge"
	"github.com/byteyellow/agentprovenance/internal/store"
	"github.com/byteyellow/agentprovenance/internal/telemetry"
)

func openTestStore(t *testing.T) *sql.DB {
	t.Helper()
	paths, err := store.Init(filepath.Join(t.TempDir(), ".agentprov"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestListEventsFollowsCursorWithinFilter(t *testing.T) {
	db := openTestStore(t)
	for _, row := range [][]string{{"a", "one", "execve"}, {"b", "one", "execve"}, {"c", "two", "execve"}, {"d", "one", "file_open"}} {
		if _, err := db.Exec("INSERT INTO events (id,run_id,source,event_type,payload,created_at) VALUES (?,?,'fixture',?,'{}','2026-01-01T00:00:00Z')", row[0], row[1], row[2]); err != nil {
			t.Fatal(err)
		}
	}
	args := map[string]any{"run": "one", "type": "execve", "limit": 1}
	first, err := Dispatch(db, "list_events", args)
	if err != nil {
		t.Fatal(err)
	}
	a := first.(telemetry.ListResult)
	if !a.HasMore || a.NextCursor == "" || a.Events[0].ID != "a" {
		t.Fatalf("first page: %+v", a)
	}
	args["cursor"] = a.NextCursor
	second, err := Dispatch(db, "list_events", args)
	if err != nil {
		t.Fatal(err)
	}
	b := second.(telemetry.ListResult)
	if b.HasMore || b.TotalCount != 2 || len(b.Events) != 1 || b.Events[0].ID != "b" {
		t.Fatalf("second page: %+v", b)
	}
	args["cursor"] = "invalid"
	if _, err := Dispatch(db, "list_events", args); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

func TestCatalogAndProviderShapes(t *testing.T) {
	if len(Catalog()) < 5 {
		t.Fatalf("catalog too small: %d", len(Catalog()))
	}
	for _, tool := range Catalog() {
		if tool.Name == "" || tool.Description == "" || tool.InputSchema == nil || tool.Run == nil {
			t.Fatalf("incomplete tool: %+v", tool.Name)
		}
	}
	a := AnthropicTools()
	if len(a) != len(Catalog()) || a[0]["input_schema"] == nil {
		t.Fatalf("anthropic shape wrong: %+v", a[0])
	}
	o := OpenAITools()
	if o[0]["type"] != "function" || o[0]["function"] == nil {
		t.Fatalf("openai shape wrong: %+v", o[0])
	}
}

func TestEvaluateActionGate(t *testing.T) {
	// metadata IP -> quarantine; benign exec -> allow. No DB needed.
	q, err := Dispatch(nil, "evaluate_action", map[string]any{"event_type": "network_connect", "dst_ip": "169.254.169.254"})
	if err != nil {
		t.Fatal(err)
	}
	m := q.(map[string]any)
	if m["decision"] != "quarantine" || m["allow"] != false {
		t.Fatalf("metadata IP should quarantine, got %+v", m)
	}
	a, _ := Dispatch(nil, "evaluate_action", map[string]any{"event_type": "execve", "command": "ls -la"})
	if a.(map[string]any)["allow"] != true {
		t.Fatalf("benign exec should allow, got %+v", a)
	}
	// secret path in a proposed command -> kill.
	s, _ := Dispatch(nil, "evaluate_action", map[string]any{"event_type": "file_write", "path": "/home/agent/.aws/credentials"})
	if s.(map[string]any)["decision"] != "kill" {
		t.Fatalf("credentials path should kill, got %+v", s)
	}
}

func TestDispatchReadToolAgainstStore(t *testing.T) {
	root := t.TempDir()
	paths, err := store.Init(filepath.Join(root, ".agentprov"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// verify_run on an empty run should still return a structured result.
	if _, err := Dispatch(db, "verify_run", map[string]any{"run": "nope"}); err != nil {
		t.Fatalf("verify_run dispatch: %v", err)
	}
	if _, err := Dispatch(db, "get_signals", map[string]any{"run": "nope"}); err != nil {
		t.Fatalf("get_signals dispatch: %v", err)
	}
	if _, err := Dispatch(db, "no_such_tool", nil); err == nil {
		t.Fatal("expected error for unknown tool")
	}
}

func TestContextWriteToolsAssertWithinTrustBoundary(t *testing.T) {
	db := openTestStore(t)

	// record_tool_call anchors an app-asserted call and returns its id.
	rec, err := Dispatch(db, "record_tool_call", map[string]any{"run": "run-1", "command": "curl https://api.example.com"})
	if err != nil {
		t.Fatalf("record_tool_call: %v", err)
	}
	recMap := rec.(map[string]any)
	toolCall, _ := recMap["tool_call"].(string)
	if toolCall == "" {
		t.Fatalf("record_tool_call returned no tool_call id: %+v", recMap)
	}
	if recMap["status"] != assertedStatus {
		t.Errorf("status = %v, want %q so consumers can tell it from a gate/kernel call", recMap["status"], assertedStatus)
	}

	// bind_scope links the asserted call to an observable process scope.
	out, err := Dispatch(db, "bind_scope", map[string]any{
		"run":          "run-1",
		"tool_call":    toolCall,
		"pid":          float64(4242), // JSON numbers arrive as float64
		"container_id": "agentprov-abc",
		// A caller trying to forge trusted provenance: must be overridden.
		"binding_source": "kernel",
	})
	if err != nil {
		t.Fatalf("bind_scope: %v", err)
	}
	if out.(map[string]any)["binding_source"] != aiBindingSource {
		t.Fatalf("bind_scope must force source to %q, got %+v", aiBindingSource, out)
	}

	// The persisted binding must carry the honest ai_asserted source (not the
	// caller's "kernel"), with the observable identifiers preserved for join.
	bindings, err := correlation.ListBindings(db, correlation.BindingFilter{RunID: "run-1", ToolCallID: toolCall})
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 1 {
		t.Fatalf("want 1 binding, got %d", len(bindings))
	}
	b := bindings[0]
	if b.BindingSource != aiBindingSource {
		t.Errorf("persisted binding_source = %q, want %q (no masquerading as control plane/kernel)", b.BindingSource, aiBindingSource)
	}
	if b.PID != 4242 || b.ContainerID != "agentprov-abc" {
		t.Errorf("observable identifiers not preserved: %+v", b)
	}

	// Required-arg guards.
	if _, err := Dispatch(db, "bind_scope", map[string]any{"run": "run-1"}); err == nil {
		t.Error("bind_scope should require tool_call")
	}
	if _, err := Dispatch(db, "record_tool_call", map[string]any{"run": "run-1"}); err == nil {
		t.Error("record_tool_call should require command")
	}

	// The orphan anchor must not break the read/verify surface.
	if _, err := Dispatch(db, "verify_run", map[string]any{"run": "run-1"}); err != nil {
		t.Errorf("verify_run broke on app-asserted tool_call: %v", err)
	}
	if _, err := Dispatch(db, "get_timeline", map[string]any{"run": "run-1"}); err != nil {
		t.Errorf("get_timeline broke on app-asserted tool_call: %v", err)
	}
}

func TestGetAttributionTool(t *testing.T) {
	db := openTestStore(t)
	// Ensure get_attribution is advertised as read-only (Writes == false).
	foundTool := false
	for _, tool := range Catalog() {
		if tool.Name == "get_attribution" {
			foundTool = true
			if tool.Writes {
				t.Fatal("get_attribution must be read-only")
			}
		}
	}
	if !foundTool {
		t.Fatal("get_attribution missing from Catalog()")
	}

	// Seed a bound control_plane event + an unresolved unknown event.
	if _, err := correlation.RecordBinding(db, correlation.Binding{
		RunID: "run-attr", ToolCallID: "call-1", ProcessID: "boot:100:1",
		BindingSource: "control_plane", StartedAt: "2026-01-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.IngestFiltered(db, telemetry.IngestEvent{
		Source: "agentprov_ebpf", RunID: "run-attr", ProcessID: "boot:100:1",
		Timestamp: "2026-01-01T00:00:01Z", EventType: "file_open", Payload: `{"path":"/ws/a.go"}`,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.IngestFiltered(db, telemetry.IngestEvent{
		Source: "agentprov_ebpf", RunID: "run-attr", ProcessID: "boot:999:1",
		Timestamp: "2026-01-01T00:00:02Z", EventType: "file_open", Payload: `{"path":"/ws/b.go"}`,
	}); err != nil {
		t.Fatal(err)
	}

	raw, err := Dispatch(db, "get_attribution", map[string]any{"run": "run-attr", "limit": float64(1)})
	if err != nil {
		t.Fatalf("get_attribution: %v", err)
	}
	rep, ok := raw.(AttributionToolReport)
	if !ok {
		t.Fatalf("unexpected type %T", raw)
	}
	if rep.TotalItems != 2 || rep.ReturnedItems != 1 || !rep.Truncated || rep.NextCursor != "1" {
		t.Fatalf("unexpected pagination summary: %+v", rep)
	}
	rawP2, err := Dispatch(db, "get_attribution", map[string]any{"run": "run-attr", "limit": float64(1), "cursor": rep.NextCursor})
	if err != nil {
		t.Fatalf("get_attribution page 2: %v", err)
	}
	repP2 := rawP2.(AttributionToolReport)
	if repP2.ReturnedItems != 1 || repP2.Truncated || repP2.NextCursor != "" {
		t.Fatalf("unexpected page 2 summary: %+v", repP2)
	}
	if rep.EventGrades["bound"] != 1 || rep.EventGrades["unknown"] != 1 {
		t.Fatalf("unexpected grade counts: %+v", rep.EventGrades)
	}
	if rep.EventReasons[string(correlation.MissingIdentity)] != 1 {
		t.Fatalf("expected missing_execution_identity count 1, got %+v", rep.EventReasons)
	}

	filteredRaw, err := Dispatch(db, "get_attribution", map[string]any{"run": "run-attr", "grade": "bound"})
	if err != nil {
		t.Fatalf("get_attribution grade filter: %v", err)
	}
	filtered := filteredRaw.(AttributionToolReport)
	if filtered.TotalItems != 1 || filtered.ReturnedItems != 1 || filtered.Items[0].Attribution.Grade != correlation.Bound {
		t.Fatalf("unexpected filtered report: %+v", filtered)
	}

	if _, err := Dispatch(db, "get_attribution", map[string]any{"run": "run-attr", "grade": "bogus"}); err == nil {
		t.Fatal("expected error for invalid grade filter")
	}
}

func TestAttributionToolRealIngestJSONLT2Parity(t *testing.T) {
	root := t.TempDir()
	paths, err := store.Init(filepath.Join(root, ".agentprov"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const runID = "run-mcp-t2"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := db.Exec(
		`INSERT INTO tool_calls(id,run_id,session_id,command,status,created_at,started_at,ended_at) VALUES(?,?,?,?,?,?,?,?)`,
		"call-mcp-1", runID, "sess-mcp", "python_worker", "completed", now, now, now,
	); err != nil {
		t.Fatal(err)
	}

	wirePath := filepath.Join(root, "sensor.jsonl")
	wireLine := `{"event_type":"file_open","source":"agentprov_ebpf","pid":9700,"tgid":9700,"tid":9701,"process_id":"boot:9700:1","cgroup_id":"cg-mcp","path":"/ws/mcp.txt","mode":"write","comm":"python3","monotonic_ns":"555666777888","timestamp":"` + now + `"}` + "\n"
	if err := os.WriteFile(wirePath, []byte(wireLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.IngestJSONL(db, telemetry.JSONLIngestOptions{Format: "native", Path: wirePath, RunID: runID}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hooksbridge.IngestRuntimeHandoffReceiptsWithPin(tx, []correlation.RuntimeHandoffReceipt{
		{
			Schema: correlation.RuntimeHandoffSchema, Runtime: "python", Mode: "thread_pool_executor",
			RunID: runID, SessionID: "sess-mcp", CallID: "call-mcp-1", Generation: 3,
			ProcessID: "boot:9700:1", PID: 9700, WorkerTID: 9701,
			Operation: "open_write", Target: "/ws/mcp.txt",
			SubmitNS: 555666777000, WorkerEnterNS: 555666777100, WorkerExitNS: 555666777999,
		},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := hooksbridge.CorrelateSyscallsWithReport(db, runID); err != nil {
		t.Fatal(err)
	}

	raw, err := Dispatch(db, "get_attribution", map[string]any{"run": runID})
	if err != nil {
		t.Fatalf("get_attribution: %v", err)
	}
	rep := raw.(AttributionToolReport)
	if rep.EventGrades["bound"] != 1 || rep.EventMechanisms["in_process"] != 1 {
		t.Fatalf("unexpected MCP attribution summary: %+v", rep)
	}
	var found bool
	for _, item := range rep.Items {
		if item.Event.Type == "file_write" {
			found = true
			if item.Attribution.Grade != correlation.Bound || item.Match.Status != "resolved" || item.ResolvedContext.ToolCallID != "call-mcp-1" {
				t.Fatalf("unexpected MCP T2 item: %+v", item)
			}
		}
	}
	if !found {
		t.Fatal("missing file_write item in get_attribution output")
	}
	_ = context.Background()
}
