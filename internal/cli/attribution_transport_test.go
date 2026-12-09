package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/attest"
	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/handoff"
	"github.com/byteyellow/agentprovenance/internal/provenance"
	"github.com/byteyellow/agentprovenance/internal/store"
)

// An acceptance run can exercise the built executable over OS pipes; ordinary
// package tests use the same command tree without a second Go build.
func runAttributionCLI(t *testing.T, stdin string, args ...string) ([]byte, error) {
	t.Helper()
	if path := os.Getenv("AGENTPROV_TEST_A3_BINARY"); path != "" {
		cmd := exec.CommandContext(t.Context(), path, args...)
		cmd.Stdin = strings.NewReader(stdin)
		return cmd.Output()
	}
	cmd := NewRootCommand()
	cmd.SetIn(strings.NewReader(stdin))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.Bytes(), err
}

func TestAttributionCLIStdio(t *testing.T) {
	root := t.TempDir()
	const input = `{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"evaluate_action","arguments":{"event_type":"file_read"},"_meta":{"agentprovenance.dev/tool-call-id":"cli-call"}}}` + "\n"
	args := []string{"--data-dir", root, "ai", "mcp"}
	if _, err := runAttributionCLI(t, input, append(args, "--record-run", "run")...); err == nil {
		t.Fatal("capture accepted partial scope")
	}
	raw, err := runAttributionCLI(t, input, append(args, "--record-run", "run", "--record-session", "session")...)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("stdio command: %s %v", raw, err)
	}
	var reply struct {
		Result struct {
			Structured map[string]any `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil || reply.Result.Structured["decision"] == nil {
		t.Fatalf("missing real policy response: %s", raw)
	}
	db, err := store.Open(store.ResolvePaths(root))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	page, err := (agentcontext.Service{DB: db}).Entries(context.Background(), agentcontext.PageOptions{RunID: "run", Harness: "mcp", SessionID: "session"})
	if err != nil || len(page.Entries) != 1 {
		t.Fatalf("entries: %+v %v", page, err)
	}
	e := page.Entries[0]
	body, err := provenance.ReadTextContentPage(db, "run", e.Content.Ref, 0, 65536)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Attribution c.Attribution `json:"attribution"`
	}
	if err := json.Unmarshal([]byte(body.Content), &receipt); err != nil {
		t.Fatal(err)
	}
	a := receipt.Attribution
	if e.ToolCallID != "cli-call" || a.Grade != c.Inferred || len(a.Hops) != 1 || len(a.Hops[0].Refs) != 2 ||
		a.Hops[0].Refs[0] != "sha256:"+attest.DigestSHA256([]byte(input)) || a.Hops[0].Refs[1] != "sha256:"+attest.DigestSHA256(raw) {
		t.Fatalf("stored receipt: %s", body.Content)
	}
	var events int
	if err := db.QueryRow("SELECT COUNT(*) FROM events").Scan(&events); err != nil || events != 0 {
		t.Fatalf("MCP projected OS events: %d %v", events, err)
	}
	t.Logf("call=%s generation=%s entry=%s receipt=%s events=%d", e.ToolCallID, e.Source.Channel, e.ObjectHash, body.Content, events)
}

func TestAttributionCLIProvider(t *testing.T) {
	f := offlineExecution(t)
	if _, err := f.collect(t, f.packageOne); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(f.root, "receiver-store")
	db, err := store.Open(store.ResolvePaths(root))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id := handoff.IdentityOf(f.attempt)
	page, err := (handoff.EvidenceService{DB: db}).Links(t.Context(), handoff.ExecutionLinksOptions{RunID: id.Source.RunID})
	if err != nil || len(page.Links) != 1 {
		t.Fatalf("admission: %+v %v", page, err)
	}
	ref := page.Links[0].AdmissionRef
	s := attest.NewStatement("provider-request/"+id.AttemptID, id.RequestHash, handoff.ProviderStatus{Identity: id, ReceiverID: "receiver", Status: "failed"})
	s.PredicateType = handoff.ProviderPredicate
	env, err := attest.Sign(s, f.sender.SignKey, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "status.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--data-dir", root, "forensics", "record-provider-statement", path, "--run", id.Source.RunID, "--admission-ref", ref, "--pub-key"}
	if _, err := runAttributionCLI(t, "", append(args, filepath.Join(f.root, "receiver.pub"))...); err == nil {
		t.Fatal("receiver key accepted as provider")
	}
	out, err := runAttributionCLI(t, "", append(args, filepath.Join(f.root, "sender.pub"))...)
	if err != nil {
		t.Fatal(err)
	}
	var report handoff.ProviderReport
	if json.Unmarshal(out, &report) != nil || report.Status != "failed" || report.Attribution.Grade != c.Inferred || report.StatementRef == "" {
		t.Fatalf("provider import: %s", out)
	}
	page, err = (handoff.EvidenceService{DB: db}).Links(t.Context(), handoff.ExecutionLinksOptions{RunID: id.LocalRunID, Direction: "incoming"})
	if err != nil || len(page.Links) != 1 {
		t.Fatalf("incoming: %+v %v", page, err)
	}
	link := page.Links[0]
	if link.Provider == nil || link.Provider.StatementRef != report.StatementRef || link.Manifest.State.Execution != handoff.Succeeded || link.Attribution.Grade != c.Bound {
		t.Fatalf("provider changed execution: %+v", link)
	}
	t.Logf("delivery=%s execution=%s provider=%s", link.DeliveryRef, link.Manifest.State.Execution, out)
}
