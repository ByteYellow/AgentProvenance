package dashboard

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/attest"
	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/mcpserver"
	"github.com/byteyellow/agentprovenance/internal/provenance"
)

func TestMCPStdioReceiptsAndOfflineSelection(t *testing.T) {
	paths, db, _ := artifactStore(t)
	svc := agentcontext.Service{DB: db, Paths: paths}
	ctx := context.Background()
	const run, session = "wire-run", "stdio-session"
	send := func(call string, id string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"tools/call","params":{"name":"evaluate_action","arguments":{"event_type":"file_read","note":"WIRE-ONLY-ARG"},"_meta":{"agentprovenance.dev/tool-call-id":%q}}}`, id, call)
	}
	exchange := func(frames []string) []string {
		t.Helper()
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer inW.Close()
		defer outR.Close()
		done := make(chan error, 1)
		go func() {
			defer inR.Close()
			defer outW.Close()
			done <- mcpserver.ServeRecorded(ctx, svc, run, session, inR, outW)
		}()
		reader := bufio.NewReader(outR)
		var refs []string
		for _, frame := range frames {
			if _, err := fmt.Fprintln(inW, frame); err != nil {
				t.Fatal(err)
			}
			reply, err := reader.ReadBytes('\n')
			if err != nil || !json.Valid(reply) {
				t.Fatalf("stdio reply: %q %v", reply, err)
			}
			refs = append(refs, "sha256:"+attest.DigestSHA256(reply))
		}
		inW.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		return refs
	}
	frames := []string{send("wire-call", "1"), send("duplicate", "1"), send("", `"1"`), send("bad-id", "[]")}
	replies := exchange(frames)
	fresh := send("fresh-call", "1")
	exchange([]string{fresh})
	page, err := svc.Entries(ctx, agentcontext.PageOptions{RunID: run, Harness: "mcp", SessionID: session})
	if err != nil || len(page.Entries) != 5 {
		t.Fatalf("receipt entries: %+v %v", page, err)
	}
	counts := map[c.Grade]int{}
	gens := map[string]bool{}
	var excluded string
	for _, e := range page.Entries {
		b, err := provenance.ReadTextContentPage(db, run, e.Content.Ref, 0, 65536)
		if err != nil {
			t.Fatal(err)
		}
		var receipt struct {
			Generation  string        `json:"channel_generation"`
			Request     string        `json:"request_sha256"`
			Response    string        `json:"response_sha256"`
			Attribution c.Attribution `json:"attribution"`
		}
		if err := json.Unmarshal([]byte(b.Content), &receipt); err != nil {
			t.Fatal(err)
		}
		if receipt.Generation == "" || receipt.Generation != e.Source.Channel || strings.Contains(b.Content, "WIRE-ONLY-ARG") {
			t.Fatalf("invalid receipt: %s", b.Content)
		}
		gens[receipt.Generation] = true
		a := receipt.Attribution
		counts[a.Grade]++
		if e.ToolCallID == "" {
			if len(a.Hops) != 0 || (a.Grade != c.Conflict && a.Grade != c.Unknown) {
				t.Fatalf("unexpected owner: %+v", a)
			}
			continue
		}
		if len(a.Hops) != 1 || a.Grade != c.Inferred {
			t.Fatalf("incorrect request grade: %+v", a)
		}
		h := a.Hops[0]
		if h.From != "tool/"+e.ToolCallID || h.Invocation != "mcp" || h.Origin != c.Derived || h.Location != "" || h.Mechanism != "" ||
			!strings.HasPrefix(h.To, "mcp_request/") || !slices.Equal(h.Refs, []string{receipt.Request, receipt.Response}) {
			t.Fatalf("incorrect request scope: %+v", h)
		}
		if e.ToolCallID == "wire-call" {
			excluded = "entry/" + e.ID
			if receipt.Request != "sha256:"+attest.DigestSHA256([]byte(frames[0]+"\n")) || receipt.Response != replies[0] {
				t.Fatal("digests differ from wire bytes")
			}
		}
	}
	if len(gens) != 2 || counts[c.Inferred] != 2 || counts[c.Unknown] != 2 || counts[c.Conflict] != 1 || excluded == "" {
		t.Fatalf("generations=%d grades=%v", len(gens), counts)
	}
	for _, omit := range []bool{false, true} {
		sel := ReplaySelection{RunID: run, Scope: "whole_run"}
		if omit {
			sel.ExcludeRecords = []string{excluded}
		}
		p, err := (Server{DB: db}).PrepareSelectedOfflineReplay(ctx, sel)
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		_, all := replayZIPData(t, p)
		if strings.Contains(all, attest.DigestSHA256([]byte(frames[0]+"\n"))) == omit || !strings.Contains(all, attest.DigestSHA256([]byte(fresh+"\n"))) || strings.Contains(all, "WIRE-ONLY-ARG") {
			t.Fatalf("invalid offline selection omit=%v", omit)
		}
		writeReplaySetFixture(t, fmt.Sprintf("mcp-omit-%t.zip", omit), p)
	}
}
