package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/attest"
	c "github.com/byteyellow/agentprovenance/internal/correlation"
	"github.com/byteyellow/agentprovenance/internal/mcpclient"
	"github.com/byteyellow/agentprovenance/internal/provenance"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type externalReceipt struct {
	Gen         string          `json:"channel_generation"`
	Protocol    string          `json:"transport"`
	Direction   string          `json:"request_direction"`
	ID          json.RawMessage `json:"request_id"`
	Request     string          `json:"request_sha256"`
	Response    string          `json:"response_sha256"`
	Attribution c.Attribution   `json:"attribution"`
}

func externalReadback(t *testing.T, s Server, run string, check func(agentcontext.Entry, externalReceipt)) {
	t.Helper()
	var n int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM events WHERE run_id=?", run).Scan(&n); err != nil || n != 0 {
		t.Fatalf("external exchange produced runtime events: %d %v", n, err)
	}
	api := httptest.NewServer(s.Handler())
	defer api.Close()
	get := func(path string, target any) {
		t.Helper()
		r, err := api.Client().Get(api.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("GET %s: %d", path, r.StatusCode)
		}
		if err := json.NewDecoder(r.Body).Decode(target); err != nil {
			t.Fatal(err)
		}
	}
	var page struct{ Entries []agentcontext.Entry }
	get("/api/context/entries?run="+url.QueryEscape(run)+"&harness=mcp", &page)
	if len(page.Entries) == 0 {
		t.Fatal("no queryable receipts")
	}
	for _, e := range page.Entries {
		var content provenance.ContentPage
		get("/api/context/content?run="+url.QueryEscape(run)+"&ref="+url.QueryEscape(e.Content.Ref), &content)
		var receipt externalReceipt
		if json.Unmarshal([]byte(content.Content), &receipt) != nil || receipt.Gen == "" || receipt.Gen != e.Source.Channel || e.Source.ParserVersion != mcpclient.Schema {
			t.Fatalf("invalid published receipt %s", content.Content)
		}
		check(e, receipt)
	}
}

func externalCall(ctx context.Context, s agentcontext.Service, o mcpclient.Options) (json.RawMessage, error) {
	bin := os.Getenv("AGENTPROV_TEST_A3_BINARY")
	if bin == "" {
		return mcpclient.Call(ctx, s, o)
	}
	args := []string{"--data-dir", s.Paths.Root, "ai", "mcp-call", "--transport", o.Transport, "--run", o.Run, "--session", o.Session, "--call-id", o.CallID, "--tool", o.Tool, "--input", string(o.Arguments)}
	if o.Endpoint != "" {
		args = append(args, "--endpoint", o.Endpoint)
	}
	if len(o.Command) > 0 {
		args = append(append(args, "--"), o.Command...)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	b, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("external client: %w: %s", err, b)
	}
	return b, nil
}

func TestExternalMCPStdioGreeter(t *testing.T) {
	paths, db, _ := artifactStore(t)
	exe := os.Getenv("AGENTPROV_TEST_MCP_GREETER")
	if exe == "" {
		exe = filepath.Join(t.TempDir(), "greeter")
		if b, err := exec.CommandContext(t.Context(), "go", "build", "-o", exe, "github.com/modelcontextprotocol/go-sdk/examples/server/hello").CombinedOutput(); err != nil {
			t.Fatalf("build external SDK example: %s %v", b, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	r, err := externalCall(ctx, agentcontext.Service{DB: db, Paths: paths}, mcpclient.Options{Run: "stdio-run", Session: "external", CallID: "native-7", Tool: "greet", Transport: "stdio", Command: []string{exe}, Arguments: json.RawMessage(`{"name":"external-guest"}`)})
	if err != nil || !strings.Contains(string(r), "Hi external-guest") {
		t.Fatalf("external reply %s: %v", r, err)
	}
	externalReadback(t, Server{DB: db}, "stdio-run", func(e agentcontext.Entry, r externalReceipt) {
		if e.ToolCallID != "native-7" || r.Protocol != "stdio" || r.Attribution.Grade != c.Inferred {
			t.Fatalf("unexpected external receipt: %+v", r)
		}
	})
}

func TestExternalMCPSDKHTTP(t *testing.T) {
	for _, mode := range []string{"sse", "streamable-http"} {
		t.Run(mode, func(t *testing.T) {
			paths, db, _ := artifactStore(t)
			peer := mcp.NewServer(&mcp.Implementation{Name: "external-sdk", Version: "1"}, nil)
			mcp.AddTool(peer, &mcp.Tool{Name: "greet"}, func(ctx context.Context, req *mcp.CallToolRequest, args struct {
				Name string `json:"name"`
			}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Hello " + args.Name}}}, nil, nil
			})
			serve := func(*http.Request) *mcp.Server { return peer }
			var h http.Handler = mcp.NewSSEHandler(serve, nil)
			if mode == "streamable-http" {
				h = mcp.NewStreamableHTTPHandler(serve, &mcp.StreamableHTTPOptions{JSONResponse: true})
			}
			server := httptest.NewServer(h)
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			o := mcpclient.Options{Run: "sdk-run", Session: "sdk", CallID: "native", Tool: "greet", Transport: mode, Endpoint: server.URL + "/mcp", Arguments: json.RawMessage(`{"name":"reader"}`)}
			r, err := externalCall(ctx, agentcontext.Service{DB: db, Paths: paths}, o)
			if err != nil || !strings.Contains(string(r), "Hello reader") {
				t.Fatalf("SDK reply %s: %v", r, err)
			}
			externalReadback(t, Server{DB: db}, o.Run, func(e agentcontext.Entry, r externalReceipt) {
				if e.ToolCallID != o.CallID || r.Protocol != mode || r.Attribution.Grade != c.Inferred {
					t.Fatalf("wrong SDK receipt: %+v", r)
				}
			})
		})
	}
}

// An actual loopback peer, with individually gated replies for the same wire
// ID. Only this peer controls the ordering. It never writes provenance data.
type peerChannel struct {
	messages    chan string
	drop        chan struct{}
	tag, reqRef string
}
type gatedPeer struct {
	mode     string
	next     atomic.Int64
	channels sync.Map
	ready    chan *peerChannel
}

const reversePing = `{"jsonrpc":"2.0","id":"1","method":"ping"}`

func peerResult(tag string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":"1","result":{"content":[{"type":"text","text":"peer-%s"}]}}`, tag)
}
func peerDigest(raw []byte) string {
	msg, err := jsonrpc.DecodeMessage(raw)
	if err != nil {
		panic(err)
	}
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		panic(err)
	}
	return "sha256:" + attest.DigestSHA256(data)
}
func (p *gatedPeer) channel() (string, *peerChannel) {
	id := "peer-session-" + strconv.FormatInt(p.next.Add(1), 10)
	c := &peerChannel{messages: make(chan string, 4), drop: make(chan struct{})}
	p.channels.Store(id, c)
	return id, c
}
func (p *gatedPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	event := func(name, data string) {
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, data)
		w.(http.Flusher).Flush()
	}
	if p.mode == "sse" && r.Method == "GET" && r.URL.Path == "/mcp" {
		id, ch := p.channel()
		w.Header().Set("Content-Type", "text/event-stream")
		event("endpoint", "/messages?session="+id)
		for {
			select {
			case msg := <-ch.messages:
				event("message", msg)
			case <-ch.drop:
				return
			case <-r.Context().Done():
				return
			}
		}
	}
	if r.Method == "DELETE" {
		w.WriteHeader(204)
		return
	}
	if r.Method != "POST" {
		http.Error(w, "method", 405)
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "body", 400)
		return
	}
	var f struct {
		Method string
		ID     json.RawMessage
		Result json.RawMessage
		Params struct{ Arguments struct{ Tag string } }
	}
	if json.Unmarshal(b, &f) != nil {
		http.Error(w, "json", 400)
		return
	}
	id := r.Header.Get("Mcp-Session-Id")
	if p.mode == "sse" {
		id = r.URL.Query().Get("session")
	} else if f.Method == "initialize" {
		id, _ = p.channel()
		w.Header().Set("Mcp-Session-Id", id)
	}
	val, ok := p.channels.Load(id)
	if !ok {
		http.Error(w, "session", 404)
		return
	}
	ch := val.(*peerChannel)
	if f.Method != "initialize" && p.mode != "sse" && r.Header.Get("MCP-Protocol-Version") != "2025-06-18" {
		http.Error(w, "version", 400)
		return
	}
	switch f.Method {
	case "initialize":
		reply := `{"jsonrpc":"2.0","id":"initialize","result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"loopback","version":"1"}}}`
		if p.mode == "sse" {
			ch.messages <- reply
			w.WriteHeader(202)
		} else {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, reply)
		}
	case "notifications/initialized":
		w.WriteHeader(202)
	case "tools/call":
		if string(f.ID) != `"1"` {
			http.Error(w, "id", 400)
			return
		}
		ch.tag, ch.reqRef = f.Params.Arguments.Tag, peerDigest(b)
		if p.mode == "sse" {
			ch.messages <- reversePing
			w.WriteHeader(202)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		event("message", reversePing)
		select {
		case msg := <-ch.messages:
			event("message", msg)
		case <-ch.drop:
			return
		case <-r.Context().Done():
		}
	case "":
		if string(f.ID) != `"1"` || string(f.Result) != "{}" {
			http.Error(w, "ping response", 400)
			return
		}
		p.ready <- ch
		w.WriteHeader(202)
	default:
		http.Error(w, "method", 400)
	}
}

func TestExternalMCPLoopbackIsolationAndSelection(t *testing.T) {
	for _, mode := range []string{"sse", "streamable-http"} {
		t.Run(mode, func(t *testing.T) {
			paths, db, _ := artifactStore(t)
			p := &gatedPeer{mode: mode, ready: make(chan *peerChannel, 4)}
			srv := httptest.NewServer(p)
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			const run = "external-run"
			type work struct {
				ch   *peerChannel
				done chan error
			}
			start := func(session, tag string) work {
				t.Helper()
				done := make(chan error, 1)
				go func() {
					args, _ := json.Marshal(map[string]string{"tag": tag})
					o := mcpclient.Options{Run: run, Session: session, CallID: tag, Tool: "echo", Arguments: args, Transport: mode, Endpoint: srv.URL + "/mcp"}
					r, err := externalCall(ctx, agentcontext.Service{DB: db, Paths: paths}, o)
					if err == nil && !strings.Contains(string(r), "peer-"+tag) {
						err = fmt.Errorf("wrong external reply: %s", r)
					}
					done <- err
				}()
				select {
				case ch := <-p.ready:
					return work{ch, done}
				case err := <-done:
					t.Fatalf("before reverse ping: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				return work{}
			}
			finish := func(w work) {
				t.Helper()
				w.ch.messages <- peerResult(w.ch.tag)
				select {
				case err := <-w.done:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			dropped := start("logical-A", "dropped")
			close(dropped.ch.drop)
			select {
			case err := <-dropped.done:
				if err == nil {
					t.Fatal("lost stream manufactured a tool result")
				}
			case <-ctx.Done():
				t.Fatal("lost stream never closed")
			}
			old := start("logical-A", "old")
			other := start("logical-B", "other")
			fresh := start("logical-A", "reconnected")
			finish(fresh)
			finish(other)
			finish(old)
			workByTag := map[string]work{"old": old, "other": other, "reconnected": fresh}
			generations := map[string]int{}
			owners := map[string]string{}
			contentRefs := map[string]string{}
			excluded := ""
			externalReadback(t, Server{DB: db}, run, func(e agentcontext.Entry, r externalReceipt) {
				generations[r.Gen]++
				if string(r.ID) != `"1"` || r.Protocol != mode {
					t.Fatalf("scope: %+v", r)
				}
				if r.Direction == "server_to_client" {
					if e.ToolCallID != "" || r.Attribution.Grade != c.Unknown || len(r.Attribution.Hops) != 0 {
						t.Fatalf("reverse ping borrowed caller: %+v", r)
					}
					return
				}
				w, ok := workByTag[e.ToolCallID]
				if !ok || r.Direction != "client_to_server" || r.Request != w.ch.reqRef || r.Response != peerDigest([]byte(peerResult(e.ToolCallID))) || r.Attribution.Grade != c.Inferred || len(r.Attribution.Hops) != 1 {
					t.Fatalf("wrong generation or frame: %+v", r)
				}
				h := r.Attribution.Hops[0]
				if h.From != "tool/"+e.ToolCallID || h.Origin != c.Derived || h.Mechanism != "" || h.Location != "" || h.Invocation != "mcp" || h.Verification != "not_checked" {
					t.Fatalf("widened attribution: %+v", h)
				}
				if owners[r.Gen] != "" {
					t.Fatal("generation reused")
				}
				owners[r.Gen] = e.ToolCallID
				contentRefs[e.ToolCallID] = e.Content.Ref
				if e.ToolCallID == "old" {
					excluded = "entry/" + e.ID
				}
			})
			if len(owners) != 3 || excluded == "" {
				t.Fatalf("generation owners: %v", owners)
			}
			for gen, n := range generations {
				if (owners[gen] != "" && n != 2) || (owners[gen] == "" && n != 1) {
					t.Fatalf("missing direction: %v", generations)
				}
			}
			sel := ReplaySelection{RunID: run, Scope: "session", Harness: "mcp", SessionID: "logical-A", ExcludeRecords: []string{excluded}}
			archive, err := (Server{DB: db}).PrepareSelectedOfflineReplay(ctx, sel)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			_, all := replayZIPData(t, archive)
			if !strings.Contains(all, fresh.ch.reqRef) || strings.Contains(all, other.ch.reqRef) || strings.Contains(all, old.ch.reqRef) || strings.Contains(all, "peer-session-") {
				t.Fatal("selective offline readback leaked or lost receipts")
			}
			writeReplaySetFixture(t, "external-"+mode+".zip", archive)
			if root := os.Getenv("AGENTPROV_TEST_REPLAY_SET_DIR"); root != "" {
				out, err := exec.CommandContext(ctx, "node", "../../scripts/check_external_mcp_reader.cjs", filepath.Join(root, "external-"+mode+".zip"), mode, contentRefs["reconnected"], contentRefs["old"], contentRefs["other"]).CombinedOutput()
				if err != nil {
					t.Fatalf("offline reader: %v: %s", err, out)
				}
				t.Logf("offline API: %s", out)
			}
			t.Logf("%s: three overlapping connections, same bidirectional ID, last old reply: %v; selected request %s", mode, owners, fresh.ch.reqRef)
		})
	}
}
