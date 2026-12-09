// Package mcpclient observes a client-owned MCP exchange, never a passively
// discovered socket. Each Call owns its transport, matcher and local generation.
package mcpclient

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/attest"
	m "github.com/byteyellow/agentprovenance/internal/mcpattribution"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const Schema = "agentprovenance.external_mcp_receipt/v1"
const maxFrame = 1 << 20

type Options struct {
	Run, Session, CallID, Tool string
	Transport, Endpoint        string
	Command                    []string
	Arguments                  json.RawMessage
}

type exchange struct {
	o          Options
	s          agentcontext.Service
	ch         *m.Channel
	conn       mcp.Connection
	generation string
	seq        int64
}

func validID(s string) bool {
	return s != "" && len(s) <= 512 && utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsRune(s, utf8.RuneError) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Call initializes a new external session and returns the real tools/call
// result. A failure or reconnect is never an instruction to repeat a tool.
func Call(ctx context.Context, s agentcontext.Service, o Options) (json.RawMessage, error) {
	if !validID(o.Run) || !validID(o.Session) || !validID(o.CallID) || !validID(o.Tool) {
		return nil, fmt.Errorf("MCP run, session, call and tool identifiers required")
	}
	if o.Arguments == nil {
		o.Arguments = json.RawMessage("{}")
	}
	if len(o.Arguments) > maxFrame || !json.Valid(o.Arguments) || strings.TrimSpace(string(o.Arguments))[0] != '{' {
		return nil, fmt.Errorf("MCP arguments must be a JSON object of at most 1 MiB")
	}
	t, policy, err := transport(ctx, o)
	if err != nil {
		return nil, err
	}
	if policy != nil {
		defer policy.base.CloseIdleConnections()
	}
	conn, err := t.Connect(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	gen := rand.Text()
	ch, err := m.NewChannel(o.Session, gen, 4096)
	if err != nil {
		return nil, err
	}
	defer ch.Close()
	x := exchange{o: o, s: s, ch: ch, conn: conn, generation: gen}
	initID, _ := jsonrpc.MakeID("initialize")
	reply, err := x.request(ctx, &jsonrpc.Request{ID: initID, Method: "initialize", Params: json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agentprov","version":"1"}}`)}, "")
	if err != nil {
		return nil, err
	}
	var init struct {
		Version      string `json:"protocolVersion"`
		Capabilities struct {
			Tools *struct{} `json:"tools"`
		} `json:"capabilities"`
	}
	if json.Unmarshal(reply, &init) != nil || init.Capabilities.Tools == nil {
		return nil, fmt.Errorf("MCP peer did not advertise tools")
	}
	switch init.Version {
	case "2024-11-05", "2025-03-26", "2025-06-18":
	default:
		return nil, fmt.Errorf("unsupported negotiated MCP version")
	}
	if policy != nil {
		policy.version.Store(init.Version)
	}
	if err := conn.Write(ctx, &jsonrpc.Request{Method: "notifications/initialized"}); err != nil {
		return nil, err
	}
	params, err := json.Marshal(map[string]any{"name": o.Tool, "arguments": o.Arguments})
	if err != nil {
		return nil, err
	}
	// IDs are local to this connection, deliberately not globally unique.
	id, _ := jsonrpc.MakeID("1")
	return x.request(ctx, &jsonrpc.Request{ID: id, Method: "tools/call", Params: params}, o.CallID)
}

func digest(msg jsonrpc.Message) (string, error) {
	raw, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return "", err
	}
	return "sha256:" + attest.DigestSHA256(raw), nil
}

func wireID(id jsonrpc.ID) json.RawMessage { raw, _ := json.Marshal(id.Raw()); return raw }

func (x *exchange) request(ctx context.Context, req *jsonrpc.Request, owner string) (json.RawMessage, error) {
	ref, err := digest(req)
	if err != nil {
		return nil, err
	}
	if err := x.conn.Write(ctx, req); err != nil {
		return nil, err
	}
	x.ch.ObserveRequest(m.ClientToServer, wireID(req.ID), owner, ref)
	for range 1024 {
		msg, err := x.conn.Read(ctx)
		if err != nil {
			return nil, err
		}
		switch v := msg.(type) {
		case *jsonrpc.Request:
			if !v.IsCall() {
				continue
			}
			if err := x.answer(ctx, v); err != nil {
				return nil, err
			}
		case *jsonrpc.Response:
			if v.ID != req.ID {
				return nil, fmt.Errorf("unexpected MCP response identity on this connection")
			}
			// SDKs can deliver a local transport error as an RPC error. Only a
			// result message is eligible for a positive external receipt.
			if v.Error != nil {
				return nil, fmt.Errorf("MCP %s failed: %w", req.Method, v.Error)
			}
			respRef, err := digest(v)
			if err != nil {
				return nil, err
			}
			d := x.ch.ObserveResponse(m.ServerToClient, wireID(v.ID), respRef)
			if owner != "" {
				var result struct {
					Content []json.RawMessage `json:"content"`
				}
				if json.Unmarshal(v.Result, &result) != nil || result.Content == nil {
					return nil, fmt.Errorf("invalid MCP tool result")
				}
				if err := x.save(ctx, d, ref, respRef); err != nil {
					return nil, err
				}
			}
			return v.Result, nil
		}
	}
	return nil, fmt.Errorf("MCP exchange message budget exhausted")
}

func (x *exchange) answer(ctx context.Context, req *jsonrpc.Request) error {
	ref, err := digest(req)
	if err != nil {
		return err
	}
	x.ch.ObserveRequest(m.ServerToClient, wireID(req.ID), "", ref)
	r := &jsonrpc.Response{ID: req.ID}
	if req.Method == "ping" {
		r.Result = json.RawMessage("{}")
	} else {
		r.Error = &jsonrpc.Error{Code: jsonrpc.CodeMethodNotFound, Message: "unsupported client method"}
	}
	if err := x.conn.Write(ctx, r); err != nil {
		return err
	}
	reply, err := digest(r)
	if err != nil {
		return err
	}
	d := x.ch.ObserveResponse(m.ClientToServer, wireID(req.ID), reply)
	return x.save(ctx, d, ref, reply)
}

func (x *exchange) save(ctx context.Context, d m.Decision, req, resp string) error {
	x.seq++
	var id json.RawMessage
	if d.Key.JSONRPCID != "" {
		id = json.RawMessage(d.Key.JSONRPCID)
	}
	raw, err := json.Marshal(map[string]any{"schema_version": Schema, "transport": x.o.Transport, "channel_generation": x.generation,
		"request_direction": d.Key.Direction, "request_id": id, "digest_scope": "sdk_encoded_jsonrpc_message",
		"request_sha256": req, "response_sha256": resp, "attribution": d.Attribution})
	if err != nil {
		return err
	}
	body := string(raw)
	_, err = x.s.Save(ctx, x.o.Run, agentcontext.Source{Harness: "mcp", SessionID: x.o.Session, Channel: x.generation, ParserVersion: Schema, Binding: "explicit"},
		[]agentcontext.Record{{Kind: "tool_result", Key: fmt.Sprintf("external/%d", x.seq), Sequence: x.seq, ToolName: "mcp/exchange", ToolCallID: d.ToolCallID, Body: &body, MediaType: "application/json"}}, agentcontext.Coverage{Status: agentcontext.OK})
	return err
}
