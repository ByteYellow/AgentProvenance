package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/byteyellow/agentprovenance/internal/agentcontext"
	"github.com/byteyellow/agentprovenance/internal/attest"
	mcp "github.com/byteyellow/agentprovenance/internal/mcpattribution"
)

const captureSchema = "agentprovenance.mcp_stdio_receipt/v1"

type stdioCapture struct {
	ctx                      context.Context
	store                    agentcontext.Service
	run, session, generation string
	channel                  *mcp.Channel
	sequence                 int64
	requestRef               string
}

func scopedID(s string) bool {
	return s != "" && len(s) <= 512 && utf8.ValidString(s) && !strings.ContainsRune(s, utf8.RuneError) && strings.TrimSpace(s) == s &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

// ServeRecorded binds a fresh generation to this stdio connection. Only the
// operator supplies the run/session; _meta identifies a caller assertion.
func ServeRecorded(ctx context.Context, service agentcontext.Service, run, session string, r io.Reader, w io.Writer) error {
	if !scopedID(run) || !scopedID(session) {
		return fmt.Errorf("MCP capture needs a run and session of 1..512 bytes")
	}
	gen := rand.Text()
	channel, err := mcp.NewChannel(session, gen, 4096)
	if err != nil {
		return err
	}
	defer channel.Close()
	return serve(service.DB, r, w, &stdioCapture{ctx: ctx, store: service, run: run, session: session, generation: gen, channel: channel})
}

func (s *stdioCapture) request(req rpcRequest, line []byte) {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	call := ""
	if req.JSONRPC == "2.0" && req.Method == "tools/call" && json.Unmarshal(req.Params, &p) == nil {
		_ = json.Unmarshal(p.Meta["agentprovenance.dev/tool-call-id"], &call)
		if !scopedID(call) {
			call = ""
		}
	}
	s.sequence++
	s.requestRef = "sha256:" + attest.DigestSHA256(line)
	s.channel.ObserveRequest(mcp.ClientToServer, req.ID, call, s.requestRef)
}

func (s *stdioCapture) response(req rpcRequest, resp rpcResponse, ref string) error {
	d := s.channel.ObserveResponse(mcp.ServerToClient, resp.ID, ref)
	if req.Method != "tools/call" || req.JSONRPC != "2.0" {
		return nil
	}
	// Keep both frame digests even for an orphan or duplicate, without
	// attaching that receipt to any candidate call.
	var id json.RawMessage
	if d.Key.JSONRPCID != "" {
		id = json.RawMessage(d.Key.JSONRPCID)
	}
	body, err := json.Marshal(map[string]any{
		"schema_version": captureSchema, "request_id": id,
		"channel_generation": s.generation, "request_direction": mcp.ClientToServer,
		"request_sha256": s.requestRef, "response_sha256": ref, "attribution": d.Attribution,
	})
	if err != nil {
		return err
	}
	value := string(body)
	_, err = s.store.Save(s.ctx, s.run, agentcontext.Source{Harness: "mcp", Channel: s.generation, SessionID: s.session, ParserVersion: captureSchema, Binding: "explicit"},
		[]agentcontext.Record{{Key: fmt.Sprintf("stdio/%d", s.sequence), Sequence: s.sequence, Kind: "tool_result", ToolCallID: d.ToolCallID,
			ToolName: "mcp/tools/call", Body: &value, MediaType: "application/json"}}, agentcontext.Coverage{Status: agentcontext.OK})
	return err
}
