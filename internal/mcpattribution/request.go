// Package mcpattribution associates tool calls with observed MCP requests. It
// consumes decoded message IDs and evidence references, not transports or tool
// arguments. An MCP response is evidence about the request, not its effects.
package mcpattribution

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"unicode/utf8"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

const (
	RequestRule = "agentprov.mcp_request/v1"
	maxIDBytes  = 1024
)

type Direction string

const (
	ClientToServer Direction = "client_to_server"
	ServerToClient Direction = "server_to_client"
)

// RequestKey is scoped to the originating request's direction. JSONRPCID is
// canonical JSON, so the number 1 and the string "1" are different keys.
type RequestKey struct {
	SessionID         string
	ChannelGeneration string
	Direction         Direction
	JSONRPCID         string
}

func (k RequestKey) node() string {
	raw, _ := json.Marshal(k)
	digest := sha256.Sum256(raw)
	return "mcp_request/" + hex.EncodeToString(digest[:])
}

type Decision struct {
	Key         RequestKey
	ToolCallID  string
	Attribution c.Attribution
}

// Channel tracks one logical MCP session on one channel generation. The
// observer supplies non-secret, locally scoped identifiers and routes decoded
// frames to their original Channel even across reconnects. Calls are safe from
// concurrent goroutines; record each request before handling its response.
type Channel struct {
	sessionID, generation string
	maxIDs                int
	mu                    sync.Mutex
	seen                  map[RequestKey]request
}

type request struct {
	callID, ref string
	conflict    bool
}

// NewChannel bounds the number of remembered identities, including completed
// and unmatched ones. A full channel stops admitting new IDs without evicting
// old ones. Use a distinct generation for a new channel; never reset a live one.
func NewChannel(sessionID, generation string, maxIDs int) (*Channel, error) {
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(generation) == "" ||
		!utf8.ValidString(sessionID) || !utf8.ValidString(generation) || maxIDs <= 0 {
		return nil, errors.New("MCP attribution needs a session, channel generation, and positive ID budget")
	}
	return &Channel{sessionID: sessionID, generation: generation, maxIDs: maxIDs, seen: make(map[RequestKey]request)}, nil
}

// ObserveRequest records a decoded request in its wire direction. Observe all
// requests, including those without a known call: they still reserve the ID.
// A positive decision describes the request receipt alone. Same-key reuse
// invalidates response matching for that ID, including after completion.
func (ch *Channel) ObserveRequest(direction Direction, id json.RawMessage, toolCallID, requestRef string) Decision {
	key, valid := ch.key(direction, id)
	if !valid {
		return unresolved(key, c.Unknown, c.MissingIdentity)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.seen == nil {
		return unresolved(key, c.Unknown, c.MissingIdentity)
	}
	if _, exists := ch.seen[key]; exists {
		ch.seen[key] = request{conflict: true}
		return unresolved(key, c.Conflict, c.LifecycleConflict)
	}
	if len(ch.seen) >= ch.maxIDs {
		return unresolved(key, c.Unknown, c.BudgetExhausted)
	}
	if strings.TrimSpace(toolCallID) == "" || strings.TrimSpace(requestRef) == "" {
		ch.seen[key] = request{}
		return unresolved(key, c.Unknown, c.MissingIdentity)
	}
	ch.seen[key] = request{callID: toolCallID, ref: requestRef}
	return matched(key, toolCallID, requestRef)
}

// ObserveResponse consumes a decoded success or error response in its wire
// direction. The lookup uses the opposite (request) direction. An unmatched
// response reserves its key too: later traffic cannot explain this gap by
// claiming that same ID.
func (ch *Channel) ObserveResponse(direction Direction, id json.RawMessage, responseRef string) Decision {
	switch direction {
	case ClientToServer:
		direction = ServerToClient
	case ServerToClient:
		direction = ClientToServer
	}
	key, valid := ch.key(direction, id)
	if !valid {
		return unresolved(key, c.Unknown, c.MissingIdentity)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.seen == nil {
		return unresolved(key, c.Unknown, c.MissingIdentity)
	}
	r, exists := ch.seen[key]
	if r.conflict {
		return unresolved(key, c.Conflict, c.LifecycleConflict)
	}
	if !exists && len(ch.seen) >= ch.maxIDs {
		return unresolved(key, c.Unknown, c.BudgetExhausted)
	}
	// Retain only the identity until close, so delayed frames cannot acquire
	// a new owner and completed evidence references need not stay in memory.
	ch.seen[key] = request{}
	if r.callID == "" || strings.TrimSpace(responseRef) == "" {
		return unresolved(key, c.Unknown, c.MissingIdentity)
	}
	return matched(key, r.callID, r.ref, responseRef)
}

// Close retires the generation and drops its evidence and reserved IDs.
func (ch *Channel) Close() {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	ch.seen = nil
}

func (ch *Channel) key(direction Direction, id json.RawMessage) (RequestKey, bool) {
	if direction != ClientToServer && direction != ServerToClient {
		return RequestKey{}, false
	}
	id = bytes.Trim(id, " \t\r\n")
	if len(id) == 0 || len(id) > maxIDBytes || !json.Valid(id) {
		return RequestKey{}, false
	}
	var normalized string
	switch {
	case id[0] == '"':
		var s string
		// Unmarshal replaces malformed Unicode with U+FFFD. Abstain on any
		// replacement rune rather than merge it with a distinct wire ID.
		if json.Unmarshal(id, &s) != nil || strings.ContainsRune(s, utf8.RuneError) {
			return RequestKey{}, false
		}
		raw, _ := json.Marshal(s)
		normalized = string(raw)
	case id[0] == '-' || (id[0] >= '0' && id[0] <= '9'):
		// Accept integer tokens only and never round through a float.
		if bytes.ContainsAny(id, ".eE") {
			return RequestKey{}, false
		}
		normalized = string(id)
		if normalized == "-0" {
			normalized = "0"
		}
	default:
		return RequestKey{}, false
	}
	return RequestKey{ch.sessionID, ch.generation, direction, normalized}, true
}

func matched(key RequestKey, toolCallID string, refs ...string) Decision {
	return Decision{Key: key, ToolCallID: toolCallID, Attribution: c.Compose(c.Hop{
		Coordinates: c.Coordinates{Invocation: c.InvocationMCP},
		From:        "tool/" + toolCallID,
		To:          key.node(),
		Grade:       c.Inferred,
		Origin:      c.Derived,
		Rule:        RequestRule,
		Refs:        refs,
	})}
}

func unresolved(key RequestKey, grade c.Grade, reason c.Diagnostic) Decision {
	return Decision{Key: key, Attribution: c.Attribution{AttributionSummary: c.AttributionSummary{
		Rule: c.AttributionRule, Grade: grade, Reasons: []c.Diagnostic{reason},
	}}}
}
