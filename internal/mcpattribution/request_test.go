package mcpattribution

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

func channel(t *testing.T, session, generation string, limit int) *Channel {
	t.Helper()
	ch, err := NewChannel(session, generation, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ch.Close)
	return ch
}

func requireMatch(t *testing.T, got Decision, call string, refs ...string) c.Hop {
	t.Helper()
	if a := got.Attribution; got.ToolCallID != call || a.Grade != c.Inferred || a.Rule != c.AttributionRule || len(a.Hops) != 1 {
		t.Fatalf("want inferred request association for %q, got %+v", call, got)
	}
	h := got.Attribution.Hops[0]
	if h.From != "tool/"+call || !strings.HasPrefix(h.To, "mcp_request/") || h.Invocation != c.InvocationMCP ||
		h.Location != "" || h.Mechanism != "" || h.Origin != c.Derived || h.Verification != "not_checked" || h.Rule != RequestRule || !slices.Equal(h.Refs, refs) {
		t.Fatalf("unexpected request hop: %+v", h)
	}
	return h
}

func requireUnresolved(t *testing.T, got Decision, grade c.Grade, why c.Diagnostic) {
	t.Helper()
	if a := got.Attribution; got.ToolCallID != "" || a.Grade != grade || len(a.Hops) != 0 || !slices.Equal(a.Reasons, []c.Diagnostic{why}) {
		t.Fatalf("want %s (%s) with no call, got %+v", grade, why, got)
	}
}

func TestSharedChannelMatchesOutOfOrderWithoutCoercingIDs(t *testing.T) {
	ch := channel(t, "session-a", "generation-a", 8)
	fixtures := []struct{ sent, echoed, wantID string }{
		{`1`, ` 1 `, `1`},
		{`"1"`, `"\u0031"`, `"1"`},
		{`9007199254740992`, `9007199254740992`, `9007199254740992`},
		{`9007199254740993`, `9007199254740993`, `9007199254740993`},
		{`-0`, `0`, `0`},
		{`""`, `""`, `""`},
	}
	keys := make([]RequestKey, len(fixtures))
	nodes := make([]string, len(fixtures))
	for i, f := range fixtures {
		call, ref := fmt.Sprintf("call-%d", i), fmt.Sprintf("request-%d", i)
		d := ch.ObserveRequest(ClientToServer, json.RawMessage(f.sent), call, ref)
		if want := (RequestKey{"session-a", "generation-a", ClientToServer, f.wantID}); d.Key != want {
			t.Fatalf("key = %+v, want %+v", d.Key, want)
		}
		keys[i], nodes[i] = d.Key, requireMatch(t, d, call, ref).To
	}
	for i := len(fixtures) - 1; i >= 0; i-- {
		call, req, resp := fmt.Sprintf("call-%d", i), fmt.Sprintf("request-%d", i), fmt.Sprintf("response-%d", i)
		d := ch.ObserveResponse(ServerToClient, json.RawMessage(fixtures[i].echoed), resp)
		if h := requireMatch(t, d, call, req, resp); d.Key != keys[i] || h.To != nodes[i] {
			t.Fatalf("response changed request identity: %+v", d)
		}
	}
}

func TestRequestIdentityIsolatedBySessionDirectionAndGeneration(t *testing.T) {
	base := channel(t, "session-a", "generation-a", 4)
	otherSession := channel(t, "session-b", "generation-a", 4)
	newGeneration := channel(t, "session-a", "generation-b", 4)
	id := json.RawMessage(`3`)
	nodes := map[string]bool{}
	fixtures := []struct {
		ch       *Channel
		request  Direction
		response Direction
		call     string
	}{
		{base, ClientToServer, ServerToClient, "call-base"},
		{base, ServerToClient, ClientToServer, "call-reverse"},
		{otherSession, ClientToServer, ServerToClient, "call-session"},
		{newGeneration, ClientToServer, ServerToClient, "call-generation"},
	}
	for _, f := range fixtures {
		requireMatch(t, f.ch.ObserveRequest(f.request, id, f.call, "request-"+f.call), f.call, "request-"+f.call)
	}
	for _, f := range slices.Backward(fixtures) {
		h := requireMatch(t, f.ch.ObserveResponse(f.response, id, "reply-"+f.call), f.call, "request-"+f.call, "reply-"+f.call)
		if nodes[h.To] {
			t.Fatalf("request node collided: %s", h.To)
		}
		nodes[h.To] = true
	}
}

func TestClosedGenerationCannotClaimLateResponse(t *testing.T) {
	old := channel(t, "session", "old", 2)
	current := channel(t, "session", "new", 2)
	id := json.RawMessage(`1`)
	old.ObserveRequest(ClientToServer, id, "old-call", "old-request")
	old.Close()
	current.ObserveRequest(ClientToServer, id, "current-call", "current-request")
	requireUnresolved(t, old.ObserveResponse(ServerToClient, id, "late"), c.Unknown, c.MissingIdentity)
	requireUnresolved(t, old.ObserveRequest(ClientToServer, id, "late-call", "late-request"), c.Unknown, c.MissingIdentity)
	requireMatch(t, current.ObserveResponse(ServerToClient, id, "current-reply"), "current-call", "current-request", "current-reply")
}

func TestDuplicateAndOrphanIDsNeverAcquireANewOwner(t *testing.T) {
	ch := channel(t, "session", "generation", 8)
	first, second, orphan := json.RawMessage(`"x"`), json.RawMessage(`2`), json.RawMessage(`3`)

	ch.ObserveRequest(ClientToServer, first, "call-a", "request-a")
	// Even a request with missing context conflicts with an existing wire ID.
	requireUnresolved(t, ch.ObserveRequest(ClientToServer, json.RawMessage(`"\u0078"`), "", "request-b"), c.Conflict, c.LifecycleConflict)
	requireUnresolved(t, ch.ObserveResponse(ServerToClient, first, "reply"), c.Conflict, c.LifecycleConflict)

	ch.ObserveRequest(ClientToServer, second, "call-c", "request-c")
	requireMatch(t, ch.ObserveResponse(ServerToClient, second, "reply-c"), "call-c", "request-c", "reply-c")
	requireUnresolved(t, ch.ObserveResponse(ServerToClient, second, "reply-replay"), c.Unknown, c.MissingIdentity)
	requireUnresolved(t, ch.ObserveRequest(ClientToServer, second, "call-d", "request-d"), c.Conflict, c.LifecycleConflict)
	requireUnresolved(t, ch.ObserveResponse(ServerToClient, second, "reply-late"), c.Conflict, c.LifecycleConflict)

	requireUnresolved(t, ch.ObserveResponse(ServerToClient, orphan, "reply-orphan"), c.Unknown, c.MissingIdentity)
	requireUnresolved(t, ch.ObserveRequest(ClientToServer, orphan, "call-e", "request-e"), c.Conflict, c.LifecycleConflict)
}

func TestMissingEvidenceAndWrongDirectionDoNotBorrowAnOwner(t *testing.T) {
	ch := channel(t, "session", "generation", 8)
	id := json.RawMessage(`1`)
	ch.ObserveRequest(ClientToServer, id, "call", "request")
	requireUnresolved(t, ch.ObserveResponse(ClientToServer, id, "wrong-direction"), c.Unknown, c.MissingIdentity)
	requireUnresolved(t, ch.ObserveResponse(ServerToClient, id, " "), c.Unknown, c.MissingIdentity)
	requireUnresolved(t, ch.ObserveResponse(ServerToClient, id, "late-ref"), c.Unknown, c.MissingIdentity)
	for _, f := range []struct{ id, call, ref string }{{`2`, "", "request"}, {`3`, "call", " "}} {
		id := json.RawMessage(f.id)
		requireUnresolved(t, ch.ObserveRequest(ClientToServer, id, f.call, f.ref), c.Unknown, c.MissingIdentity)
		requireUnresolved(t, ch.ObserveResponse(ServerToClient, id, "reply"), c.Unknown, c.MissingIdentity)
		requireUnresolved(t, ch.ObserveRequest(ClientToServer, id, "call", "retry"), c.Conflict, c.LifecycleConflict)
	}
}

func TestInvalidIDsDoNotConsumeBudget(t *testing.T) {
	ch := channel(t, "session", "generation", 1)
	for _, id := range []string{
		``, `null`, `true`, `{}`, `[]`, `1.5`, `1e0`, `01`, `1 2`, `"bad`, `"\ud800"`, "\"\xff\"", "\u00a01", strings.Repeat("9", maxIDBytes+1),
	} {
		requireUnresolved(t, ch.ObserveRequest(ClientToServer, json.RawMessage(id), "call", "request"), c.Unknown, c.MissingIdentity)
		requireUnresolved(t, ch.ObserveResponse(ServerToClient, json.RawMessage(id), "reply"), c.Unknown, c.MissingIdentity)
	}
	id := json.RawMessage(`1`)
	requireUnresolved(t, ch.ObserveRequest("invalid", id, "call", "request"), c.Unknown, c.MissingIdentity)
	requireUnresolved(t, ch.ObserveResponse("invalid", id, "reply"), c.Unknown, c.MissingIdentity)
	requireMatch(t, ch.ObserveRequest(ClientToServer, id, "call", "request"), "call", "request")
}

func TestBudgetNeverEvictsPendingOrCompletedIDs(t *testing.T) {
	ch := channel(t, "session", "generation", 1)
	a, b := json.RawMessage(`1`), json.RawMessage(`2`)
	ch.ObserveRequest(ClientToServer, a, "call-a", "request-a")
	requireUnresolved(t, ch.ObserveRequest(ClientToServer, b, "call-b", "request-b"), c.Unknown, c.BudgetExhausted)
	requireUnresolved(t, ch.ObserveResponse(ServerToClient, b, "reply-b"), c.Unknown, c.BudgetExhausted)
	requireMatch(t, ch.ObserveResponse(ServerToClient, a, "reply-a"), "call-a", "request-a", "reply-a")
	requireUnresolved(t, ch.ObserveRequest(ClientToServer, b, "call-b", "retry-b"), c.Unknown, c.BudgetExhausted)
	requireUnresolved(t, ch.ObserveRequest(ClientToServer, a, "call-c", "retry-a"), c.Conflict, c.LifecycleConflict)
}

func TestConcurrentBidirectionalReuse(t *testing.T) {
	const calls = 32
	ch := channel(t, "session", "generation", 2*calls)
	var registered, wg sync.WaitGroup
	registered.Add(2 * calls)
	replyGate := make(chan struct{})
	for i := range calls {
		for _, d := range []Direction{ClientToServer, ServerToClient} {
			wg.Go(func() {
				id := json.RawMessage(fmt.Sprint(i))
				call := fmt.Sprintf("call-%s-%d", d, i)
				req, reply := "req-"+call, "reply-"+call
				result := ch.ObserveRequest(d, id, call, req)
				registered.Done()
				<-replyGate
				opposite := ClientToServer
				if d == ClientToServer {
					opposite = ServerToClient
				}
				match := ch.ObserveResponse(opposite, id, reply)
				if result.Key != match.Key || match.ToolCallID != call || match.Attribution.Grade != c.Inferred ||
					len(match.Attribution.Hops) != 1 || !slices.Equal(match.Attribution.Hops[0].Refs, []string{req, reply}) {
					t.Errorf("concurrent call %s: request %+v, response %+v", call, result, match)
				}
			})
		}
	}
	registered.Wait()
	close(replyGate)
	wg.Wait()
}

func TestChannelRequiresCompleteScope(t *testing.T) {
	for _, f := range []struct {
		session, generation string
		limit               int
	}{
		{"", "generation", 1}, {"session", " ", 1}, {"session", "generation", 0}, {"\xff", "generation", 1},
	} {
		if ch, err := NewChannel(f.session, f.generation, f.limit); ch != nil || err == nil {
			t.Fatalf("accepted invalid channel scope: %+v", f)
		}
	}
}
