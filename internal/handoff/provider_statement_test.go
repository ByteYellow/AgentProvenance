package handoff

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/byteyellow/agentprovenance/internal/attest"
)

func TestProviderStatementPinnedScopeAndReplay(t *testing.T) {
	f := testDelivery(t)
	ref := anchorDelivery(t, f)
	r := f.receiver
	id := IdentityOf(f.report.Attempt)
	claim := ProviderStatus{id, r.ID, "completed"}
	makeEnvelope := func(key ed25519.PrivateKey, edit func(*attest.Statement)) []byte {
		t.Helper()
		s := attest.NewStatement("provider-request/"+id.AttemptID, id.RequestHash, claim)
		s.PredicateType = ProviderPredicate
		if edit != nil {
			edit(&s)
		}
		env, err := attest.Sign(s, key, attest.KeyID(key.Public().(ed25519.PublicKey)))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	save := func(pub ed25519.PublicKey, raw []byte) (*ProviderReport, error) {
		return RecordProviderStatement(context.Background(), r.DB, r.Paths, id.Source.RunID, ref, pub, raw)
	}
	key := f.sender.SignKey
	raw := makeEnvelope(key, nil)
	t.Run("status changed after signing", func(t *testing.T) {
		var env attest.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		body, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil {
			t.Fatal(err)
		}
		env.Payload = base64.StdEncoding.EncodeToString(bytes.Replace(body, []byte(`"status":"completed"`), []byte(`"status":"failed"`), 1))
		changed, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := save(r.TargetKey, changed); !errors.Is(err, ErrForbidden) {
			t.Fatalf("changed signed payload: %v", err)
		}
	})
	for _, tc := range []struct {
		name   string
		change func(*ProviderStatus)
	}{
		{"generation", func(p *ProviderStatus) { p.Identity.Target.Generation += "2" }},
		{"session", func(p *ProviderStatus) { p.Identity.Source.SessionID += "2" }},
		{"call", func(p *ProviderStatus) { p.Identity.Source.ToolCallID += "2" }},
		{"attempt", func(p *ProviderStatus) { p.Identity.AttemptID += "2" }},
		{"audience", func(p *ProviderStatus) { p.ReceiverID += "2" }},
		{"status", func(p *ProviderStatus) { p.Status = "file_open" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := makeEnvelope(key, func(s *attest.Statement) { p := claim; tc.change(&p); s.Predicate = p })
			if _, err := save(r.TargetKey, other); !errors.Is(err, ErrConflict) {
				t.Fatalf("accepted different scope: %v", err)
			}
		})
	}
	otherPub, otherKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pub  ed25519.PublicKey
		raw  []byte
	}{
		{"unsigned", r.TargetKey, []byte("{}")},
		{"substituted signer", r.TargetKey, makeEnvelope(otherKey, nil)},
		{"self supplied key", otherPub, makeEnvelope(otherKey, nil)},
		{"delivery predicate", r.TargetKey, makeEnvelope(key, func(s *attest.Statement) { s.PredicateType = deliveryPredicate })},
		{"wrong subject", r.TargetKey, makeEnvelope(key, func(s *attest.Statement) { s.Subject[0].Name = "other" })},
		{"wrong digest", r.TargetKey, makeEnvelope(key, func(s *attest.Statement) { s.Subject[0].Digest["sha256"] = attest.DigestSHA256(nil) })},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := save(tc.pub, tc.raw); err == nil {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
	got, err := save(r.TargetKey, raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := save(r.TargetKey, raw)
	if err != nil || again.StatementRef != got.StatementRef {
		t.Fatalf("replay: %+v %v", again, err)
	}
	if _, err := save(r.TargetKey, makeEnvelope(key, func(s *attest.Statement) { p := claim; p.Status = "failed"; s.Predicate = p })); !errors.Is(err, ErrConflict) {
		t.Fatalf("competing status: %v", err)
	}
	l := oneExecutionLink(t, r.DB, id.Source.RunID, "outgoing")
	if l.Provider == nil || l.Provider.StatementRef != got.StatementRef || l.Manifest != nil || l.Receipt != nil || l.Attribution.Grade != "unknown" {
		t.Fatalf("status manufactured a delivery: %+v", l)
	}
}
