package correlation

import (
	"slices"
	"testing"
	"time"
)

func TestResolveResidentOperation(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	reqA := ResidentRequest{
		ToolCallID: "call_a",
		RequestID:  "msg_a",
		ExecutorID: "boot:2000:100",
		Start:      base,
		End:        base.Add(5 * time.Second),
		HandoffRef: "handoff_a",
		Origin:     Executor,
		Invocation: InvocationIPC,
		Location:   LocationLocal,
	}
	reqB := ResidentRequest{
		ToolCallID: "call_b",
		RequestID:  "msg_b",
		ExecutorID: "boot:2000:100",
		Start:      base.Add(1 * time.Second),
		End:        base.Add(6 * time.Second),
		HandoffRef: "handoff_b",
		Origin:     Executor,
		Invocation: InvocationIPC,
		Location:   LocationLocal,
	}

	t.Run("explicit handoff disambiguates concurrent requests as Bound", func(t *testing.T) {
		dec := ResolveResidentOperation(ResidentOperation{
			EventID:    "evt_1",
			ExecutorID: "boot:2000:100",
			At:         base.Add(2 * time.Second),
			HandoffRef: "handoff_b",
		}, []ResidentRequest{reqA, reqB})
		if dec.ToolCallID != "call_b" || dec.RequestID != "msg_b" {
			t.Fatalf("got call=%q req=%q, want call_b/msg_b", dec.ToolCallID, dec.RequestID)
		}
		if dec.Attribution.Grade != Bound {
			t.Fatalf("grade=%q, want %q", dec.Attribution.Grade, Bound)
		}
		if len(dec.Attribution.Hops) != 2 || dec.Attribution.Hops[0].Mechanism != MechanismResident {
			t.Fatalf("unexpected hops: %+v", dec.Attribution.Hops)
		}
	})

	t.Run("concurrent overlap without handoff abstains as Ambiguous with SharedWorker", func(t *testing.T) {
		dec := ResolveResidentOperation(ResidentOperation{
			EventID:    "evt_2",
			ExecutorID: "boot:2000:100",
			At:         base.Add(2 * time.Second),
		}, []ResidentRequest{reqA, reqB})
		if dec.ToolCallID != "" {
			t.Fatalf("expected abstention, got call=%q", dec.ToolCallID)
		}
		if dec.Attribution.Grade != Ambiguous {
			t.Fatalf("grade=%q, want %q", dec.Attribution.Grade, Ambiguous)
		}
		if !slices.Equal(dec.Candidates, []string{"call_a", "call_b"}) {
			t.Fatalf("candidates=%v, want [call_a call_b]", dec.Candidates)
		}
		for _, want := range []Diagnostic{MultipleCandidates, SharedWorker, MissingIdentity} {
			if !slices.Contains(dec.Attribution.Reasons, want) {
				t.Fatalf("missing reason %q in %v", want, dec.Attribution.Reasons)
			}
		}
	})

	t.Run("serial non-overlapping window resolves as Inferred", func(t *testing.T) {
		dec := ResolveResidentOperation(ResidentOperation{
			EventID:    "evt_3",
			ExecutorID: "boot:2000:100",
			At:         base.Add(500 * time.Millisecond),
		}, []ResidentRequest{reqA, reqB})
		if dec.ToolCallID != "call_a" {
			t.Fatalf("got call=%q, want call_a", dec.ToolCallID)
		}
		if dec.Attribution.Grade != Inferred {
			t.Fatalf("grade=%q, want %q", dec.Attribution.Grade, Inferred)
		}
	})

	t.Run("mismatched explicit handoff yields Conflict without window fallback", func(t *testing.T) {
		dec := ResolveResidentOperation(ResidentOperation{
			EventID:    "evt_4",
			ExecutorID: "boot:2000:100",
			At:         base.Add(500 * time.Millisecond),
			HandoffRef: "handoff_unknown",
		}, []ResidentRequest{reqA})
		if dec.ToolCallID != "" || dec.Attribution.Grade != Conflict {
			t.Fatalf("expected Conflict abstention, got call=%q grade=%q", dec.ToolCallID, dec.Attribution.Grade)
		}
		if !slices.Contains(dec.Attribution.Reasons, MissingDispatch) {
			t.Fatalf("expected MissingDispatch in %v", dec.Attribution.Reasons)
		}
	})

	t.Run("outside window yields Unknown", func(t *testing.T) {
		dec := ResolveResidentOperation(ResidentOperation{
			EventID:    "evt_5",
			ExecutorID: "boot:2000:100",
			At:         base.Add(10 * time.Second),
		}, []ResidentRequest{reqA, reqB})
		if dec.ToolCallID != "" || dec.Attribution.Grade != Unknown {
			t.Fatalf("expected Unknown, got call=%q grade=%q", dec.ToolCallID, dec.Attribution.Grade)
		}
	})
}

func TestExplainInProcessFile(t *testing.T) {
	a := ExplainInProcessFile("call_read", "boot:1000:50", "evt_open", "decl_1")
	if a.Grade != Inferred {
		t.Fatalf("grade=%q, want %q", a.Grade, Inferred)
	}
	if len(a.Hops) != 2 || a.Hops[0].Mechanism != MechanismInProcess || a.Hops[0].Origin != Harness || a.Hops[1].Origin != Independent {
		t.Fatalf("unexpected hops: %+v", a.Hops)
	}
}
