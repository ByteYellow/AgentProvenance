package correlation

import (
	"slices"
	"testing"
)

func TestComposedAttributionRetainsWeakestLink(t *testing.T) {
	checked := func(from, to string, origin Origin) Hop {
		return Hop{From: from, To: to, Rule: "test/v1", Origin: origin, Grade: Verified, Verification: "checked", Refs: []string{from}}
	}
	remote := checked("tool", "worker", Executor)
	remote.Coordinates = Coordinates{Mechanism: "resident", Invocation: "mcp", Location: "controlled_remote"}
	local := checked("worker", "event", Independent)
	local.Coordinates = Coordinates{Mechanism: "subprocess", Invocation: "direct", Location: "local"}
	for _, tc := range []struct {
		origin Origin
		want   Grade
	}{{Executor, Bound}, {Provider, Inferred}, {Agent, Inferred}, {Harness, Inferred}, {Derived, Inferred}, {Independent, Verified}, {"future", Unknown}} {
		remote.Origin = tc.origin
		a := Compose(remote, local)
		if a.Grade != tc.want || a.Hops[0].Coordinates != remote.Coordinates || a.Hops[1].Grade != Verified || a.Hops[0].Origin != tc.origin {
			t.Fatalf("wrong grade: %+v", a)
		}
	}
	remote.Verification = "not_checked"
	remote.Origin = Independent
	if Compose(remote).Grade != Inferred {
		t.Fatal("unverified witness promoted")
	}
	remote.Grade = Ambiguous
	remote.Reasons = []Diagnostic{MultipleCandidates}
	local.Refs = nil
	if a := Compose(remote, local); a.Grade != Unknown || !slices.Equal(a.Reasons, []Diagnostic{MultipleCandidates, MissingIdentity}) {
		t.Fatalf("lost reasons: %+v", a)
	}
	local.From = "other"
	if a := Compose(remote, local); a.Grade != Conflict || !slices.Contains(a.Reasons, LifecycleConflict) || a.Hops[0].Grade != Ambiguous {
		t.Fatalf("lost conflict: %+v", a)
	}
	if Compose().Grade != Unknown {
		t.Fatal("empty path promoted")
	}
	local.From = "worker"
	local.Verification = "failed"
	if Compose(remote, local).Grade != Conflict {
		t.Fatal("failed verification erased")
	}
}
