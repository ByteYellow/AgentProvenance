package provenance

import (
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"testing"
)

func TestFrozenReplayGraphScopesBeforeDerivation(t *testing.T) {
	db := newLensTestDB(t)
	insertLensFixture(t, db, "2026-09-28T00:00:00Z")
	base, err := NewFrozenReplayGraph(db, "run-lens", nil)
	if err != nil {
		t.Fatal(err)
	}
	read := &GraphSessionScope{SessionID: "read", EventIDs: []string{"evt-secret"}}
	send := &GraphSessionScope{SessionID: "send", EventIDs: []string{"evt-egress"}}
	for _, scope := range []*GraphSessionScope{nil, read, send, read, nil} {
		replay, err := base.Build(scope)
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := BuildSessionReplayLenses(db, "run-lens", scope)
		if err != nil || !reflect.DeepEqual(replay, fresh) {
			t.Fatalf("reuse changed scope %+v: %v", scope, err)
		}
		if scope != nil {
			_, gotRead := replay.Nodes["runtime_event/evt-secret"]
			_, gotSend := replay.Nodes["runtime_event/evt-egress"]
			if gotRead != (scope == read) || gotSend != (scope == send) || len(replay.Views["data-flow-taint/raw"].Manifest.DerivedEdges) != 0 {
				t.Fatalf("scope leaked: %+v", scope)
			}
		}
		// The caller's projection may replace or remove nodes.
		delete(replay.Nodes, "runtime_event/evt-secret")
	}
}

func TestReplayDisplayPrefixKeepsCanonicalOrder(t *testing.T) {
	edges := make([]GraphLensEdge, 777)
	priorities := make([]int, len(edges))
	for i := range edges {
		edges[i] = GraphLensEdge{ID: string(rune(128 + i)), EdgeType: "runtime_process_event", Derived: i%11 == 0}
		if i%7 == 0 {
			edges[i].EdgeType = "runtime_event_file"
		}
		priorities[i] = lensEdgePriority(edges[i], nil)
	}
	original := slices.Clone(edges)
	ordered := slices.Clone(edges)
	sort.SliceStable(ordered, func(i, j int) bool { return lensEdgePriority(ordered[i], nil) < lensEdgePriority(ordered[j], nil) })
	for _, limit := range []int{0, 1, 500, len(edges), len(edges) + 1} {
		want := ordered
		if limit > 0 && limit < len(want) {
			want = want[:limit]
		}
		canonical, derived, truncated := splitAndLimitLensEdges(edges, priorities, limit)
		if truncated != (len(want) != len(edges)) || !reflect.DeepEqual(original, edges) {
			t.Fatal("unexpected truncation or input mutation")
		}
		for _, e := range want {
			list := &canonical
			if e.Derived {
				list = &derived
			}
			if len(*list) == 0 || !reflect.DeepEqual((*list)[0], e) {
				t.Fatalf("changed stable prefix at limit %d", limit)
			}
			*list = (*list)[1:]
		}
		if len(canonical)+len(derived) != 0 {
			t.Fatal("extra edges")
		}
	}
}

func TestReplayLensesPreserveCanonicalViews(t *testing.T) {
	db := newLensTestDB(t)
	insertLensFixture(t, db, "2026-09-28T00:00:00Z")
	replay, err := BuildReplayLenses(db, "run-lens")
	if err != nil {
		t.Fatal(err)
	}
	for key, view := range replay.Views {
		live, err := BuildGraphLens(db, GraphLensOptions{RunID: "run-lens", Lens: view.Manifest.Lens, Detail: view.Manifest.Query.Detail, Limit: 500, Overlays: []string{"risk", "trust"}})
		if err != nil {
			t.Fatal(err)
		}
		a, _ := json.Marshal(view.Manifest)
		b, _ := json.Marshal(live)
		if string(a) != string(b) {
			t.Errorf("%s changed canonical graph", key)
		}
		if len(view.FocusEdges) != len(view.Priorities) {
			t.Fatalf("%s missing priorities", key)
		}
	}
	// An overview group is synthesized only for the summary; focusing the same
	// identifier must keep the live reader's unknown-node semantics.
	if replay.Nodes["overview/files"].Kind != "overview_group" || replay.FocusNodes["overview/files"].Kind != "unknown" {
		t.Fatal("summary nodes leaked into focused evidence")
	}
}
