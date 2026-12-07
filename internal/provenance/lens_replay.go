package provenance

import (
	"database/sql"
	"maps"
	"sort"

	"github.com/byteyellow/agentprovenance/internal/browserlink"
)

// ReplayLensView contains server-computed relations, never browser inference.
// FocusEdges retain canonical order; priorities preserve the live edge budget.
type ReplayLensView struct {
	Manifest   GraphLensManifest        `json:"manifest"`
	FocusEdges []GraphLensEdge          `json:"focus_edges"`
	Priorities []int                    `json:"priorities"`
	ExtraNodes map[string]GraphLensNode `json:"extra_nodes,omitempty"`
	AddedNodes []string                 `json:"added_nodes,omitempty"`
	TotalNodes int                      `json:"total_nodes"`
	TotalEdges int                      `json:"total_edges"`
}
type ReplayLenses struct {
	Nodes      map[string]GraphLensNode  `json:"nodes"`
	Present    []string                  `json:"present"`
	FocusNodes map[string]GraphLensNode  `json:"focus_nodes"`
	Views      map[string]ReplayLensView `json:"views"`
}

// BuildReplayLenses prepares immutable, run-scoped views for a static demo.
// Browsers only select stored edges and apply the same display limits as the UI.
func BuildReplayLenses(db *sql.DB, run string) (ReplayLenses, error) {
	return BuildSessionReplayLenses(db, run, nil)
}

func BuildSessionReplayLenses(db *sql.DB, run string, scope *GraphSessionScope) (ReplayLenses, error) {
	return BuildSessionReplayLensesWithBrowserCustody(db, run, scope, nil)
}

// BuildSessionReplayLensesWithBrowserCustody uses the same externally authorized
// mappings and rules as the online query; replay JSON cannot authorize itself.
func BuildSessionReplayLensesWithBrowserCustody(db *sql.DB, run string, scope *GraphSessionScope, custody []browserlink.RuntimeCustody) (ReplayLenses, error) {
	base, err := NewFrozenReplayGraph(db, run, custody)
	if err != nil {
		return ReplayLenses{}, err
	}
	return base.Build(scope)
}

// FrozenReplayGraph belongs to one immutable export and its authorization.
// Apply session boundaries before deriving any relationships or summaries.
type FrozenReplayGraph struct {
	db      *sql.DB
	run     string
	custody []browserlink.RuntimeCustody
	nodes   map[string]GraphLensNode
	events  map[string]lensEvent
	edges   []GraphLensEdge
}

func NewFrozenReplayGraph(db *sql.DB, run string, custody []browserlink.RuntimeCustody) (*FrozenReplayGraph, error) {
	nodes, events, err := graphLensNodes(db, run)
	if err != nil {
		return nil, err
	}
	edges, err := graphLensEdges(db, run)
	if err != nil {
		return nil, err
	}
	return &FrozenReplayGraph{db: db, run: run, custody: custody, nodes: nodes, events: events, edges: edges[:len(edges):len(edges)]}, nil
}

func (base *FrozenReplayGraph) Build(scope *GraphSessionScope) (ReplayLenses, error) {
	nodes, events, edges := sessionLensData(scope, base.nodes, base.events, base.edges)
	if scope == nil {
		nodes = maps.Clone(nodes)
	}
	edges, err := addBrowserLens(base.db, base.run, scope, nodes, events, edges, base.custody)
	if err != nil {
		return ReplayLenses{}, err
	}
	result := ReplayLenses{Nodes: maps.Clone(nodes), FocusNodes: maps.Clone(nodes), Views: map[string]ReplayLensView{}}
	for id := range nodes {
		result.Present = append(result.Present, id)
	}
	sort.Strings(result.Present)
	// Three lenses consume the same flow derivation. Raw and expanded use
	// individual observations; only summary aggregates them.
	summary, individual := withFlowEdges(edges, events, "summary"), withFlowEdges(edges, events, "raw")
	for _, lens := range availableGraphLenses {
		for _, detail := range []string{"summary", "expanded", "raw"} {
			working := maps.Clone(nodes)
			set := lensEdgeSet{all: edges}
			if usesFlowEdges(lens) {
				set = individual
				if detail == "summary" {
					set = summary
				}
			}
			focus := filterGraphLensEdges(lens, "", detail, working, events, set.all)
			priorities := make([]int, len(focus))
			extra := map[string]GraphLensNode{}
			var added []string
			for i, e := range focus {
				priorities[i] = lensEdgePriority(e, working)
				if e.EdgeType == "possible_sensitive_data_flow_summary" {
					extra[e.ToID] = egressGroupNode(e)
					if _, ok := nodes[e.ToID]; !ok {
						added = append(added, e.ToID)
					}
					result.Nodes[e.ToID] = extra[e.ToID]
				}
			}
			opts := GraphLensOptions{RunID: base.run, Lens: lens, Detail: detail, Limit: 500, Overlays: []string{"risk", "trust"}, SessionScope: scope}
			manifest := renderGraphLens(opts, working, events, set, focus, priorities)
			for _, n := range manifest.Nodes {
				result.Nodes[n.ID] = n
			}
			for _, e := range focus {
				for _, id := range []string{e.FromID, e.ToID} {
					if _, ok := result.Nodes[id]; !ok {
						result.Nodes[id] = inferLensNode(id)
					}
				}
			}
			result.Views[lens+"/"+detail] = ReplayLensView{Manifest: manifest, FocusEdges: focus, Priorities: priorities, ExtraNodes: extra, AddedNodes: added, TotalNodes: len(nodes), TotalEdges: len(set.all)}
		}
	}
	for id := range result.Nodes {
		if _, ok := result.FocusNodes[id]; !ok {
			result.FocusNodes[id] = inferLensNode(id)
		}
	}
	return result, nil
}
