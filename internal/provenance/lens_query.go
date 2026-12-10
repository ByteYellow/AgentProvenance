package provenance

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"strings"

	"github.com/byteyellow/agentprovenance/internal/browserlink"
	"github.com/byteyellow/agentprovenance/internal/i18n"
)

func BuildGraphLens(db *sql.DB, opts GraphLensOptions) (GraphLensManifest, error) {
	return buildGraphLensWithBrowserCustody(db, opts, nil)
}

func buildGraphLensWithBrowserCustody(db *sql.DB, opts GraphLensOptions, custody []browserlink.RuntimeCustody) (GraphLensManifest, error) {
	opts.RunID = strings.TrimSpace(opts.RunID)
	if opts.RunID == "" {
		return GraphLensManifest{}, fmt.Errorf("--run is required")
	}
	if opts.Limit <= 0 {
		// 350 keeps the graph light enough to lay out + render fast on a lens
		// switch while still fitting all the prioritized semantic edges (product
		// lineage + policy/risk/response); the runtime_event/process skeleton is
		// what gets trimmed, and it is the least informative part.
		opts.Limit = 350
	}
	nodes, events, err := graphLensNodes(db, opts.RunID)
	if err != nil {
		return GraphLensManifest{}, err
	}
	edges, err := graphLensEdges(db, opts.RunID)
	if err != nil {
		return GraphLensManifest{}, err
	}
	nodes, events, edges = sessionLensData(opts.SessionScope, nodes, events, edges)
	edges, err = addBrowserLens(db, opts.RunID, opts.SessionScope, nodes, events, edges, custody)
	if err != nil {
		return GraphLensManifest{}, err
	}
	if opts.SessionScope != nil && opts.Focus != "" {
		if _, ok := nodes[opts.Focus]; !ok {
			// Aggregation creates display nodes outside the canonical subset. They
			// remain valid focus targets in the selected session's current view.
			unfocused := opts
			unfocused.Focus = ""
			visible := false
			for _, n := range buildGraphLensFromData(unfocused, maps.Clone(nodes), events, edges).Nodes {
				if n.ID == opts.Focus {
					visible = true
					break
				}
			}
			if !visible {
				return GraphLensManifest{}, ErrSessionFocus
			}
		}
	}
	return buildGraphLensFromData(opts, nodes, events, edges), nil
}

// buildGraphLensFromData also renders immutable demo snapshots at export time.
func buildGraphLensFromData(opts GraphLensOptions, nodes map[string]GraphLensNode, events map[string]lensEvent, edges []GraphLensEdge) GraphLensManifest {
	opts.Lens, opts.Detail = normalizeGraphLens(opts.Lens), normalizeGraphLensDetail(opts.Detail)
	set := lensEdgeSet{all: edges}
	if usesFlowEdges(opts.Lens) {
		set = withFlowEdges(edges, events, opts.Detail)
	}
	return renderGraphLens(opts, nodes, events, set, nil, nil)
}

// Replay provides the already filtered canonical edges, including a non-nil
// priority vector for an empty view. Summaries have their own display edges.
func renderGraphLens(opts GraphLensOptions, nodes map[string]GraphLensNode, events map[string]lensEvent, set lensEdgeSet, focus []GraphLensEdge, priorities []int) GraphLensManifest {
	lens, detail := opts.Lens, opts.Detail
	filteredEdges, summarized := summaryLensEdges(opts.RunID, lens, opts.Focus, detail, nodes, events, set)
	if summarized {
		priorities = nil
	} else if priorities != nil {
		filteredEdges = focus
	} else {
		filteredEdges = filterGraphLensEdges(lens, opts.Focus, detail, nodes, events, set.all)
	}
	manifest := GraphLensManifest{
		SchemaVersion:   graphLensSchemaVersion,
		RunID:           opts.RunID,
		Lens:            lens,
		AvailableLenses: append([]string{}, availableGraphLenses...),
		Query: GraphLensQuery{
			SessionScope:  opts.SessionScope.query(),
			Focus:         opts.Focus,
			Overlays:      cleanOverlays(opts.Overlays),
			Limit:         opts.Limit,
			Detail:        detail,
			RawEventCount: len(events),
			LensRules:     graphLensRules(lens),
			LayoutHint:    graphLensLayout(lens),
		},
	}
	// Prioritize edges so that when the budget truncates the runtime_event/
	// runtime_process BULK, edges incident to semantically important nodes
	// (policy_decision / response_action / risk_signal / file / artifact /
	// tool_call / snapshot / attempt / rollout / process) survive. Without this
	// the bulk ate the whole edge budget and those nodes were returned but
	// ORPHANED -- appearing as disconnected, mis-positioned floaters.
	if priorities == nil {
		priorities = make([]int, len(filteredEdges))
		for i, e := range filteredEdges {
			priorities[i] = lensEdgePriority(e, nodes)
		}
	}
	manifest.Edges, manifest.DerivedEdges, manifest.Query.Truncated = splitAndLimitLensEdges(filteredEdges, priorities, opts.Limit)
	// Build the visible node set from the RETURNED edges only, so no node is ever
	// retained only because its edge fell outside the budget. (`used` was once built from every
	// pre-truncation edge, so a node whose only edge fell past the cut still
	// appeared -- floating.) Standalone records relevant to the selected lens
	// are added separately, without inventing relationships for them.
	used := map[string]bool{}
	for _, edge := range append(append([]GraphLensEdge{}, manifest.Edges...), manifest.DerivedEdges...) {
		if edge.EdgeType == "possible_sensitive_data_flow_summary" && edge.ToID != "" {
			nodes[edge.ToID] = egressGroupNode(edge)
		}
		used[edge.FromID] = true
		used[edge.ToID] = true
		// NOTE: the edge's SourceEventID is intentionally NOT added as a node --
		// it is reachable via the edge's source_event_id for drill-down, and
		// adding it as a bare node (with no edge of its own returned) reintroduces
		// a floating runtime_event. Only actual edge endpoints become nodes.
	}
	if opts.Focus != "" {
		used[opts.Focus] = true
	}
	if opts.SessionScope != nil && lens == "default" && detail != "summary" && opts.Focus == "" {
		for _, id := range opts.SessionScope.ToolIDs {
			used[id] = true
		}
	}
	if opts.Focus == "" && (lens == "intent" || lens == "file-artifact" && detail != "summary") {
		// A saved call can have no intent verdict or agent edge. An artifact can
		// likewise have no known producer. Both must remain inspectable.
		for _, n := range lensNodesInOrder(nodes) {
			matches := lens == "intent" && n.Kind == "tool_call" ||
				lens == "file-artifact" && detail != "summary" && (n.Kind == "artifact" || n.Kind == "file")
			if !matches || used[n.ID] {
				continue
			}
			if len(used) >= opts.Limit {
				manifest.Query.Truncated = true
				break
			}
			used[n.ID] = true
		}
	}
	manifest.Nodes = sortedLensNodes(nodes, used)
	manifest.Query.NodeCount = len(manifest.Nodes)
	manifest.Query.EdgeCount = len(manifest.Edges) + len(manifest.DerivedEdges)
	manifest.Query.Derived = len(manifest.DerivedEdges)
	manifest.Query.OmittedNodes = maxInt(0, len(nodes)-manifest.Query.NodeCount)
	manifest.Query.OmittedEdges = maxInt(0, len(set.all)-manifest.Query.EdgeCount)
	manifest.Overlays = buildGraphLensOverlays(nodes, manifest.Nodes, manifest.Query.Overlays)
	manifest.Summary = []string{
		fmt.Sprintf("lens=%s layout=%s", manifest.Lens, manifest.Query.LayoutHint),
		fmt.Sprintf("detail=%s raw_events=%d nodes=%d edges=%d derived_edges=%d omitted_nodes=%d omitted_edges=%d",
			manifest.Query.Detail, manifest.Query.RawEventCount, manifest.Query.NodeCount, len(manifest.Edges), len(manifest.DerivedEdges),
			manifest.Query.OmittedNodes, manifest.Query.OmittedEdges),
	}
	return manifest
}

func GraphLensJSON(db *sql.DB, opts GraphLensOptions, out io.Writer) error {
	manifest, err := BuildGraphLens(db, opts)
	if err != nil {
		return err
	}
	return PrintGraphLensManifestJSON(out, manifest)
}

func PrintGraphLensManifestJSON(out io.Writer, manifest GraphLensManifest) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(manifest)
}

func GraphLens(db *sql.DB, opts GraphLensOptions, out io.Writer, languages ...i18n.Locale) error {
	manifest, err := BuildGraphLens(db, opts)
	if err != nil {
		return err
	}
	return PrintGraphLensManifest(out, manifest, languages...)
}

func PrintGraphLensManifest(out io.Writer, manifest GraphLensManifest, languages ...i18n.Locale) error {
	lang := presentationLocale(languages)
	fmt.Fprintf(out, i18n.T(lang, "graph_lens run=%s lens=%s schema=%s nodes=%d edges=%d derived=%d layout=%s truncated=%t\n"),
		manifest.RunID, manifest.Lens, manifest.SchemaVersion, manifest.Query.NodeCount,
		len(manifest.Edges), len(manifest.DerivedEdges), manifest.Query.LayoutHint, manifest.Query.Truncated)
	for _, line := range graphLensDisplaySummary(manifest, lang) {
		fmt.Fprintf(out, i18n.T(lang, "  summary=%s\n"), line)
	}
	for _, edge := range manifest.DerivedEdges {
		confidence := i18n.T(lang, "unknown")
		if edge.Confidence != nil {
			confidence = fmt.Sprintf("%.2f", *edge.Confidence)
		}
		fmt.Fprintf(out, i18n.T(lang, "  derived_edge=%s %s -> %s confidence=%s rule=%s evidence=%s\n"),
			edge.EdgeType, edge.FromID, edge.ToID, confidence, edge.DerivationRule, strings.Join(edge.EvidenceRefs, ","))
	}
	for _, edge := range manifest.Edges {
		fmt.Fprintf(out, i18n.T(lang, "  edge=%s %s -> %s source_event=%s\n"), edge.EdgeType, edge.FromID, edge.ToID, edge.SourceEventID)
	}
	return nil
}

func normalizeGraphLens(lens string) string {
	lens = strings.ToLower(strings.TrimSpace(lens))
	if lens == "" {
		return "default"
	}
	for _, allowed := range availableGraphLenses {
		if lens == allowed {
			return lens
		}
	}
	return "default"
}

func normalizeGraphLensDetail(detail string) string {
	switch strings.ToLower(strings.TrimSpace(detail)) {
	case "raw", "expanded":
		return strings.ToLower(strings.TrimSpace(detail))
	default:
		return "summary"
	}
}
