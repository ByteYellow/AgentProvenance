package provenance

import (
	"database/sql"
	"strings"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

// checkedRuntimeHandoffEdges re-verifies every runtime_t2_handoff agent_syscall
// edge against the active database so selective exports that drop or tamper
// with the receipt automatically strip the unverified edge from the graph lens.
func checkedRuntimeHandoffEdges(db *sql.DB, run string, edges []GraphLensEdge) []GraphLensEdge {
	out := edges[:0]
	for _, e := range edges {
		if e.EdgeType == "agent_syscall" && strings.HasPrefix(e.ID, c.RuntimeHandoffEdgePrefix) {
			evID := strings.TrimPrefix(e.ToID, "runtime_event/")
			if e.ToID != "runtime_event/"+evID || e.SourceEventID == "" {
				continue
			}
			a := c.VerifyRuntimeHandoff(db, run, evID, e.FromID, e.SourceEventID)
			if a.Grade != c.Bound && a.Grade != c.Inferred {
				continue
			}
			e.Derived, e.DerivationRule = true, c.RuntimeHandoffMethod
			e.EvidenceRefs = []string{e.FromID, e.ToID, "runtime_event/" + e.SourceEventID}
			e.Data = map[string]any{"grade": a.Grade}
		}
		out = append(out, e)
	}
	return out
}
