package provenance

import (
	"database/sql"
	"strings"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

func checkedUVEdges(db *sql.DB, run string, edges []GraphLensEdge) []GraphLensEdge {
	out := edges[:0]
	for _, e := range edges {
		id := strings.TrimPrefix(e.ToID, "runtime_event/")
		if e.EdgeType == c.UVEdge {
			a := c.UVAttribution(db, run, id, c.UVOpen)
			if e.ID != "edge-"+id || e.ToID != "runtime_event/"+id || a.Grade != c.Bound || len(a.Hops) != 2 ||
				a.Hops[0].From != "tool/"+e.FromID || len(a.Hops[0].Refs) != 2 || a.Hops[0].Refs[1] != e.SourceEventID {
				continue
			}
			e.Derived, e.DerivationRule = true, c.ResidentExecutorMethod
			e.EvidenceRefs = []string{e.FromID, e.ToID, "runtime_event/" + e.SourceEventID}
			e.Data = map[string]any{"grade": a.Grade}
		} else if e.EdgeType == "agent_syscall" && strings.HasPrefix(id, c.UVOpen+"-") {
			continue
		}
		out = append(out, e)
	}
	return out
}
