package hooksbridge

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"

	"github.com/byteyellow/agentprovenance/internal/correlation"
)

type terminalSupport struct {
	root string
	refs []string
}
type terminalEvidence struct {
	tx   *sql.Tx
	run  string
	used map[string]terminalSupport
}

func (t terminalEvidence) persist(insert *sql.Stmt, now string) error {
	if _, err := t.tx.Exec("DELETE FROM graph_edges WHERE run_id=? AND edge_type=? AND id LIKE ?", t.run, correlation.TerminalProofType, correlation.TerminalEdgePrefix+"ref-%"); err != nil {
		return err
	}
	for call, s := range t.used {
		for _, ref := range s.refs {
			sum := sha256.Sum256([]byte(t.run + "\x00" + call + "\x00" + s.root + "\x00" + ref))
			if _, err := insert.Exec(correlation.TerminalEdgePrefix+"ref-"+hex.EncodeToString(sum[:]), t.run, call, ref, correlation.TerminalProofType, s.root, now); err != nil {
				return err
			}
		}
	}
	return nil
}
