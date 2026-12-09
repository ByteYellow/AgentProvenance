package dashboard

import (
	"database/sql"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

// The temporary projection can use only local admissions for selected events.
// The normal verifier will still require the registration and actual tool node.
func projectUVPins(tx *sql.Tx, run string) error {
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM captured.sqlite_master WHERE type='table' AND name='local_uv_pins')").Scan(&exists); err != nil || !exists {
		return err
	}
	if _, err := tx.Exec(c.UVPinDDL); err != nil {
		return err
	}
	if _, err := tx.Exec(c.UVRowDDL); err != nil {
		return err
	}
	// Never copy the complete batch to a selective projection. A retained
	// kernel row has no call label; its digest lives in the approved effect.
	if _, err := tx.Exec(`INSERT INTO main.local_uv_rows SELECT r.* FROM captured.local_uv_rows r JOIN main.events e
	ON e.id=r.event_id AND e.run_id=r.run_id WHERE r.run_id=?`, run); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO main.local_uv_pins SELECT p.* FROM captured.local_uv_pins p JOIN main.events e
	ON e.id=p.event_id AND e.run_id=p.run_id WHERE p.run_id=?`, run)
	return err
}
