package dashboard

import (
	"database/sql"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

// projectRuntimeT2Pins copies local_runtime_t2_pins only for events that survive
// selective replay inclusion, preserving downgrade semantics when stripped.
func projectRuntimeT2Pins(tx *sql.Tx, run string) error {
	var exists bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM captured.sqlite_master WHERE type='table' AND name='local_runtime_t2_pins')").Scan(&exists); err != nil || !exists {
		return err
	}
	if _, err := tx.Exec(c.RuntimeHandoffPinDDL); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO main.local_runtime_t2_pins
	SELECT p.* FROM captured.local_runtime_t2_pins p
	JOIN main.events e ON e.id=p.event_id AND e.run_id=p.run_id
	WHERE p.run_id=?
	  AND (
	    NOT EXISTS(SELECT 1 FROM captured.tool_calls tc WHERE tc.run_id=p.run_id AND tc.id=json_extract(e.payload, '$.call_id'))
	    OR EXISTS(SELECT 1 FROM main.tool_calls tc WHERE tc.run_id=p.run_id AND tc.id=json_extract(e.payload, '$.call_id'))
	  )`, run)
	return err
}
