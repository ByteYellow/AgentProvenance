package telemetry

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/byteyellow/agentprovenance/internal/ids"
)

// Persist one receipt for the input bytes. When its saved events cross Run
// boundaries, each Run gets a separate, ordered membership receipt for export.
func persistJSONLBatch(tx *sql.Tx, opts JSONLIngestOptions, r *JSONLIngestResult) error {
	if r == nil {
		return nil
	}
	full, err := json.Marshal(r.EventIDs)
	if err != nil {
		return err
	}
	groups := map[string][]string{}
	if len(r.EventIDs) != 0 {
		rows, err := tx.Query(`SELECT j.value,e.id,coalesce(e.run_id,'') FROM json_each(?) j
			LEFT JOIN events e ON e.id=j.value ORDER BY CAST(j.key AS INTEGER)`, string(full))
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, run string
			var found sql.NullString
			if err := rows.Scan(&id, &found, &run); err != nil {
				rows.Close()
				return err
			}
			if !found.Valid {
				rows.Close()
				return fmt.Errorf("ingest receipt references a missing event: %s", id)
			}
			groups[run] = append(groups[run], id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
	}
	if len(r.EventIDs) != r.Ingested {
		return fmt.Errorf("ingest receipt count differs from event membership")
	}
	source := ids.New("telbatch")
	now := time.Now().UTC().Format(time.RFC3339Nano)
	write := func(id, parent, run string, read, stored, skipped, failed int, members []byte, hash string) error {
		_, err := tx.Exec(`INSERT INTO telemetry_batches
			(id,source_batch_id,run_id,format,path,file_sha256,read_count,ingested_count,skipped_count,failed_count,event_ids_json,event_ids_sha256,created_at,native_spool_id)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, parent, run, r.Format, r.Path, r.FileSHA256, read, stored, skipped, failed, string(members), hash, now, opts.nativeSpoolID)
		return err
	}
	var genuine []string
	scope := ""
	for run := range groups {
		if run != "" {
			genuine = append(genuine, run)
		}
		if len(groups) == 1 {
			scope = run
		}
	}
	if len(groups) == 0 {
		scope = strings.TrimSpace(opts.RunID)
	}
	sort.Strings(genuine)
	if err := write(source, "", scope, r.Read, r.Ingested, r.Skipped, r.Failed, full, r.EventIDsSHA256); err != nil {
		return err
	}
	if len(groups) > 1 {
		for _, run := range genuine {
			members := groups[run]
			body, err := json.Marshal(members)
			if err != nil {
				return err
			}
			if err := write(ids.New("telbatch"), source, run, len(members), len(members), 0, 0, body, hashStrings(members)); err != nil {
				return err
			}
		}
	}
	r.BatchID = source
	r.scopedRuns = genuine
	return nil
}

func rebuildBatchWindows(db *sql.DB, runs []string) error {
	for _, run := range runs {
		if _, err := RebuildEventWindows(db, run); err != nil {
			return err
		}
	}
	return nil
}
