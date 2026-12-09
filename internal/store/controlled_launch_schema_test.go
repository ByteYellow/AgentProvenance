package store

import "testing"

func TestUpgradeSchema29RetainsReceiptsWithoutInventingSpoolRefs(t *testing.T) {
	paths := openTestDB(t)
	db, err := Open(*paths)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{
		`DROP INDEX idx_native_receipt_spool`,
		`ALTER TABLE telemetry_batches DROP COLUMN native_spool_id`,
		`DELETE FROM schema_versions WHERE version > 29`,
		`INSERT OR IGNORE INTO schema_versions VALUES(29,'previous version','2026-12-07')`,
		`INSERT INTO telemetry_batches(id,format,path,file_sha256,ingested_count,event_ids_json,created_at)
			VALUES ('old-receipt','native','old-batch','old-digest',1,'["old-event"]','old-time')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := EnsureSchema(db); err != nil {
			t.Fatal(err)
		}
	}
	var members, hash, spool string
	if err := db.QueryRow(`SELECT event_ids_json,file_sha256,native_spool_id FROM telemetry_batches WHERE id='old-receipt'`).
		Scan(&members, &hash, &spool); err != nil || members != `["old-event"]` || hash != "old-digest" || spool != "" {
		t.Fatalf("migration did not preserve the receipt: members=%s hash=%s spool=%s err=%v", members, hash, spool, err)
	}
}
