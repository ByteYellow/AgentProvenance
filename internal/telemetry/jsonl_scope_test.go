package telemetry

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestMixedJSONLReceiptsRespectRunMembership(t *testing.T) {
	for _, second := range []string{"", "run-B"} {
		t.Run("other="+second, func(t *testing.T) {
			db, _ := nativeTestStore(t)
			nativeBind(t, db, "cg-A", "run-A")
			if second != "" {
				nativeBind(t, db, "cg-B", second)
			}
			line := func(c string) string {
				return fmt.Sprintf(`{"event_type":"file_write","cgroup_id":%q,"path":"/result","time":"2026-09-19T00:00:00.250Z"}`+"\n", c)
			}
			r, err := IngestJSONLReader(db, JSONLIngestOptions{Format: "native", Path: "-"}, strings.NewReader(line("cg-A")+line("cg-B")+"invalid\n"))
			if err != nil || r.Read != 3 || r.Failed != 1 || r.Ingested != 2 {
				t.Fatalf("ingest: %+v %v", r, err)
			}
			var group, ids, hash string
			if err := db.QueryRow("SELECT run_id,event_ids_json,event_ids_sha256 FROM telemetry_batches WHERE id=?", r.BatchID).Scan(&group, &ids, &hash); err != nil {
				t.Fatal(err)
			}
			var all []string
			if json.Unmarshal([]byte(ids), &all) != nil || group != "" || len(all) != 2 || hash != r.EventIDsSHA256 || all[0] != r.EventIDs[0] || all[1] != r.EventIDs[1] {
				t.Fatalf("whole stream assigned to %q, receipt %s", group, ids)
			}
			listed, err := ListBatches(db, "")
			if err != nil || len(listed) != 1 || listed[0].ID != r.BatchID {
				t.Fatalf("input counted more than once: %+v %v", listed, err)
			}
			for i, run := range []string{"run-A", second} {
				if run == "" {
					continue
				}
				parts, err := ListBatches(db, run)
				if err == nil && len(parts) == 1 && parts[0].SourceBatchID != r.BatchID {
					t.Fatalf("projection does not identify its input receipt: %+v", parts[0])
				}
				if err != nil || len(parts) != 1 || parts[0].Read != 1 || parts[0].Ingested != 1 || parts[0].Failed != 0 || parts[0].FileSHA256 != r.FileSHA256 || parts[0].EventIDsSHA256 != hashStrings([]string{r.EventIDs[i]}) {
					t.Fatalf("missing or overbroad %s receipt: %+v %v", run, parts, err)
				}
				if err := db.QueryRow("SELECT event_ids_json FROM telemetry_batches WHERE id=?", parts[0].ID).Scan(&ids); err != nil {
					t.Fatal(err)
				}
				var subset []string
				if json.Unmarshal([]byte(ids), &subset) != nil || len(subset) != 1 || subset[0] != r.EventIDs[i] {
					t.Fatalf("foreign membership for %s: %s", run, ids)
				}
			}
		})
	}
}
