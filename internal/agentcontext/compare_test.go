package agentcontext

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func snapshot(t *testing.T, s Service, run, key, kind, status string, body *string) Entry {
	t.Helper()
	if _, err := s.Save(context.Background(), run, testSource(), []Record{{Key: key, Sequence: 1, Kind: kind, Status: status, Body: body}}, Coverage{Status: OK}); err != nil {
		t.Fatal(err)
	}
	page, err := s.Entries(context.Background(), PageOptions{RunID: run, IncludeRevisions: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range page.Entries {
		if e.SourceKey == key {
			return e
		}
	}
	t.Fatal("snapshot not found")
	return Entry{}
}

func TestFrozenSnapshotComparisonMatchesLive(t *testing.T) {
	s, ctx := testService(t), context.Background()
	first, second := `{"id":9007199254740993,"value":null}`, `{"id":9007199254740992}`
	large := strings.Repeat("x", maxComparisonBytes+1)
	entries := []Entry{
		snapshot(t, s, "a", "first", "configuration", "ok", &first),
		snapshot(t, s, "a", "second", "configuration", "ok", &second),
		snapshot(t, s, "a", "missing", "configuration", "missing", nil),
		snapshot(t, s, "a", "large", "configuration", "ok", &large),
		snapshot(t, s, "a", "kind", "task", "ok", &first),
	}
	foreign := snapshot(t, s, "b", "foreign", "configuration", "ok", &first)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	frozen := s.FrozenSnapshotComparer(cctx, "a")
	for _, left := range entries {
		for _, right := range entries {
			want, werr := s.CompareSnapshots(ctx, "a", left.ID, "", right.ID)
			got, err := frozen(left.ID, right.ID)
			if fmt.Sprint(err) != fmt.Sprint(werr) || !reflect.DeepEqual(got, want) {
				t.Fatalf("changed %s -> %s: %+v %v; want %+v %v", left.SourceKey, right.SourceKey, got, err, want, werr)
			}
		}
	}
	if _, err := frozen(entries[0].ID, foreign.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("cross-run lookup", err)
	}
	cancel()
	if _, err := frozen(entries[0].ID, entries[1].ID); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled cache hit", err)
	}
}

func TestFrozenSnapshotBodyRechecksMetadataAndScope(t *testing.T) {
	s, ctx := testService(t), context.Background()
	raw := "null"
	e := snapshot(t, s, "run", "first", "task", "observed", &raw)
	c := &snapshotCache{entries: map[string]Entry{}, values: map[snapshotKey]any{}, remaining: 1024}
	if value, reason, err := c.value(ctx, s, e); err != nil || value != nil || reason != "" || len(c.values) != 1 {
		t.Fatalf("JSON null: %v %s %v", value, reason, err)
	}
	bad := e
	bad.Content.SHA256 = "other"
	if _, _, err := c.value(ctx, s, bad); err == nil {
		t.Fatal("mismatched digest accepted")
	}
	bad.Content.State = "excluded"
	if _, reason, err := c.value(ctx, s, bad); err != nil || reason != "content_not_recorded" {
		t.Fatal(reason, err)
	}
	c.remaining = 0
	if _, err := s.compareSnapshots(ctx, "run", e.ID, "run", e.ID, c); err != nil || len(c.entries) > 0 {
		t.Fatal("full cache did not fall back", err)
	}
	if _, err := s.DB.Exec("UPDATE provenance_objects SET path='missing' WHERE run_id=? AND hash=?", e.RunID, e.Content.Ref); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FrozenSnapshotComparer(ctx, e.RunID)(e.ID, e.ID); err == nil {
		t.Fatal("cache survived across selections")
	}
	redacted := e
	redacted.Content.Redacted = !e.Content.Redacted
	if _, _, err := c.value(ctx, s, redacted); err == nil {
		t.Fatal("different redaction domain used cached body")
	}
}

func TestSnapshotComparisonDistinguishesMissingFromNull(t *testing.T) {
	s, ctx := testService(t), context.Background()
	a := `{"model":"first","permissions":null,"mcp":["files"],"same":1}`
	b := `{"same":1,"model":"second","mcp":["files","search"],"plugins":[]}`
	left := snapshot(t, s, "run", "before", "configuration", "observed", &a)
	right := snapshot(t, s, "run", "after", "configuration", "observed", &b)
	diff, err := s.CompareSnapshots(ctx, "run", left.ID, "", right.ID)
	if err != nil || diff.Status != "different" || len(diff.Changes) != 4 || diff.HasMore || diff.Scope != "recorded_values" {
		t.Fatalf("comparison: %+v %v", diff, err)
	}
	changes := map[string]SnapshotChange{}
	for _, c := range diff.Changes {
		changes[c.Path] = c
	}
	permission := changes["/content/permissions"]
	if !permission.Before.Present || permission.Before.Preview != "null" || permission.After.Present {
		t.Fatalf("missing field became an authorization: %+v", permission)
	}
	if diff.Left.ID != left.ID || diff.Right.ObjectHash != right.ObjectHash {
		t.Fatal("comparison lost source evidence identities")
	}
	// Reordering object keys is not a configuration change.
	reordered := `{"mcp":["files"],"same":1,"permissions":null,"model":"first"}`
	equal := snapshot(t, s, "run", "equal", "configuration", "observed", &reordered)
	same, err := s.CompareSnapshots(ctx, "run", left.ID, "", equal.ID)
	if err != nil || same.Status != "same" || len(same.Changes) != 0 {
		t.Fatalf("key ordering reported as a change: %+v %v", same, err)
	}
}

func TestSnapshotComparisonBoundsUnknownsAndIsolation(t *testing.T) {
	s, ctx := testService(t), context.Background()
	body := "task"
	left := snapshot(t, s, "one", "before", "task", "observed", &body)
	right := snapshot(t, s, "two", "after", "task", "changed", &body)
	if _, err := s.CompareSnapshots(ctx, "one", left.ID, "", right.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-run lookup was implicit: %v", err)
	}
	diff, err := s.CompareSnapshots(ctx, "one", left.ID, "two", right.ID)
	if err != nil || diff.Status != "different" || len(diff.Changes) != 1 || diff.Changes[0].Path != "/status" {
		t.Fatalf("source status ignored: %+v %v", diff, err)
	}
	missing := snapshot(t, s, "one", "missing", "task", "observed", nil)
	unknown, err := s.CompareSnapshots(ctx, "one", left.ID, "", missing.ID)
	if err != nil || unknown.Status != "unknown" || unknown.Reason != "content_not_recorded" || len(unknown.Changes) != 0 {
		t.Fatalf("absent evidence became equality: %+v %v", unknown, err)
	}
	big := strings.Repeat("x", maxComparisonBytes+1)
	large := snapshot(t, s, "one", "large", "task", "observed", &big)
	limited, err := s.CompareSnapshots(ctx, "one", left.ID, "", large.ID)
	if err != nil || limited.Status != "unknown" || limited.Reason != "comparison_content_limit" {
		t.Fatalf("comparison budget: %+v %v", limited, err)
	}
	config := snapshot(t, s, "one", "config", "configuration", "observed", &body)
	if _, err := s.CompareSnapshots(ctx, "one", left.ID, "", config.ID); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("different kinds compared as equivalent: %v", err)
	}
}

func TestSnapshotDiffLimitsPreviewAndChanges(t *testing.T) {
	out := SnapshotComparison{Changes: []SnapshotChange{}}
	many := map[string]any{}
	for i := 0; i < maxSnapshotChanges+10; i++ {
		many[fmt.Sprintf("%03d", i)] = i
	}
	diffSnapshots(&out, "", map[string]any{}, true, many, true, 0)
	if !out.HasMore || len(out.Changes) != maxSnapshotChanges {
		t.Fatalf("unbounded comparison: %d %v", len(out.Changes), out.HasMore)
	}
	// Non-ASCII source values are preserved without cutting a UTF-8 code point.
	p := snapshotValue(strings.Repeat("\u4e2d", 300), true)
	if !p.Truncated || !utf8.ValidString(p.Preview) || len(p.Preview) > maxSnapshotPreview || p.SHA256 == "" {
		t.Fatalf("invalid preview: %+v", p)
	}
}

func TestSnapshotComparisonHTTPReadsOnlyRecordedRedactedValues(t *testing.T) {
	s := testService(t)
	a, b := `{"model":"a"}`, `{"model":"b","token":"sk-`+strings.Repeat("a", 40)+`"}`
	left := snapshot(t, s, "run", "left", "configuration", "observed", &a)
	right := snapshot(t, s, "run", "right", "configuration", "observed", &b)
	w := httptest.NewRecorder()
	s.ReadHandler().ServeHTTP(w, httptest.NewRequest("GET", "/context/compare?run=run&left="+left.ID+"&right="+right.ID, nil))
	var diff SnapshotComparison
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &diff) != nil || diff.Status != "different" || strings.Contains(w.Body.String(), "sk-"+strings.Repeat("a", 40)) {
		t.Fatalf("unsafe response: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.ReadHandler().ServeHTTP(w, httptest.NewRequest("GET", "/context/compare?run=run&left="+left.ID, nil))
	if w.Code != 400 {
		t.Fatalf("missing right accepted: %d", w.Code)
	}
}

func TestSnapshotFieldsPreserveTypesPathsAndLimits(t *testing.T) {
	s, ctx := testService(t), context.Background()
	body := `{"empty":{},"list":[],"a/b":{"~value":null},"integer":9007199254740993,"flag":false}`
	entry := snapshot(t, s, "fields", "fields", "configuration", "observed", &body)
	fields, reason, err := s.SnapshotFields(ctx, entry)
	if err != nil || reason != "" || len(fields) != 5 {
		t.Fatalf("fields: %+v %s %v", fields, reason, err)
	}
	want := map[string]string{"/empty": "{}", "/list": "[]", "/a~1b/~0value": "null", "/integer": "9007199254740993", "/flag": "false"}
	for _, field := range fields {
		if field.Value.Preview != want[field.Path] || !field.Value.Present || field.Value.SHA256 == "" {
			t.Fatalf("field type or identity lost: %+v", field)
		}
	}
	many := map[string]int{}
	for i := 0; i < 201; i++ {
		many[fmt.Sprintf("%03d", i)] = i
	}
	raw, _ := json.Marshal(many)
	body = string(raw)
	entry = snapshot(t, s, "fields", "many", "configuration", "observed", &body)
	fields, reason, err = s.SnapshotFields(ctx, entry)
	if err != nil || reason != "comparison_field_limit" || len(fields) != 200 || fields[0].Path != "/000" || fields[199].Path != "/199" {
		t.Fatalf("field budget: %d %s %v", len(fields), reason, err)
	}
	missing := snapshot(t, s, "fields", "missing", "configuration", "observed", nil)
	fields, reason, err = s.SnapshotFields(ctx, missing)
	if err != nil || reason != "content_not_recorded" || len(fields) != 0 {
		t.Fatalf("missing became empty: %+v %s %v", fields, reason, err)
	}
}
