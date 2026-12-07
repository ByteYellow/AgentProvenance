package telemetry

import (
	"reflect"
	"testing"

	c "github.com/byteyellow/agentprovenance/internal/correlation"
)

func TestAttributionSummaryChecksRecordedDispatch(t *testing.T) {
	db, _ := nativeTestStore(t)
	b := c.Binding{RunID: "r", ProcessID: "worker", SessionID: "s", ToolCallID: "t", StartedAt: "2026-01-01T00:00:00Z", BindingSource: "control_plane"}
	ingest := func() string {
		t.Helper()
		id, err := IngestFiltered(db, IngestEvent{RunID: "r", ProcessID: "worker", Source: "agentprov_ebpf", EventType: "file_open", Payload: `{"path":"output"}`, Timestamp: "2026-01-01T00:00:01Z"})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, want := range []c.Grade{c.Bound, c.Ambiguous} {
		if _, err := c.RecordBinding(db, b); err != nil {
			t.Fatal(err)
		}
		id := ingest()
		report, err := BuildCorrelationReport(db, CorrelationReportOptions{RunID: "r", EventID: id})
		if err != nil || len(report.Items) != 1 {
			t.Fatal(err)
		}
		got := report.Items[0].Attribution
		if got.Grade != want {
			t.Fatalf("want %s: %+v", want, report.Items[0])
		}
		if want == c.Ambiguous && !reflect.DeepEqual(got.Reasons, []c.Diagnostic{c.MultipleCandidates, c.SharedWorker}) {
			t.Fatalf("lost competing worker: %+v", got)
		}
		events, err := correlationReportEvents(db, CorrelationReportOptions{RunID: "r", EventID: id})
		if err != nil {
			t.Fatal(err)
		}
		if err := AttachAttribution(db, events); err != nil || !reflect.DeepEqual(*events[0].Attribution, got.AttributionSummary) {
			t.Fatalf("page mismatch: %+v %v", events, err)
		}
		b.ToolCallID = "other"
	}
}

func TestNativeObservedProcessDoesNotVerifyTool(t *testing.T) {
	l := &NativeLaunchEvidence{Rule: "rule/2", Status: "inferred", Declaration: "decl", Root: "p", Client: "c", Call: "t", Instance: "gen", PerformingInstance: "child", Corroboration: "q"}
	e := EventRecord{ID: "a", RunID: "r"}
	a := explainAttribution(e, CorrelationMatch{}, nil, l)
	if len(a.Hops) != 3 || a.Grade != c.Inferred || a.Hops[2].Grade != c.Verified || a.Hops[0].Origin != c.Harness {
		t.Fatalf("bad launch %+v", a)
	}
	l.ConflictRefs = []string{"decl", "other"}
	if explainAttribution(e, CorrelationMatch{}, nil, l).Grade != c.Conflict {
		t.Fatal("launch conflict lost")
	}
	l.ConflictRefs = nil
	l.Status = "support_incomplete"
	if a = explainAttribution(e, CorrelationMatch{}, nil, l); a.Grade != c.Unknown || !reflect.DeepEqual(a.Reasons, []c.Diagnostic{c.MissingDispatch}) {
		t.Fatalf("lost receipt gap %+v", a)
	}
}
