package agentcontext

import (
	"strings"
	"testing"
)

func TestNativePatchReceiptIsASourceReportOnly(t *testing.T) {
	const prefix = `{"type":"session_meta","payload":{"id":"demo","cli_version":"0.143.0"}}
`
	for _, flag := range []string{"true", "false"} {
		data := `{"type":"event_msg","payload":{"type":"patch_apply_end","call_id":"opaque","success":` + flag + `,"changes":{},"stdout":"","stderr":""}}`
		p := parseFixture(t, "codex", prefix+data+"\n")
		if p.Coverage.Status != OK || len(p.Records) != 2 {
			t.Fatalf("receipt omitted: status=%s rows=%d issues=%v", p.Coverage.Status, len(p.Records), p.Coverage.Issues)
		}
		r := p.Records[1]
		if r.Kind != "session" || r.Status != "source_file_change" || r.ToolCallID != "" || r.RawBody == nil || r.Body == nil || !strings.Contains(*r.Body, `"success":`+flag) {
			t.Fatalf("expected a source-only report with the original outcome, got %+v", r)
		}
	}
	for _, fields := range []string{`"changes":{}`, `"success":null,"changes":{}`, `"success":true,"changes":[]`} {
		p := parseFixture(t, "codex", prefix+`{"type":"event_msg","payload":{"type":"patch_apply_end",`+fields+"}}\n")
		if p.Coverage.Status != Partial || len(p.Records) != 2 || p.Records[1].Status != "unrecognized" || p.Records[1].RawBody == nil {
			t.Fatalf("incomplete source silently accepted: status=%s rows=%d", p.Coverage.Status, len(p.Records))
		}
	}
}
