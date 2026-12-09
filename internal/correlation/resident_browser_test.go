package correlation

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResidentBrowserTraceRequiresCompletedPublication(t *testing.T) {
	const guid = "00000000-2222-3333-4444-000000000000"
	const destination = "/tmp/dl/" + guid
	stat := func(prefix, start string) string { return prefix + " S 20 " + strings.Repeat("0 ", 17) + start }
	n := 3
	var trace cdpBrowserTrace
	trace.Schema, trace.Run, trace.Boot, trace.At = ResidentBrowserRule, "fixture", guid, "2026-12-09T00:00:00Z"
	trace.BrowserStat, trace.ThreadStat, trace.ThreadGroup = stat("30 (chrome)", "12"), stat("31 (chrome worker)", "13"), 30
	trace.RequestID, trace.FileBytes, trace.FileSHA = "ABC:7", &n, traceSHA([]byte("abc"))
	trace.Policy.ID, trace.Policy.Method = 4, "Browser.setDownloadBehavior"
	trace.Policy.Params.Behavior, trace.Policy.Params.Path, trace.Policy.Params.Events = "allowAndName", "/tmp/dl", true
	trace.PolicyReply.ID, trace.PolicyReply.Result = 4, &struct{}{}
	trace.Begin.Method = "Browser.downloadWillBegin"
	trace.Begin.Params.Frame, trace.Begin.Params.URL, trace.Begin.Params.GUID = "FRAME", "http://127.0.0.1/one", guid
	trace.Complete.Method = "Browser.downloadProgress"
	trace.Complete.Params.State, trace.Complete.Params.Path, trace.Complete.Params.GUID = "completed", destination, guid
	trace.Complete.Params.Received, trace.Complete.Params.Total = &n, &n
	trace.Rename = `renameat(AT_FDCWD</tmp>, "` + destination + `.crdownload", AT_FDCWD</tmp>, "` + destination + `") = 0`
	encoded := func(trace cdpBrowserTrace) []byte { b, _ := json.Marshal(trace); return b }
	f, err := ParseResidentFile(encoded(trace), "fixture")
	if err != nil || f.EventKind() != ResidentFilePublish || f.Path != destination || f.Child != 30 || f.browser.tid != 31 {
		t.Fatal(f, err)
	}
	for _, tc := range []struct {
		name   string
		change func(*cdpBrowserTrace)
	}{
		{"failure", func(x *cdpBrowserTrace) { x.Rename += " EACCES" }},
		{"other thread group", func(x *cdpBrowserTrace) { x.ThreadGroup++ }},
		{"earlier thread", func(x *cdpBrowserTrace) { x.ThreadStat = stat("31 (reused thread)", "11") }},
		{"policy reply mismatch", func(x *cdpBrowserTrace) { x.PolicyReply.ID++ }},
		{"unfinished", func(x *cdpBrowserTrace) { x.Complete.Params.State = "inProgress" }},
		{"bytes missing", func(x *cdpBrowserTrace) { x.Complete.Params.Received = nil }},
		{"source not GUID", func(x *cdpBrowserTrace) {
			x.Rename = strings.Replace(x.Rename, guid+".crdownload", "other.crdownload", 1)
		}},
		{"target mismatch", func(x *cdpBrowserTrace) { x.Complete.Params.Path += "-elsewhere" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := trace
			tc.change(&x)
			if _, err := ParseResidentFile(encoded(x), "fixture"); err == nil {
				t.Fatal("accepted inconsistent publication")
			}
		})
	}
}
