package correlation

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResidentNativeFrameScope(t *testing.T) {
	for _, tc := range []struct{ protocol, kind, raw, want string }{
		{"jsonrpc-stdio", "tool_result", `{"jsonrpc":"2.0","id":"a","result":0}`, "a"},
		{"jsonrpc-stdio", "tool_result", `{"jsonrpc":"2.0","method":"notify","id":"a","result":0}`, ""},
		{"jsonrpc-stdio", "tool_result", `{"source":"executor","handoff_ref":"a"}`, ""},
		{"cdp-pipe", "tool_call", `{"id":7,"method":"Browser.getVersion"}`, "7"},
		{"cdp-pipe", "tool_result", `{"id":7,"sessionId":"other","result":{}}`, ""},
		{"cdp-pipe", "tool_result", `{"id":"7","result":{}}`, ""},
		{"cdp-pipe-download", "tool_call", `{"id":7,"sessionId":"A","method":"Page.navigate","params":{"url":"http://127.0.0.1/a"}}`, "A:7"},
		{"cdp-pipe-download", "tool_result", `{"id":7,"sessionId":"A","result":{"frameId":"FRAME","isDownload":true}}`, "A:7"},
		{"cdp-pipe-download", "tool_result", `{"id":7,"result":{"frameId":"FRAME","isDownload":true}}`, ""},
		{"cdp-pipe-download", "tool_result", `{"id":7,"sessionId":"A","result":{"frameId":"FRAME","isDownload":false}}`, ""},
		{"cdp-pipe-download", "tool_result", `{"id":7,"sessionId":"A","error":{"code":-32601}}`, ""},
		{"cdp-pipe-download", "tool_call", `{"id":7,"sessionId":"A:7","method":"Page.navigate","params":{"url":"http://127.0.0.1/a"}}`, ""},
		{"cdp-pipe-download", "tool_call", `{"id":7,"sessionId":"A","method":"Page.reload"}`, ""},
		{"jupyter-shell", "tool_result", `{"header":{"msg_type":"execute_reply"},"parent_header":{"msg_type":"execute_request","session":"s","msg_id":"m"}}`, "s:m"},
		{"jupyter-shell", "tool_result", `{"header":{"msg_type":"stream"},"parent_header":{"msg_type":"execute_request","session":"s","msg_id":"m"}}`, ""},
		{"jupyter-shell", "tool_result", `{"header":{"msg_type":"execute_reply"},"parent_header":{"msg_type":"execute_request","msg_id":"m"}}`, ""},
	} {
		d := json.NewDecoder(strings.NewReader(tc.raw))
		d.UseNumber()
		var f map[string]any
		if err := d.Decode(&f); err != nil {
			t.Fatal(err)
		}
		if got := residentFrameID(f, tc.kind, tc.protocol); got != tc.want {
			t.Errorf("%s %s: got %q want %q", tc.protocol, tc.raw, got, tc.want)
		}
	}
	for _, v := range []string{`{"id":"a","ID":"b"}`, `{"header":{"msg_id":"a","msg_id":"b"}}`, `{}{}`} {
		if validResidentJSON([]byte(v)) {
			t.Errorf("accepted ambiguous frame %s", v)
		}
	}
}
