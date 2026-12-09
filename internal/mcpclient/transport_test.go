package mcpclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOnlyConfiguredLoopbackOrigin(t *testing.T) {
	for _, u := range []string{"https://example.com/mcp", "http://localhost/mcp", "http://127.0.0.1@elsewhere/mcp", "http://[::1]/mcp?token=secret", "http://127.0.0.1/mcp#fragment"} {
		if _, _, err := transport(t.Context(), Options{Transport: "sse", Endpoint: u}); err == nil {
			t.Fatalf("accepted %s", u)
		}
	}
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 307) }))
	defer server.Close()
	tr, p, err := transport(t.Context(), Options{Transport: "sse", Endpoint: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer p.base.CloseIdleConnections()
	if conn, err := tr.Connect(t.Context()); err == nil {
		conn.Close()
		t.Fatal("followed redirect")
	}
	// A legacy SSE endpoint announcement can independently choose a POST URL.
	req, _ := http.NewRequest("POST", other.URL, nil)
	if _, err := p.RoundTrip(req); err == nil || hits.Load() != 0 {
		t.Fatalf("left configured origin: %v, hits=%d", err, hits.Load())
	}
}

func TestNonStreamingBodyBudget(t *testing.T) {
	for _, n := range []int{4, 5} {
		b := &boundedBody{ReadCloser: io.NopCloser(strings.NewReader(strings.Repeat("x", n))), left: 4}
		_, err := io.ReadAll(b)
		if (err == nil) != (n == 4) {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}
