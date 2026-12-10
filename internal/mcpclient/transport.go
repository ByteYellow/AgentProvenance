package mcpclient

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type localHTTP struct {
	origin  *url.URL
	base    *http.Transport
	version atomic.Value
}

func (p *localHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != p.origin.Scheme || r.URL.Host != p.origin.Host || r.URL.User != nil {
		return nil, fmt.Errorf("MCP endpoint left the configured loopback origin")
	}
	r = r.Clone(r.Context())
	if v, ok := p.version.Load().(string); ok {
		r.Header.Set("MCP-Protocol-Version", v)
	}
	resp, err := p.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if kind != "text/event-stream" {
		resp.Body = &boundedBody{ReadCloser: resp.Body, left: maxFrame}
	}
	return resp, nil
}

type boundedBody struct {
	io.ReadCloser
	left int
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if len(p) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	if n > b.left {
		return 0, fmt.Errorf("MCP body exceeds 1 MiB")
	}
	b.left -= n
	return n, err
}

func transport(ctx context.Context, o Options) (mcp.Transport, *localHTTP, error) {
	if o.Transport == "stdio" {
		if len(o.Command) == 0 || o.Endpoint != "" {
			return nil, nil, fmt.Errorf("stdio requires an explicit command and no endpoint")
		}
		cmd := exec.CommandContext(ctx, o.Command[0], o.Command[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		return &mcp.CommandTransport{Command: cmd, MaxLineLength: maxFrame, TerminateDuration: time.Second}, nil, nil
	}
	if len(o.Command) != 0 || (o.Transport != "sse" && o.Transport != "streamable-http") {
		return nil, nil, fmt.Errorf("choose stdio, sse or streamable-http")
	}
	u, err := url.Parse(o.Endpoint)
	if err != nil || u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return nil, nil, fmt.Errorf("MCP requires a literal loopback HTTP URL without credentials, query or fragment")
	}
	p := &localHTTP{origin: u, base: &http.Transport{ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 65536}}
	httpClient := &http.Client{Transport: p, CheckRedirect: func(*http.Request, []*http.Request) error { return fmt.Errorf("MCP redirects disabled") }}
	if o.Transport == "sse" {
		return &mcp.SSEClientTransport{Endpoint: u.String(), HTTPClient: httpClient, MaxEventSize: maxFrame}, p, nil
	}
	return &mcp.StreamableClientTransport{Endpoint: u.String(), HTTPClient: httpClient, DisableStandaloneSSE: true, MaxRetries: -1, MaxEventSize: maxFrame}, p, nil
}
