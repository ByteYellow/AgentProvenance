# A3: MCP requests, remote delivery, provider status

[中文](../zh-CN/validation/a3-transport-attribution.md)

## External MCP client

`agentprov ai mcp-call` is a client, separate from the `ai mcp` server.
It initializes a fresh connection, calls one tool and prints the peer's
actual MCP result. For a reproducible example using an independent stdio peer:

```sh
out=$(mktemp -d "$PWD/output/a3-external.XXXXXX")
go build -o "$out/agentprov" ./cmd/agentprov
go build -o "$out/greeter" github.com/modelcontextprotocol/go-sdk/examples/server/hello
"$out/agentprov" --data-dir "$out/store" ai mcp-call \
  --run example --session editor --call-id native-7 --tool greet \
  --input '{"name":"A3"}' -- "$out/greeter"
# {"content":[{"type":"text","text":"Hi A3"}]}
```

For a running local peer use the same command without the subprocess argv,
adding `--transport sse --endpoint http://127.0.0.1:PORT/sse` or
`--transport streamable-http --endpoint http://127.0.0.1:PORT/mcp`.
The latter consumes JSON and per-request SSE responses. This request-scoped
client does not subscribe to a standalone GET feed. It negotiates the 2025-06-18
protocol or supported older revisions. Endpoints must be literal loopback
addresses. No proxy, auth headers, redirects or cross-origin SSE message URLs
are used. Stdio uses executable/argv, not a shell; the child inherits only PATH.

Read `/api/context/entries?run=example&harness=mcp&session=editor&tool_call=native-7`
and then `/api/context/content?run=example&ref=CONTENT_REF`. The entry is
`mcp/exchange`. Each receipt carries the transport, typed ID, request direction,
fresh local generation and SHA-256 of the SDK-encoded JSON-RPC messages. Unlike
the local server's stdio frame hashes, these omit transport framing. The caller
owns the native tool-call ID; it is not extracted from an untrusted server or
sent in its tool arguments. Reverse pings are answered and have no native owner.
A new invocation for the same logical session gets a new generation. There is
no automatic replay of tools/call on connection loss. Only a decoded tool
result is eligible for a positive receipt; RPC/transport failures return errors.
Tool result bodies go to the caller, not the evidence store.

To exercise the built CLI against the SDK peers and the scheduled-response
loopback peers, and query the exported ZIPs with the shipped offline reader:

```sh
AGENTPROV_TEST_A3_BINARY="$out/agentprov" AGENTPROV_TEST_MCP_GREETER="$out/greeter" \
AGENTPROV_TEST_REPLAY_SET_DIR="$out/zip" \
  go test -v -count=1 ./internal/dashboard -run '^TestExternalMCP'
```

The gated peers drop one stream, then hold three simultaneous connections
using the same bidirectional request ID. The replacement connection finishes
before the delayed old reply. Each peer independently checks the opposite
direction and supplies the messages used to verify receipt digests. The reader
queries a session export with the old call excluded: only the replacement
call's content resolves; direct reads of the old and other-session refs fail.
This acceptance uses Node and unzip for the offline reader host.

## Read the claim at its endpoint

**T4: a tool call to a protocol request.** Start the existing stdio server with
`agentprov --data-dir DIR ai mcp --record-run RUN --record-session SESSION`.
Recording is opt-in. The caller supplies its tool-call ID in
`params._meta["agentprovenance.dev/tool-call-id"]` on a JSON-RPC 2.0
`tools/call`. Tool arguments are not an identity source. For example:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evaluate_action","arguments":{"event_type":"file_read"},"_meta":{"agentprovenance.dev/tool-call-id":"call-7"}}}
```

Read the `mcp/tools/call` tool result in the session, or use
`/api/context/entries?run=RUN&harness=mcp&session=SESSION` and then
`/api/context/content?run=RUN&ref=CONTENT_REF`. Each connection receives a fresh
generation. After a reply is written, its receipt records the typed request ID,
generation, direction and SHA-256 of each exact frame (including its newline
when present). Compare the hashes against the caller's transcript. Arguments
and result bodies are not copied; the run's normal tool-result retention
policy applies. Both successful and error replies identify a request.
An unambiguous association is `derived/inferred`. On reuse of an ID within a
generation, the later receipt has no owner. Missing identity and ID-budget
exhaustion also yield no owner. Receipts describe the particular exchange;
they are not a retrospective assignment of every use of an ID.

**T5: an admitted attempt to a target Run.** Use the existing
`forensics collect-execution` or HTTP receiver. In
`/api/execution-links?run=RUN&direction=outgoing`, a checked target hop cites
both the source admission and the signed delivery evidence (target manifest
and receiver receipt). The identity includes target producer, instance,
generation, dispatch, attempt and request digest. The endpoint is the target
Run, the grade is `bound`, and no execution mechanism is assigned from delivery.
With either side omitted, the chain is `unknown`.

**T6: the provider's statement about that request.** On the receiver, use:

```sh
agentprov --data-dir DIR forensics record-provider-statement status.dsse.json \
  --run SOURCE_RUN --admission-ref ADMISSION_REF --pub-key PINNED_TARGET.pub
```

The public key must match the receiver's independently saved admission.
The DSSE envelope uses the existing Ed25519/in-toto verifier; its predicate type
is `https://agentprovenance.dev/ProviderRequestStatus/v1`. Its one subject is
`provider-request/<attempt_id>`, with `digest.sha256` equal to the admitted
`request_hash`. The predicate contains the exact `identity` from the admission,
the admitted `receiver_id`, and one terminal `status` (`completed` or `failed`).
Import is idempotent for the same envelope. A different terminal statement is
rejected without replacing the saved one.

Live execution links and the offline handoff view expose `provider` separately
from delivery state, including the statement ref and the `provider_attested`,
`checked`, `inferred` hop. The original source bundle retains the envelope for
reverification. A selective reader contains the verified projection: removing
the source call or admission removes the provider report. A source-only reader
can retain the provider report without retaining the target delivery. A bare
MCP exchange has no admission, so these readers do not join it to a remote Run
by matching a caller-supplied string.

## Reproduce acceptance

Use a fresh output directory in this checkout. Keys are generated by the
fixtures; the commands use local child processes, pipes, loopback HTTP and
temporary receiver stores.

```sh
out=$(mktemp -d "$PWD/output/a3-acceptance.XXXXXX")
go build -o "$out/agentprov" ./cmd/agentprov
AGENTPROV_TEST_A3_BINARY="$out/agentprov" \
AGENTPROV_TEST_LINKS_DIR="$out/bundle" AGENTPROV_TEST_REPLAY_SET_DIR="$out/zip" \
  go test -v -count=1 ./internal/{cli,daemon,handoff,dashboard} \
  -run 'Test(AttributionCLI|MCPStdioReceiptsAndOfflineSelection|ProviderStatementPinnedScopeAndReplay|ExecutionLinksSignedRoundTripAndMissingSource|OfflineExecutionLinksSignedSelection|ExecutionDeliveryAPILostAcknowledgment|ExecutionLinksRejectValidButUnpinnedSignatures)'
go test -race -count=1 ./internal/mcpattribution
```

- The CLI stdio test compares both stored digests to the real subprocess I/O,
  checks the actual policy response and counts runtime event rows (zero).
- The HTTP test loses the ACK on each side of persistence in separate runs,
  retries, and reads the bound attribution from the receiver after recovery.
- Provider tests reject an unpinned signer, a delivery used as a provider
  statement, and changes to audience, subject, generation, call and attempt.
  The CLI fixture deliberately pairs a provider-reported failure with a
  successful executor delivery and reads both back unchanged.
- The offline tests import receiver-signed original bundles into a new store
  and re-read them after the original objects have been moved away. They also
  reopen the generated ZIP shards for two MCP selections and nine handoff
  selections, including excluded tool, excluded entry and single-run views.
