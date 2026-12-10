#!/usr/bin/env bash
# Reference commands for v1.1 external MCP, DSSE provider statements, Node preload,
# and read-only attribution queries via built-in AI/MCP tools.
set -euo pipefail

# 1. External MCP call over stdio (or use --transport sse / streamable-http --endpoint http://127.0.0.1:8080/mcp)
# agentprov ai mcp-call \
#   --run run-demo \
#   --session sess-mcp \
#   --call-id call-mcp-1 \
#   --tool read_file \
#   --input '{"path":"README.md"}' \
#   -- python3 -m my_mcp_server

# 2. Record a signed DSSE provider-attested remote execution statement
#    (caps at grade=inferred, origin=provider_attested unless paired with host OS evidence)
# agentprov forensics record-provider-statement ./provider-status.dsse.json \
#   --run run-demo --admission-ref <admission-sha256> --pub-key ./provider.pub

# 3. Dispatch a zero-edit Node.js handler via libuv worker uprobe with --preload (Linux ARM64)
# agentprov telemetry node-worker \
#   --run run-demo \
#   --session sess-node \
#   --node /path/to/qualified/node \
#   --marker /path/to/mark.node \
#   --workspace /path/to/ext4/workspace \
#   --file target.txt \
#   --module "$(pwd)/examples/v1.1-attribution/node_preload_example.cjs" \
#   --preload \
#   --request call-node-1 \
#   --request call-node-2

# 4. Inspect v1.1 execution attribution via doctor and the built-in get_attribution AI tool
# agentprov doctor --attribution --run run-demo --json
# agentprov ai call get_attribution --input '{"run":"run-demo","grade":"bound","limit":50}'
# agentprov ai mcp   # exposes get_attribution (readOnlyHint=true) over MCP stdio
echo "See comments in $0 for copy-paste v1.1 CLI workflows."
