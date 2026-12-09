# A3 验收：MCP 请求、远端投递与服务商声明

[English](../../validation/a3-transport-attribution.md)

## 调用外部 MCP 工具

`agentprov ai mcp-call` 是客户端。每次调用都新建连接，完成初始化，调用一个工具，然后将对端返回的 MCP 工具结果写到 stdout。下面在仓库根目录构建客户端和一个独立的 stdio 对端；后者是 MCP Go SDK 自带的 `hello` 示例。

```sh
out=$(mktemp -d "$PWD/output/a3-external.XXXXXX")
go build -o "$out/agentprov" ./cmd/agentprov
go build -o "$out/greeter" github.com/modelcontextprotocol/go-sdk/examples/server/hello
"$out/agentprov" --data-dir "$out/store" ai mcp-call \
  --run example --session editor --call-id native-7 --tool greet \
  --input '{"name":"A3"}' -- "$out/greeter"
# {"content":[{"type":"text","text":"Hi A3"}]}
```

对于已经运行的本机服务，去掉末尾的 `-- 可执行文件`，指定传输和端点。以下的端口、路径和工具名换成实际服务提供的值：

```sh
"$out/agentprov" --data-dir "$out/store" ai mcp-call \
  --run example --session editor --call-id native-8 --tool greet \
  --input '{"name":"A3"}' --transport sse --endpoint http://127.0.0.1:8080/sse

"$out/agentprov" --data-dir "$out/store" ai mcp-call \
  --run example --session editor --call-id native-9 --tool greet \
  --input '{"name":"A3"}' --transport streamable-http --endpoint http://127.0.0.1:8080/mcp
```

- **stdio** 直接启动指定的程序并传入参数，子进程只继承 `PATH`。
- **SSE** 从 GET 事件流接收消息，向同源的消息端点 POST。**Streamable HTTP** 接受 POST 的 JSON 或 SSE 回复；本客户端只处理本次请求，不订阅独立 GET 推送。
- 初始化请求使用 `2025-06-18`；可协商 `2025-03-26` 或 `2024-11-05`。HTTP 仅接受字面回环 IP，不使用代理、鉴权头或重定向。断线后不会自动重发工具调用。

### 查询 T4 回执

在读取同一数据目录的 dashboard 上，先查条目，再用条目的 `content.ref` 查正文。`BASE` 为 dashboard 地址：

```sh
curl -Gs "$BASE/api/context/entries" --data-urlencode run=example \
  --data-urlencode harness=mcp --data-urlencode session=editor --data-urlencode tool_call=native-7
curl -Gs "$BASE/api/context/content" --data-urlencode run=example --data-urlencode "ref=$CONTENT_REF"
```

外部客户端的条目名称是 `mcp/exchange`。回执记录传输、带类型的 JSON-RPC ID、请求方向、连接代次和请求/响应摘要。摘要范围 `sdk_encoded_jsonrpc_message` 指 SDK 编码后的 JSON-RPC 消息，不含 HTTP 头、SSE 分帧和 stdio 换行。原生工具调用 ID 由本地调用方提供；参数、工具结果正文和 HTTP 会话令牌不写入回执。

归属为 `derived/inferred`，终点是协议请求。同一个逻辑会话重新连接会得到新的代次；反向 ping 以相反方向配对，没有本地调用所有者。RPC 或传输失败会返回错误，只有解码出工具结果才生成正向完成回执。OS 执行和文件效果需要各自的观测来源。

### 录制本项目的 stdio 服务端

另一入口 `agentprov --data-dir DIR ai mcp --record-run RUN --record-session SESSION` 运行本项目的 MCP 服务端。调用方在 `tools/call` 的 `params._meta` 里传入原生调用 ID：

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evaluate_action","arguments":{"event_type":"file_read"},"_meta":{"agentprovenance.dev/tool-call-id":"call-7"}}}
```

这里的条目名是 `mcp/tools/call`，查询入口同上。服务端在写出回复后记录原始 stdio 请求帧和回复帧的 SHA-256，有换行时计入换行，可以与调用方的原始记录比对。成功或错误回复都可以对应到请求；同代次重复 ID、缺失身份或预算耗尽时，后续回执不分配所有者。回执正文沿用 Run 的工具结果保留策略。

## T5：从准入请求查到目标 Run

沿用现有接收方的 HTTP 投递或 `forensics collect-execution`。例如接收已封存的本地测试包：

```sh
agentprov --data-dir RECEIVER_DIR forensics collect-execution admission.json \
  --package-dir PACKAGE_DIR --execution-config receiver-config.json --receiver RECEIVER_ID \
  --pub-key TARGET_PUBLIC_KEY --sign-key RECEIVER_SIGNING_KEY
```

查 `/api/execution-links?run=SOURCE_RUN&direction=outgoing`，或在目标 Run 查询 `direction=incoming`。接收方将独立准入记录与签名 manifest、接收回执核对：生产方、目标实例及代次、派单、尝试和请求摘要均须匹配。目标跳同时引用准入和投递证据，归属 `bound`，终点为目标 Run。裁去任一侧，整条归属变为 `unknown`。若有独立进程启动证据，另看 `launch_attribution`。

## T6：单独验证服务商声明

```sh
agentprov --data-dir RECEIVER_DIR forensics record-provider-statement status.dsse.json \
  --run SOURCE_RUN --admission-ref ADMISSION_REF --pub-key PINNED_TARGET.pub
```

接收方使用准入时固定的目标公钥验证 Ed25519 DSSE。签名类型为 `https://agentprovenance.dev/ProviderRequestStatus/v1`，唯一 subject 是 `provider-request/<attempt_id>`，其 `digest.sha256` 等于准入的 `request_hash`。声明必须带完整的准入 `identity`、`receiver_id` 及终态 `completed` 或 `failed`。相同信封可重复导入，冲突声明不会覆盖已有记录。

在 execution links 和离线交接视图中，`provider` 单列声明状态、证据引用和 `provider_attested/checked/inferred` 跳。例如服务商声明 `failed` 而执行方报告 `succeeded` 时，两条记录分别保留。原始来源取证包保留可重新验签的信封；选择性回放裁掉来源调用后移除服务商声明，仅保留来源 Run 时仍可读取该声明。

## 复现本地验收

以下沿用上面创建的 `out`、客户端和 greeter。需要 Go、Node.js 和 `unzip`；测试自建临时接收库和签名材料。

```sh
AGENTPROV_TEST_A3_BINARY="$out/agentprov" AGENTPROV_TEST_MCP_GREETER="$out/greeter" \
AGENTPROV_TEST_REPLAY_SET_DIR="$out/zip" \
  go test -v -count=1 ./internal/dashboard -run '^TestExternalMCP'

AGENTPROV_TEST_A3_BINARY="$out/agentprov" AGENTPROV_TEST_LINKS_DIR="$out/bundle" \
AGENTPROV_TEST_REPLAY_SET_DIR="$out/zip" \
  go test -v -count=1 ./internal/{cli,daemon,handoff,dashboard} \
  -run 'Test(AttributionCLI|MCPStdioReceiptsAndOfflineSelection|ProviderStatementPinnedScopeAndReplay|ExecutionLinksSignedRoundTripAndMissingSource|OfflineExecutionLinksSignedSelection|ExecutionDeliveryAPILostAcknowledgment|ExecutionLinksRejectValidButUnpinnedSignatures)'
go test -race -count=1 ./internal/mcpattribution
```

外部传输用例先验证 SDK 对端的真实工具结果，再在两种回环 HTTP 传输上断开一条流，并让三个连接同时使用双向 ID `"1"`。新代次先结束，旧代次最后回包；每个实际回复按方向、会话及代次核对。在线读取 `entries` 和 `content` 后，测试导出只含指定会话且排除旧调用的 ZIP，再用正式离线 reader 查询：新调用正文可读，旧调用和其他会话的正文引用均已裁掉。

投递用例分别丢弃持久化前、后的 ACK，重试后核对同一目标 Run。验签用例覆盖签名后篡改正文、更换公钥、错代次、错误接收方和冒用投递签名。离线用例将原始签名包导入新库重新验签，并从九种交接选择和两种服务端 stdio 选择中读回相应证据。
