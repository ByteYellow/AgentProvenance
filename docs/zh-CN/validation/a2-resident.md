# 常驻执行器回执验收

[English](../../validation/a2-resident.md)

受控调用方在私有 stdio、CDP 或 Jupyter shell 通道上观察实际请求和回复。它记录会话、通道代次、请求 ID、发送与接收时间，以及两段内容的摘要。用接收方单独确认的摘要批准本次观察。一个 `bound` 关系连接工具调用与这一份回包；同一执行器的其他操作各自取证。

```sh
agentprov telemetry resident-ipc --run "$RUN" --observation "$OBSERVATION" --observer-sha256 "$DIGEST"
agentprov telemetry correlations --run "$RUN" --event "$EVENT" --json
```

macOS ARM64 阶段验收使用同一份构建：两个 IPC 请求交错并逆序回复；Chrome 通过独立 CDP pipe 返回版本；Jupyter kernel 返回实际运算结果。完整 ZIP 读出原归属，移除支撑记录后对应关系降为未知。旧库升级保留既有调用、上下文、图边和内容对象。本地观察的批准记录留在接收库；仅导入 Bundle 的读者按保留证据重新判断。

复跑入口见 [英文验收说明](../../validation/a2-resident.md#real-acceptance-on-macos-arm64)。日志和 ZIP 保存在命令的 `--out` 目录中。最终 Linux ARM64 证据与本次 macOS 回包验证分开记录。
