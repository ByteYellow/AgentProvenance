# 常驻执行器回执验收

[English](../../validation/a2-resident.md)

受控调用方在私有 stdio、CDP 或 Jupyter shell 通道上观察实际请求和回复。它记录会话、通道代次、请求 ID、发送与接收时间，以及两段内容的摘要。用接收方单独确认的摘要批准本次观察。一个 `bound` 关系连接工具调用与这一份回包；同一执行器的其他操作各自取证。

```sh
agentprov telemetry resident-ipc --run "$RUN" --observation "$OBSERVATION" --observer-sha256 "$DIGEST"
agentprov telemetry correlations --run "$RUN" --event "$EVENT" --json
```

macOS ARM64 阶段验收使用同一份构建：两个 IPC 请求交错并逆序回复；Chrome 通过独立 CDP pipe 返回版本；Jupyter kernel 返回实际运算结果。完整 ZIP 读出原归属，移除支撑记录后对应关系降为未知。旧库升级保留既有调用、上下文、图边和内容对象。本地观察的批准记录留在接收库；仅导入 Bundle 的读者按保留证据重新判断。

复跑入口见 [英文验收说明](../../validation/a2-resident.md#real-acceptance-on-macos-arm64)。日志和 ZIP 保存在命令的 `--out` 目录中。最终 Linux ARM64 证据与本次 macOS 回包验证分开记录。

## Linux ARM64：Jupyter 文件写入

这条路径覆盖受控 ipykernel 的同步单元格写入。内核适配器在 `do_execute` 入口读取实际 Shell 请求标识和代码摘要。独立的 `strace -ff -yy` 记录同一内核线程的进入、退出标记，以及排他创建文件、写入和关闭对应文件描述符的结果。验收程序另外读回文件核对摘要。归属依据是 Shell 请求、代码摘要和内核进程出生身份。

```sh
python3 -B scripts/accept_resident_jupyter.py --binary "$AGENTPROV" --out "$NEW_OUT"
```

在装有 `strace` 和 ipykernel 6.29.5 的 Linux ARM64 环境运行。用例包含两个同时在途的 Shell 请求，以及第二个请求执行时的后台线程写入。两次前台写入各归其主；后台写入保留在原始轨迹。验收同时检查错配回执、查询及选择性 ZIP 裁掉证据后的降级。用 `--capture` 和 `--capture-sha256` 可重验同一份采集。原始轨迹和 multipart 帧留在本地私有目录。
