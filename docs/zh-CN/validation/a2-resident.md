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

## Linux ARM64：Chromium 下载文件发布

接收方使用自己控制的 Chromium CDP 管道，每次下载使用独立目标和唯一的导航 URL。保留原始 `Page.navigate` 请求和回复、`allowAndName` 设置、下载标识及完成事件。Linux `strace` 独立记录浏览器进程内成功的 `renameat`。验证查询核对会话和命令、URL、frame、GUID、目标路径、字节数和进程出生身份；结果 `resident_file_publish` 表示下载文件已发布，不把重命名记作写入系统调用。

用例让两次工具导航同时在途，并由另一个页面触发不属于工具调用的下载。前两笔关联各自的文件发布结果，后台下载保留独立记录但不建工具边。选区移除任一调用正文或内核见证时，仅对应的边降级。

实跑使用已有 Chromium AppArmor 配置，并保持浏览器 sandbox 启用。采集端须在只有回环接口的网络命名空间内运行，使用本次独享的 cgroup 和私有可写临时目录。

```sh
python3 -B scripts/capture_resident_browser.py --chromium "$CHROMIUM" \
  --cgroup "$TEST_CGROUP" --out "$CAPTURE"
python3 -B scripts/accept_resident_browser.py --capture "$CAPTURE" \
  --capture-sha256 "$MANIFEST_SHA256" --binary "$AGENTPROV" --out "$NEW_OUT"
```

第二步只读已封存的采集，不启动 Chromium。采集时独立保存 `SHA256SUMS` 的摘要。该规则适用于独占目标的下载导航；普通点击、共享目标及浏览器网络行为仍需要各自的操作级证据。
