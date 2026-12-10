# v1.1.0 x86_64 验收与抽查汇总

[English](README.md)

记录日期：2026-12-10，目标分支 `release/v1.1.0-review`。测试环境为 AMD Ryzen 5 7500F（`x86_64`）宿主机 WSL2（`6.18.33.2-microsoft-standard-WSL2`，Go 1.26.11）及 Ubuntu 24.04.5 LTS KVM 虚拟机（`6.8.0-149-generic x86_64`，4 vCPU / 4 GiB 内存，K3s `v1.36.4+k3s1` Ready，Docker active）。

机器可读汇总见 [report.json](report.json)。

## 发现并修复的 x86_64 P0 阻断

- 初测 `83b735a88e4e` 在真实 Linux `6.8.0-149-generic x86_64` KVM 中加载 `sensorbpf_x86_bpfel.o` 时触发 BPF 验证器栈超限：`handle_openat2` 合并栈深 544 字节（超出 512 字节上限）。
- 已在 `bbc16cc` 中将 `emit_open` 内的 `struct syscall_ctx` 移至每 CPU 临时表 `open_scratch`，给 `bpf_loop` 回调增加 8 字节栈包装 `check_path_ctx` 及边界寄存器屏障，并重新生成 `sensorbpf_x86_bpfel.{go,o,o.gz}`（ARM64 侧随后在 `ac2b406` 同步完成）。

## 验收与抽查结果

| 维度 | 结果 | 关键实测指标 |
| --- | --- | --- |
| CI 与发行包门禁（`linux/amd64`） | 通过 | `bbc16cc` CI（`#48549647596`）与 `1ba2379` CI（`#48552208841`）全绿；全量 Go `-race`、无 Go 验包 `accept_release.py`、Python SDK wheel（`25/25` + `5/5`）、Demo 站点 Playwright（`20/20`）通过 |
| 固定大仓四槽工作区读取留存（KVM） | 通过 | 4 并发进程 × 512 包：`36,864 / 36,864` 成功打开留存（**100%**），`open_batches=2,451`，`data_bytes=5,793,055`（每条 **157.15 B**，相对未压缩 `62.1 MB` 压缩 **10.7×**），`byte_budget_excluded=0`、`ring_loss=0`、`codec_errors=0` |
| 1 MiB 环形缓冲洪泛保护（KVM） | 通过 | `--ring-buffer-mib 1` + 2 路并发读洪泛下，**`600 / 600` 关键写事件 0 丢失**（耗时 `0.113s`） |
| Live eBPF / OpenSSL / TLS / 审计（KVM） | 通过 | 25/25 探针挂载；OpenSSL 32 路并发 0 丢弃、TLS 自动发现（`1/1`，6ms 挂载）、80/80 并发 syscall 结果、优雅停机排空、14/14 相邻与 6/6 混合 AppArmor/seccomp 审计全过 |
| v1.1 归因链路与架构边界 | 通过 | A2 IPC、A3 外部 MCP 与 `get_attribution`、A4 Python/Go T2 `--local-pin`（`2/2 + 2/2`）、A5 Pydantic AI（`2/2 bound` / `2/2 ambiguous`，Playwright 离线页）、Codex observer（`8/8`）+ `codexexec`（`4/4`）、签名交付（`21/21`）、Node `libuv` uprobe x86 降级边界（仅支持 ARM64）全过 |
| 真实客户端抽查（共 2 场） | 通过 | Claude Code（`run-0295c1b7ee23`，`CLEAN`，`15/15` 全关联，`intent_mismatches=0`）+ Codex CLI `0.175.0`（`run-8ccc93ba4047`，`CLEAN`，`10/10` 全关联，`intent_mismatches=0`）。研究级 60 场全量矩阵按计划延后，不与本次抽查混记。 |

私有会话原文、API Key 与原始主机日志均留在本地私有目录，不进入仓库。
