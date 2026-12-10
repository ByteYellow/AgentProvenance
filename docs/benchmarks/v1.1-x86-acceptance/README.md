# v1.1.0 x86_64 Acceptance & Spot-Check Summary

[中文](README.zh-CN.md)

Recorded on 2026-12-10 against `release/v1.1.0-review` on an AMD Ryzen 5 7500F (`x86_64`) WSL2 host (`6.18.33.2-microsoft-standard-WSL2`, Go 1.26.11) and an Ubuntu 24.04.5 LTS KVM guest (`6.8.0-149-generic x86_64`, 4 vCPU / 4 GiB RAM, K3s `v1.36.4+k3s1` Ready, Docker active).

Machine-readable summary: [report.json](report.json).

## P0 Blocker Found and Fixed

- Initial Linux `6.8.0-149-generic x86_64` KVM loading of `83b735a88e4e` failed BPF verification in `handle_openat2` (`combined stack size of 2 calls is 544. Too large`).
- Fixed in `bbc16cc` by moving `emit_open`'s `struct syscall_ctx` into a per-CPU scratch map (`open_scratch`), wrapping the `bpf_loop` context in an 8-byte stack struct (`check_path_ctx`), adding register barriers before path bounds checks, and regenerating `sensorbpf_x86_bpfel.{go,o,o.gz}` (subsequently synced for ARM64 in `ac2b406`).

## Verification Results

| Area | Result | Key Metrics |
| --- | --- | --- |
| CI & Portable Release (`linux/amd64`) | PASS | `bbc16cc` CI (`#48549647596`) & `1ba2379` CI (`#48552208841`) green; Go `-race` all packages, `accept_release.py`, Python SDK wheel (`25/25` + `5/5`), Demo site Playwright (`20/20`) |
| 4-Slot Workspace Read Retention (KVM) | PASS | `36,864 / 36,864` opens retained (**100%**), `open_batches=2,451`, `data_bytes=5,793,055` (`157.15 B/open`, 10.7x vs `62.1 MB` uncompressed), `byte_budget_excluded=0`, `ring_loss=0`, `codec_errors=0` |
| 1 MiB Ring-Buffer Flood (KVM) | PASS | `600 / 600` critical write opens captured (`critical_loss=0`, `0.113s`) under concurrent read flood |
| Live eBPF / OpenSSL / TLS / Audit (KVM) | PASS | 25/25 probes attached; 32-way concurrent OpenSSL (0 drops), TLS auto-discovery (`1/1`, 6ms attach), 80/80 syscall outcomes, shutdown drain, 14/14 adjacent + 6/6 mixed AppArmor/seccomp audit |
| v1.1 Attribution Chains & Boundaries | PASS | A2 IPC, A3 MCP + `get_attribution`, A4 Python/Go T2 `--local-pin` (`2/2 + 2/2`), A5 Pydantic AI (`2/2 bound`, `2/2 ambiguous`, offline Playwright), Codex observer (`8/8`) + `codexexec` (`4/4`), `accept_derived_view` (`21/21`), Node `libuv` x86 graceful degradation (ARM64-only probe) |
| Real Client Spot-Checks (2 runs) | PASS | Claude Code (`run-0295c1b7ee23`, `CLEAN`, `15/15` correlated, `intent_mismatches=0`) + Codex CLI `0.175.0` (`run-8ccc93ba4047`, `CLEAN`, `10/10` correlated, `intent_mismatches=0`). Full 60-run research matrix remains deferred per plan. |

Private transcripts, API keys, and raw host logs are excluded from this repository.
