# 执行归因研究

[English](README.md) | [中文论文](paper/paper-zh.md) | [English manuscript](paper/paper-en.md)

本目录提供 ARM64 归因实验的中英文论文源码、画图代码和经过筛选的计数材料。原始留出集、开封后的真实任务回归和受控产品夹具分别计算。

## 本地复算

在本目录使用 Python 3.11 或更高版本：

```sh
shasum -a 256 -c SHA256SUMS
python3 -IB verify_controls.py
```

- [固定预算对照](inputs/fixed-budgets.json) 分开记录两轮实验：编码 A/B/B/A 中每轮 ENOENT 留存从 2,353 提升到 12,288；短批与四槽 A/B/C/C/B/A 中普通成功读取留存依次为 89.67%、93.56%、100%，所有组都使用新版 ENOENT 编码。
- [Claude 进程损失复算](inputs/recount.json) 保留原始 P01–P40 子集：95/145 归对调用，87/145 归对启动。[复算脚本](inputs/recount.py) 使用单独归档的冻结预测与评分账本。
- wire13 保存对应区组的 CPU、输出字节和 1 MiB 洪泛计数。先对每组求比值，再计算中位数。

排版需要 Python 3.12、pypandoc-binary 1.17、ReportLab 5.1.3、PyMuPDF 2.2 和 Tectonic 0.17.0 及其 TeX 资源。可通过 `FIGURE_CJK` 为中文图表指定支持对应字形的字体。

```sh
O="$(mktemp -d)"
python3 -IB paper/build.py inputs/figure-metrics.json "$O"
python3 -IB paper/check.py "$O/en/beyond-process-trees-en.pdf" "$O/rendered"
python3 -IB paper/check.py "$O/zh/beyond-process-trees-zh.pdf" "$O/rendered"
```

本目录可复现图表和所列汇总值，逐条独立评分使用另行交付的离线账本。公开候选材料不存放私人提示词、项目、凭据或原始主机日志。
