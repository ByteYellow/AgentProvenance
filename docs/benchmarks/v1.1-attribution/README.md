# Execution attribution research

[中文](README.zh-CN.md) | [English manuscript](paper/paper-en.md) | [中文论文](paper/paper-zh.md)

This directory contains the source and compact, deidentified data for the ARM64 attribution figures and selected control summaries. Read the full methods, separate cohorts and limitations in the manuscript. The original held-out results are historical; the opened-cohort regression and product fixtures have separate denominators.

## Recompute locally

Run in this directory with Python 3.11 or later. The first two commands use only the checked-in inputs:

```sh
shasum -a 256 -c SHA256SUMS
python3 -IB verify_controls.py
```

- [Fixed budgets](inputs/fixed-budgets.json) separates the encoding A/B/B/A experiment (2,353 to 12,288 ENOENT records per run) from the later short-batch/four-slot A/B/C/C/B/A trial (89.67%, 93.56% and 100% ordinary opens). The latter starts with the new ENOENT encoding.
- [Claude process loss ledger](inputs/recount.json) preserves the original P01–P40 process subset (95/145 correct Call, 87/145 correct Launch). Its [recount script](inputs/recount.py) expects the separately archived original prediction locks and grade ledger.
- The wire13 rows contain the paired CPU and wire byte observations and the 1 MiB flood counts. Median ratios are computed within pairs before aggregation.

To rebuild both illustrated manuscripts, use Python 3.12, pypandoc-binary 1.17, ReportLab 5.1.3, PyMuPDF 2.2, Tectonic 0.17.0 and its TeX bundle. The Chinese figures use Arial Unicode or a compatible local font supplied with `FIGURE_CJK`.

```sh
O="$(mktemp -d)"
python3 -IB paper/build.py inputs/figure-metrics.json "$O"
python3 -IB paper/check.py "$O/en/beyond-process-trees-en.pdf" "$O/rendered"
python3 -IB paper/check.py "$O/zh/beyond-process-trees-zh.pdf" "$O/rendered"
```

The small inputs reproduce figures and selected aggregates. Row-level independent scoring uses the separately delivered offline study archive. The compact source kit contains no prompts, private repositories, provider credentials, or original host logs.
