"""Build the shared demo library as a preview or an approved release website."""
import argparse
import base64
import gzip
import hashlib
import json
import os
import re
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[1]
READER = BASE.parent / "v1.0-reader"
sys.path.insert(0, str(BASE))
sys.path.insert(0, str(READER))
from featured_cards import browser_card, investigation_card, team_card
from graph_navigation import refresh_graph_navigation
from compose import compose_reader, reader_tool
from workspace_card import workspace_card


def refresh_reader(root, production=False, *, legacy_navigation=True):
    inventory = json.loads((root / "export-inventory.json").read_text())
    if inventory.get("signed") is not False or inventory.get("delivery_mode", "reading") != "reading":
        raise ValueError("Reader refresh requires an unsigned reading copy")
    catalog = json.loads(base64.b64decode(re.search(r'"([A-Za-z0-9+/=]+)"', (root / "assets/catalog.js").read_text()).group(1)))

    def saved(ref):
        text = (root / ref["path"].replace(".json.gz", ".js")).read_text()
        return json.loads(gzip.decompress(base64.b64decode(re.search(r',"([A-Za-z0-9+/=]+)"', text).group(1))))

    if legacy_navigation:
        refresh_graph_navigation(root, catalog, saved)
    run = next(iter(catalog["runs"]))
    compose_reader(root, run, production)
    inventory["files"] = [
        {"path": str(p.relative_to(root)), "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        for p in sorted(root.rglob("*")) if p.is_file() and p.name != "export-inventory.json"
    ]
    inventory["bytes_excluding_inventory"] = sum(item["bytes"] for item in inventory["files"])
    inventory["reader_build" if production else "ui_review"] = {"formal_ui_approval": "approved"}
    (root / "export-inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")


def extract_reader(source, root):
    with zipfile.ZipFile(source) as archive:
        for info in archive.infolist():
            path = Path(info.filename)
            if path.is_absolute() or ".." in path.parts or "\\" in info.filename:
                raise ValueError("Invalid archive path")
        archive.extractall(root)


def add_x86_recordings(target, production):
    directory = REPO / "docs/benchmarks/v1.0-x86-completion/replays"
    manifest = json.loads((directory / "manifest.json").read_text())
    artifacts = {a["file"]: a for a in manifest["artifacts"] if a["delivery_mode"] == "reading"}
    sources = []
    for case in manifest["cases"]:
        name = "x86-" + case["id"]
        source = directory / case["reading"]
        artifact = artifacts[case["reading"]]
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if digest != artifact["sha256"] or artifact["run_id"] != case["run_id"]:
            raise ValueError(f"Invalid x86 replay: {name}")
        root = target / "recordings" / name
        extract_reader(source, root)
        refresh_reader(root, production, legacy_navigation=False)
        dest = target / "downloads" / (name + ".zip")
        shutil.copy2(source, dest)
        sources.append({"name": name, "run_id": case["run_id"], "source": str(source.relative_to(REPO)),
                        "sha256": digest, "reading_copy": str(dest.relative_to(target)), "reading_copy_sha256": digest})
    return sources


def build_home_pages(target, archive_root):
    """Render the single-source Apple homepage with build-time real-shard excerpts."""
    browser, png = browser_card(target / "current/browser")
    browser["png"]["asset"] = "refined-media/featured-browser.png"
    cards = {
        "investigation": investigation_card(target / "current/investigation"),
        "workspace": workspace_card(target / "current/workspace"),
        "browser": browser,
        "team": team_card(archive_root),
    }
    media_dir = target / "refined-media"
    media_dir.mkdir(exist_ok=True)
    for asset in sorted((BASE / "media").glob("*.png")):
        shutil.copy2(asset, media_dir / asset.name)
    (target / browser["png"]["asset"]).write_bytes(png)

    shutil.copy2(BASE / "home.css", target / "home.css")
    shutil.copy2(BASE / "home.js", target / "home.js")
    brand_dir = target / "brand"
    brand_dir.mkdir(exist_ok=True)
    for asset in sorted((REPO / "docs/assets/brand").iterdir()):
        if asset.is_file():
            shutil.copy2(asset, brand_dir / asset.name)
    for name in ("index.html", "original-ref.jpg"):
        shutil.copy2(BASE / "brand" / name, brand_dir / name)
    data = json.dumps(cards, separators=(",", ":")).replace("<", "\\u003c")
    catalog_dir = archive_root.relative_to(target)
    catalog_base = catalog_dir.as_posix() + "/" if catalog_dir.parts else ""
    template = ((BASE / "index.html").read_text()
                .replace("__CATALOG_BASE__", catalog_base)
                .replace("__FEATURED_CARD_JSON__", data))
    (target / "index.html").write_text(template)
    # Sync unified subpage stylesheet and inject transparent favicon + AP mark into hosted subpages
    demo_css_src = REPO / "internal/cli/demo_ui/demo.css"
    for css_dest in (target / "demos/demo.css", archive_root / "demos/demo.css"):
        if css_dest.parent.exists():
            shutil.copy2(demo_css_src, css_dest)

    ap_mark_svg = (
        '<svg class="ap-mark" viewBox="287 276 450 348" height="22" role="img" aria-label="AgentProvenance mark">'
        '<path fill="#3e84f3" d="M 453.9 284 L 472.9 284 L 545.8 434.4 A 46.2 46.2 0 0 0 496.2 478.2 L 463.5 408 L 422.5 496.5 L 467 496.5 L 496 558.5 L 393.7 558.5 L 366.8 616 L 292.7 616 Z"/>'
        '<path fill="#1a1a1c" d="M 497.8 284 L 616 284 A 113.8 113.75 0 0 1 616 511.5 L 576.6 511.5 A 46.2 46.2 0 0 0 576.6 449.5 L 611 449.5 A 53.2 52 0 0 0 611 345.5 L 527.8 345.5 Z M 512 515.4 A 46.2 46.2 0 0 0 576.6 511.5 L 578 511.5 L 578 616 L 512 616 Z"/>'
        '<circle cx="542.3" cy="480.5" r="31.2" fill="#3e84f3"/></svg>'
    )

    def subpage_section(rel_from_lang):
        if rel_from_lang == "library.html" or rel_from_lang.startswith("demos/"):
            return "demos"
        if rel_from_lang == "guides/capabilities.html":
            return "arch"
        if rel_from_lang in (
            "guides/execution-attribution.html",
            "guides/harness-attribution.html",
            "guides/graph.html",
            "guides/derived-evidence.html",
        ):
            return "attr"
        if rel_from_lang in (
            "guides/runtime-adapters.html",
            "guides/python.html",
            "guides/ai-tools.html",
            "guides/workspace.html",
            "guides/browser-context.html",
            "guides/notebook-context.html",
            "guides/falco.html",
            "guides/gvisor-seccheck.html",
            "guides/deployment.html",
        ):
            return "integrations"
        return "docs"


    def extra_library_sections(language):
        is_en = language == "en"
        play_svg = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m5 3 7 5-7 5Z"></path></svg>'
        check_svg = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m3 8 3 3 7-7"></path></svg>'
        browser_svg = '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M7 6.5h.01M10 6.5h.01M13 6.5h.01"/></svg>'
        nb_svg = '<svg viewBox="0 0 24 24"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>'
        ws_svg = '<svg viewBox="0 0 24 24"><path d="M4 5h6l2 2h8v12H4z"/><path d="M9 13h6"/></svg>'
        cpu_svg = '<svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>'

        open_lbl = "Open workbench" if is_en else "打开工作台"
        verified_lbl = "Verified" if is_en else "已验证"
        dl_lbl = "Download ZIP" if is_en else "下载离线包"
        doc_lbl = "Read guide" if is_en else "阅读指南"

        native_cards = [
            (
                browser_svg,
                "Browser · detailed" if is_en else "Browser · 完整档",
                "Browser · screenshots & HAR" if is_en else "Browser · 完整截图与 HAR 实录",
                "Page navigation, clicks, text reads, inline PNG screenshot and structured HAR network traffic tied to OS processes." if is_en
                else "网页导航、点击、文本读取、内联 PNG 截图预览与格式化 HAR 网络记录，并关联宿主 OS 进程。",
                f"../current/browser/{language}/index.html?live=0&amp;detail=summary&amp;run=run-da25e015ca1f&amp;view=native",
                f"guides/browser-context.html",
                doc_lbl,
                False,
            ),
            (
                browser_svg,
                "Browser · basic" if is_en else "Browser · 轻量档",
                "Browser · metadata-only preset" if is_en else "Browser · 轻量元数据档对比",
                "Lightweight capture preset retaining browser navigation and request identities without full PNG/HAR payloads." if is_en
                else "对比仅留存导航与请求元数据的轻量采集档，不含完整 PNG 截图与 HAR 正文。",
                f"../recordings/browser-basic/{language}/index.html?live=0&amp;view=native",
                f"guides/browser-context.html",
                doc_lbl,
                False,
            ),
            (
                nb_svg,
                "Notebook · detailed" if is_en else "Notebook · 完整档",
                "Notebook · Jupyter cells & outputs" if is_en else "Notebook · Jupyter 单元格与执行输出",
                "Real Claude task capturing Jupyter cell code inputs, execution outputs, and kernel message lineage." if is_en
                else "真实 Claude 任务中的 Jupyter 单元格代码输入、执行输出与 Kernel 消息谱系。",
                f"../recordings/notebook-detailed/{language}/index.html?live=0&amp;view=native",
                f"guides/notebook-context.html",
                doc_lbl,
                False,
            ),
            (
                nb_svg,
                "Notebook · basic" if is_en else "Notebook · 轻量档",
                "Notebook · compact retention preset" if is_en else "Notebook · 轻量元数据留存",
                "Jupyter request metadata and cell execution summary for low-overhead continuous capture." if is_en
                else "低开销持续采集下的 Jupyter 请求元数据与单元格执行摘要。",
                f"../recordings/notebook-basic/{language}/index.html?live=0&amp;view=native",
                f"guides/notebook-context.html",
                doc_lbl,
                False,
            ),
            (
                ws_svg,
                "Workspace" if is_en else "受控工作区",
                "Workspace · concurrent write & conflict" if is_en else "受控工作区 · 并发冲突与版本链",
                "Revision increments, rejected conflict receipt (conflict -> reread), file hashes and committed artifact chain." if is_en
                else "完整展示版本递增、冲突拒绝回执（conflict → reread）、文件哈希与最终写入产物链。",
                f"../current/workspace/{language}/index.html?live=0&amp;detail=summary&amp;run=run-w01-445a3a164ae14723b82f90634cff96f5&amp;lens=file-artifact&amp;view=workspace",
                f"guides/workspace.html",
                doc_lbl,
                False,
            ),
            (
                ws_svg,
                "Investigation" if is_en else "调查对比",
                "Task investigation · before vs after" if is_en else "修复前后对比 · 受限访问归因",
                "Compare two runs side by side across files, processes and restricted access hits after removing noisy diagnostics." if is_en
                else "同一任务修复前后对比：追踪测试全过却触发受限访问的诊断步骤与文件差异。",
                f"../current/investigation/{language}/index.html?live=0&amp;detail=summary&amp;run=run-3bfc6838a9c6&amp;compare_a=run-860466af8a9a&amp;compare_b=run-3bfc6838a9c6&amp;compare_dim=files",
                f"guides/execution-attribution.html",
                doc_lbl,
                False,
            ),
            (
                cpu_svg,
                "Execution" if is_en else "跨环境执行",
                "Native matrix · execution handoff" if is_en else "原生执行矩阵 · 跨环境交接回执",
                "Cross-environment execution handoff ledger linking tool invocations, remote attempts and receipt recovery." if is_en
                else "跨环境执行交接账本，完整核对来源调用、执行尝试与宿主回执恢复。",
                f"../current/execution/{language}/index.html?live=0&amp;detail=summary&amp;run=run-ce9d7ca0a2af",
                f"guides/execution-handoff.html",
                doc_lbl,
                False,
            ),
        ]

        x86_cards = [
            (
                cpu_svg,
                "Linux x86 · Claude",
                "Claude controlled workspace" if is_en else "Claude 受控工作区实录",
                "Follow Read / Edit / Write / Bash receipts, input revisions, version increments and final files on Linux x86_64." if is_en
                else "在 Linux x86_64 上沿 Read / Edit / Write / Bash 核对输入版本、版本递增与最终产物。",
                f"../recordings/x86-workspace-harness/{language}/index.html?live=0",
                "../downloads/x86-workspace-harness.zip",
                dl_lbl,
                True,
            ),
            (
                browser_svg,
                "Linux x86 · Browser",
                "Browser with native OS sensor" if is_en else "Browser + 原生内核 Sensor",
                "Concurrent browser page operations correlated with Linux OS processes and 3 retained HAR captures." if is_en
                else "并发页面操作、Linux 宿主进程归属关联与 3 份完整保存的 HAR 网络记录。",
                f"../recordings/x86-browser-sensor-on/{language}/index.html?live=0",
                "../downloads/x86-browser-sensor-on.zip",
                dl_lbl,
                True,
            ),
            (
                browser_svg,
                "Linux x86 · Browser",
                "Browser crash & recovery (2 generations)" if is_en else "Browser 中断恢复两代会话",
                "Compare two browser generations across a crash boundary; unfinished operations remain honestly marked unknown." if is_en
                else "对比中断前后两代浏览器会话，未完成操作诚实保留为 unknown，绝不伪造成功。",
                f"../recordings/x86-browser-crash-recovery/{language}/index.html?live=0",
                "../downloads/x86-browser-crash-recovery.zip",
                dl_lbl,
                True,
            ),
            (
                cpu_svg,
                "Kata / QEMU",
                "Kata / QEMU · Claude workspace" if is_en else "Kata / QEMU · Claude 工作区",
                "Full Claude controlled workspace recording inside an isolated Kata / QEMU virtualized Linux guest." if is_en
                else "同类 Claude 工作区任务在 Kata / QEMU 虚拟化 Guest 内的完整取证与归因。",
                f"../recordings/x86-kata-harness/{language}/index.html?live=0",
                "../downloads/x86-kata-harness.zip",
                dl_lbl,
                True,
            ),
            (
                cpu_svg,
                "Kata / QEMU",
                "First Kata guest boot identity" if is_en else "Kata 首次启动 Guest 身份",
                "Initial virtualized guest boot identity, generation marker and kernel execution records." if is_en
                else "首次启动 Guest 身份、代次标记与内核执行记录。",
                f"../recordings/x86-kata-boot-1/{language}/index.html?live=0",
                "../downloads/x86-kata-boot-1.zip",
                dl_lbl,
                True,
            ),
            (
                cpu_svg,
                "Kata / QEMU",
                "Rebuilt Kata guest generation" if is_en else "Kata 重建后 Guest 身份",
                "Distinct guest generation created after VM rebuild, isolated cleanly from the initial boot." if is_en
                else "重建虚拟机后形成独立 Guest 代次，与首次启动严格隔离。",
                f"../recordings/x86-kata-boot-2/{language}/index.html?live=0",
                "../downloads/x86-kata-boot-2.zip",
                dl_lbl,
                True,
            ),
            (
                ws_svg,
                "Kata / QEMU",
                "Kata workspace revisions & receipts" if is_en else "Kata 工作区版本与回执",
                "Controlled workspace revision contract operations and signed receipts captured inside Kata." if is_en
                else "受控任务在 Kata 虚拟化边界内的工作区版本契约操作与回执记录。",
                f"../recordings/x86-kata-contract/{language}/index.html?live=0",
                "../downloads/x86-kata-contract.zip",
                dl_lbl,
                True,
            ),
        ]

        def render_cards(items):
            out = []
            for sym, cat, title, desc, href, sec_href, sec_lbl, is_dl in items:
                dl_attr = " download" if is_dl else ""
                arrow = "↓" if is_dl else "↗"
                out.append(
                    f'<article class="demo-card">'
                    f'<div class="card-top"><span class="demo-symbol" aria-hidden="true">{sym}</span>'
                    f'<span class="category">{cat}</span>'
                    f'<span class="verified">{check_svg}{verified_lbl}</span></div>'
                    f'<h3>{title}</h3><p>{desc}</p>'
                    f'<div class="card-actions"><a class="button primary" href="{href}">{play_svg}{open_lbl}</a>'
                    f'<a class="text-link" href="{sec_href}"{dl_attr}>{sec_lbl} <span aria-hidden="true">{arrow}</span></a></div>'
                    f'</article>'
                )
            return "".join(out)

        s1_title = "Browser, Notebook &amp; Workspace" if is_en else "Browser、Notebook 与受控工作区"
        s1_sub = "Inspect browser screenshots, HAR traffic, Jupyter cells and workspace revision conflicts." if is_en else "直接核对浏览器截图、HAR 流量、Jupyter 单元格与工作区并发冲突。"
        s2_title = "Linux x86 &amp; Kata / QEMU Recordings" if is_en else "Linux x86 与 Kata / QEMU 实录合集"
        s2_sub = "7 standalone Linux x86_64 native sensor and Kata VM runs with offline ZIP downloads." if is_en else "7 份 Linux x86_64 原生内核 Sensor 与 Kata 虚拟机独立实录，均附离线只读 ZIP。"

        f_all = "All" if is_en else "全部"
        f_bnw = "Browser &amp; Notebook" if is_en else "Browser 与工作区"
        f_x86 = "Linux x86 &amp; Kata" if is_en else "Linux x86 与 Kata"
        f_core = "Core runs" if is_en else "核心执行记录"
        f_eval = "Evaluators" if is_en else "外部评估器"
        filter_bar = (
            '<div class="lib-filter-bar" role="tablist" aria-label="Filter demos">'
            f'<button type="button" class="lib-filter-pill on" data-lib-filter="all" aria-selected="true">{f_all} <span class="cnt">28</span></button>'
            f'<button type="button" class="lib-filter-pill" data-lib-filter="native" aria-selected="false">{f_bnw} <span class="cnt">7</span></button>'
            f'<button type="button" class="lib-filter-pill" data-lib-filter="x86" aria-selected="false">{f_x86} <span class="cnt">7</span></button>'
            f'<button type="button" class="lib-filter-pill" data-lib-filter="core" aria-selected="false">{f_core} <span class="cnt">12</span></button>'
            f'<button type="button" class="lib-filter-pill" data-lib-filter="eval" aria-selected="false">{f_eval} <span class="cnt">2</span></button>'
            '</div>'
            '<script>(function(){var b=document.querySelectorAll("[data-lib-filter]");if(!b.length)return;'
            'b.forEach(function(btn){btn.addEventListener("click",function(){var k=btn.dataset.libFilter;'
            'var map={native:document.getElementById("archive"),x86:document.getElementById("x86-archive"),'
            'core:document.querySelector("section[aria-labelledby=replays-heading]"),'
            'eval:document.querySelector("section.evaluators")};'
            'b.forEach(function(x){var on=x===btn;x.classList.toggle("on",on);x.setAttribute("aria-selected",String(on));});'
            'Object.keys(map).forEach(function(m){if(map[m])map[m].hidden=(k!=="all"&&k!==m);});});});})();</script>'
        )
        return (
            filter_bar
            + f'<section id="archive" aria-labelledby="native-archive-heading" style="margin-bottom:36px">'
            + f'<div class="section-heading"><h2 id="native-archive-heading">{s1_title} <span class="count">{len(native_cards)}</span></h2><span>{s1_sub}</span></div>'
            + f'<div class="demo-grid">{render_cards(native_cards)}</div></section>'
            + f'<section id="x86-archive" aria-labelledby="x86-archive-heading" style="margin-bottom:36px">'
            + f'<div class="section-heading"><h2 id="x86-archive-heading">{s2_title} <span class="count">{len(x86_cards)}</span></h2><span>{s2_sub}</span></div>'
            + f'<div class="demo-grid">{render_cards(x86_cards)}</div></section>'
        )

    def polish_subpage(path, language):
        rel_brand = os.path.relpath(target / "brand", path.parent).replace(os.sep, "/")
        lang_root = target / language
        rel_lang_root = os.path.relpath(lang_root, path.parent).replace(os.sep, "/")
        prefix = "" if rel_lang_root == "." else rel_lang_root + "/"
        rel_from_lang = path.relative_to(lang_root).as_posix()
        other_lang = "zh-CN" if language == "en" else "en"
        other_path = target / other_lang / rel_from_lang
        if other_path.exists():
            alt_href = os.path.relpath(other_path, path.parent).replace(os.sep, "/")
        else:
            alt_href = os.path.relpath(target / other_lang / "index.html", path.parent).replace(os.sep, "/")

        txt = path.read_text(encoding="utf-8")
        if 'rel="icon"' not in txt and "</head>" in txt:
            icons = (
                f'<link rel="icon" href="{rel_brand}/favicon.svg" type="image/svg+xml">'
                f'<link rel="icon" href="{rel_brand}/favicon-32.png" sizes="32x32" type="image/png">'
            )
            txt = txt.replace("</head>", icons + "</head>", 1)

        if '<header class="demo-header">' in txt:
            sec = subpage_section(rel_from_lang)
            is_en = language == "en"
            labels = {
                "demos": ("Demos", "示例库"),
                "arch": ("Architecture", "架构与能力"),
                "attr": ("Attribution", "执行归因"),
                "integrations": ("Integrations", "接入指南"),
                "docs": ("Docs", "文档"),
            }
            crumb_txt = labels[sec][0 if is_en else 1]
            def nav_item(key, href):
                lbl = labels[key][0 if is_en else 1]
                cls = ' class="active" aria-current="page"' if key == sec else ""
                return f'<a href="{prefix}{href}"{cls}>{lbl}</a>'

            home_href = f"{prefix}index.html"
            install_lbl = "Install" if is_en else "安装"
            alt_lbl = "中文" if is_en else "EN"
            nav_aria = "Primary navigation" if is_en else "主导航"
            brand_aria = "AgentProvenance Home" if is_en else "AgentProvenance 首页"

            unified_header = (
                '<header class="demo-header"><div class="demo-header-in">'
                '<div class="demo-brand-group">'
                f'<a class="brand" aria-label="{brand_aria}" href="{home_href}">'
                f'{ap_mark_svg}<h1><b>Agent</b>Provenance</h1></a>'
                f'<span class="demo-crumb">{crumb_txt}</span>'
                '</div>'
                f'<nav class="demo-capsule" aria-label="{nav_aria}">'
                f'{nav_item("demos", "library.html")}'
                f'{nav_item("arch", "guides/capabilities.html")}'
                f'{nav_item("attr", "guides/execution-attribution.html")}'
                f'{nav_item("integrations", "guides/runtime-adapters.html")}'
                f'{nav_item("docs", "guides/start.html")}'
                '<a href="https://github.com/ByteYellow/AgentProvenance" target="_blank" rel="noopener noreferrer">GitHub</a>'
                '</nav>'
                '<div class="demo-header-right">'
                f'<a class="demo-lang-pill" href="{alt_href}" hreflang="{other_lang}" lang="{other_lang}">{alt_lbl}</a>'
                f'<a class="demo-install-btn" href="{home_href}#install">{install_lbl}</a>'
                '</div></div>'
                '</header>'
            )
            txt = re.sub(r'<header class="demo-header">.*?</header>', unified_header, txt, count=1, flags=re.S)

        if path.name == "replay.html":
            txt = txt.replace('<nav class="public-demo-bar"><a href="index.html">', '<nav class="public-demo-bar"><a href="library.html">', 1)
        if path.name == "library.html" and 'id="native-archive-heading"' not in txt:
            txt = txt.replace(
                '<section aria-labelledby="replays-heading">',
                extra_library_sections(language) + '<section aria-labelledby="replays-heading">',
                1,
            )
        path.write_text(txt, encoding="utf-8")

    for language in ("en", "zh-CN"):
        lang_dir = target / language
        lang_dir.mkdir(exist_ok=True)
        home = lang_dir / "index.html"
        if home.exists():
            shutil.copy2(home, lang_dir / "library.html")
        home.write_text(
            template.replace('<html lang="en">', f'<html lang="{language}">')
                    .replace("<head>", '<head><base href="../">')
        )
        for sub in (
            list(lang_dir.glob("*.html"))
            + list((lang_dir / "demos").glob("*.html"))
            + list((lang_dir / "docs").glob("*.html"))
            + list((lang_dir / "guides").glob("*.html"))
        ):
            if sub.name != "index.html" and sub.is_file():
                polish_subpage(sub, language)


def build_reading_downloads(target, sources):
    """Package each refreshed unsigned reading copy once under downloads/reading/."""
    paths = {
        "task-investigation": "current/investigation",
        "native-matrix": "current/execution",
        "workspace-contract": "current/workspace",
        "browser-detailed": "current/browser",
        "browser-basic": "recordings/browser-basic",
        "notebook-basic": "recordings/notebook-basic",
        "notebook-detailed": "recordings/notebook-detailed",
    }
    folder = target / "downloads/reading"
    folder.mkdir(parents=True, exist_ok=True)
    for source in sources:
        root = target / paths[source["name"]]
        dest = folder / (source["name"] + ".zip")
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(root).as_posix())
        source["reading_copy"] = str(dest.relative_to(target))
        source["reading_copy_sha256"] = hashlib.sha256(dest.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True, help="public site from agentprov demo export")
    # Older preview commands pass a screenshot directory; cards now use replay data.
    parser.add_argument("--screenshots", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--output", type=Path, required=True, help="new output directory")
    parser.add_argument("--production", action="store_true", help="build the approved homepage and preserve published reader paths")
    args = parser.parse_args()
    target = args.output.resolve()
    target.mkdir(parents=True, exist_ok=False)
    if args.production:
        shutil.copytree(args.archive.resolve(), target, dirs_exist_ok=True)
    else:
        shutil.copytree(args.archive.resolve(), target / "archive")
    for name in ("diagrams.js", "diagrams.css"):
        shutil.copy2(BASE / name, target / name)

    subprocess.run([reader_tool(), "-public", "-dir", target if args.production else target / "archive"], check=True)
    subprocess.run([sys.executable, str(READER / "build.py"), "--output", str(target / "current"), "--reader-tool", str(reader_tool())] + (["--production"] if args.production else []), check=True)

    (target / "downloads").mkdir(exist_ok=True)
    sources = []
    for name in ("task-investigation", "native-matrix", "workspace-contract", "browser-detailed", "browser-basic", "notebook-detailed", "notebook-basic"):
        source = REPO / "docs/benchmarks/v1.0-candidate/replays" / (name + ".zip")
        if name == "workspace-contract":
            source = READER / "fixtures/workspace-contract.zip"
        sources.append({"name": name, "source": str(source.relative_to(REPO)), "sha256": hashlib.sha256(source.read_bytes()).hexdigest()})
        if name not in ("browser-basic", "notebook-basic", "notebook-detailed"):
            continue
        root = target / "recordings" / name
        extract_reader(source, root)
        refresh_reader(root, args.production)

    archive_root = target if args.production else target / "archive"
    build_home_pages(target, archive_root)
    build_reading_downloads(target, sources)

    sources.extend(add_x86_recordings(target, args.production))
    (target / "sources.json").write_text(json.dumps(sources, indent=2) + "\n")
    subprocess.run(["node", str(BASE / "render-guides.cjs"), str(target)] + (["--production"] if args.production else []), check=True)
    if args.production:
        subprocess.run([sys.executable, str(BASE.parent / "v1.0-tour/build.py"), "--site", str(target), "--integrate"], check=True)
    print(target / "index.html")


if __name__ == "__main__":
    main()
