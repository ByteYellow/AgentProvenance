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
                f'<span class="demo-crumb">/ {crumb_txt}</span>'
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
