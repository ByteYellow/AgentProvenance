"""Render all pages for visual inspection and fail on overflow, missing text or diagrams."""
import argparse
from pathlib import Path
import re
import pymupdf


def check(src, output):
    lang = src.stem.rsplit("-", 1)[-1]
    issues = []
    with pymupdf.open(src) as doc:
        output.mkdir(exist_ok=True, parents=True)
        for page in doc:
            n = page.number + 1
            lines = page.get_text().strip().splitlines()
            body = [b for b in page.get_text("blocks") if 54 < b[1] < page.rect.height - 50]
            spans = [s for b in page.get_text("dict")["blocks"] for l in b.get("lines", []) for s in l["spans"]]
            print(lang, n, len(body), round(max((b[3] for b in body), default=0)),
                  max((round(s["bbox"][2]) for s in spans), default=0),
                  "|", "".join(lines[2:4])[:58])
            if not body or any("\ufffd" in s or "\x00" in s for s in lines):
                issues.append(f"missing text: page {n}")
            if any(s["bbox"][2] > page.rect.width - 44 or s["bbox"][0] < 44 for s in spans):
                issues.append(f"horizontal overflow: page {n}")
            if n in (5, 8, 10) and len(page.get_drawings()) < 8:
                issues.append(f"missing chart: page {n}")
            page.get_pixmap(matrix=pymupdf.Matrix(1.45, 1.45)).save(output / f"{lang}-{n:02d}.png")
        if len(doc) != 13 or len(doc.get_toc()) != 13:
            issues.append(f"pages and outlines: {len(doc)} {len(doc.get_toc())}")
        if sum(len(p.get_links()) for p in doc) < 13:
            issues.append("missing external links")
        for j in range(0, len(doc), 6):
            with pymupdf.open() as sheet:
                cells = min(len(doc)-j, 6)
                w, h = 500, 707
                preview = sheet.new_page(width=(w+4)*min(cells,3), height=(h+6)*((cells+2)//3))
                for k in range(cells):
                    x, y = k % 3 * (w+4), k // 3 * (h+6)
                    preview.show_pdf_page(pymupdf.Rect(x, y, x+w, y+h), doc, j+k)
                preview.get_pixmap().save(output / f"{lang}-sheet-{j//6}.png")
    log = src.with_suffix(".log")
    if log.exists():
        issues += re.findall(r"^(?:Missing character|Overfull|!).*", log.read_text(), re.M)
    if issues:
        raise SystemExit(issues)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path)
    parser.add_argument("renders", type=Path)
    args = parser.parse_args()
    check(args.pdf, args.renders)
