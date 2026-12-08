"""Render a Markdown report to an A4 PDF (11 pt body) with headless Chrome.

    uv run python scripts/render_report.py docs/report/security-evaluation.md

Writes the .html and .pdf next to the .md. Needs Google Chrome (or CHROME=/path/to/chrome).
"""

import os
import subprocess
import sys
from pathlib import Path

from markdown_it import MarkdownIt

CSS = """
@page { size: A4; margin: 12mm 13mm 12mm 13mm; }
html, body { background: #fff; }
body { font-family: Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.25; color: #1a1a1a; }
h1 { font-size: 17pt; margin: 0 0 2pt; }
h1 + p { color: #444; margin-top: 0; }
h2 { font-size: 13pt; margin: 11pt 0 4pt; border-bottom: 1px solid #ccd; padding-bottom: 1pt; }
p, li { margin: 3pt 0; }
ul, ol { padding-left: 15pt; margin: 3pt 0; }
table { border-collapse: collapse; width: 100%; margin: 5pt 0; font-size: 11pt; page-break-inside: avoid; }
th, td { border: 1px solid #c5cad3; padding: 1pt 3pt; vertical-align: top; text-align: left; }
th { background: #eef2f7; }
code { font-family: Menlo, Consolas, monospace; font-size: 9.5pt; background: #f4f5f7; padding: 0 2px; }
h2 { page-break-after: avoid; }
tr { page-break-inside: avoid; }
img { display: block; max-width: 100%; height: auto; margin: 4pt auto; page-break-inside: avoid; }
"""

CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


def main() -> None:
    src = Path(sys.argv[1]).resolve()
    body = MarkdownIt("commonmark").enable("table").render(src.read_text(encoding="utf-8"))
    html = src.with_suffix(".html")
    html.write_text(
        f'<!doctype html><html><head><meta charset="utf-8"><title>{src.stem}</title>'
        f"<style>{CSS}</style></head><body>{body}</body></html>",
        encoding="utf-8",
    )
    pdf = src.with_suffix(".pdf")
    subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={pdf}", html.as_uri()],
        check=True,
        capture_output=True,
    )
    print(pdf)


if __name__ == "__main__":
    main()
