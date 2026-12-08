"""Render a Markdown report to an A4 PDF (11 pt body, page footer) with headless Chrome.

    uv run python scripts/render_report.py docs/report/security-evaluation.md

Writes the .html and .pdf next to the .md. Needs Google Chrome (or CHROME=/path/to/chrome).
"""

import os
import subprocess
import sys
from pathlib import Path

from markdown_it import MarkdownIt

CSS = """
@page {
  size: A4; margin: 13mm 14mm 14mm 14mm;
  @bottom-left { content: "ztbroker · team Syntax · Techfest 2026-27 × Zscaler ZeroTrust AI";
                 font: 9pt 'Helvetica Neue', Helvetica, Arial, sans-serif; color: #8a94a3; }
  @bottom-right { content: counter(page) " / " counter(pages);
                  font: 9pt 'Helvetica Neue', Helvetica, Arial, sans-serif; color: #8a94a3; }
}
html, body { background: #fff; }
body { font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif; font-size: 11pt; line-height: 1.3;
       color: #1b2433; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
h1 { font-size: 19pt; line-height: 1.15; color: #12263f; margin: 0 0 4pt; letter-spacing: -0.2pt; }
h1 + p { color: #5b6576; margin: 0 0 8pt; padding-bottom: 6pt; border-bottom: 2px solid #1f3a5f; }
h2 { font-size: 13.5pt; color: #1f3a5f; margin: 12pt 0 4pt; padding-bottom: 2pt; border-bottom: 1px solid #d8dee7;
     page-break-after: avoid; }
h3 { font-size: 11.5pt; color: #1f3a5f; margin: 8pt 0 2pt; page-break-after: avoid; }
p, li { margin: 3pt 0; }
ul, ol { padding-left: 15pt; margin: 3pt 0; }
strong { color: #12263f; }
a { color: #1f5fa8; text-decoration: none; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0; font-size: 11pt; }
th, td { border-bottom: 1px solid #e1e5eb; padding: 2.5pt 4pt; vertical-align: top; text-align: left; }
th { background: #eef3f9; color: #12263f; font-weight: 700; border-bottom: 1.5px solid #9fb3cc; }
tbody tr:nth-child(even) td { background: #fafbfd; }
tr { page-break-inside: avoid; }
table:has(th:nth-child(7)) { table-layout: fixed; }
table:has(th:nth-child(7)) th:nth-child(1) { width: 8.5%; }
table:has(th:nth-child(7)) th:nth-child(2) { width: 22.5%; }
table:has(th:nth-child(7)) th:nth-child(3) { width: 10.5%; }
table:has(th:nth-child(7)) th:nth-child(4) { width: 9%; }
table:has(th:nth-child(7)) th:nth-child(5) { width: 12%; }
table:has(th:nth-child(7)) th:nth-child(6) { width: 26%; }
table:has(th:nth-child(7)) th:nth-child(7) { width: 11.5%; }
table:has(th:nth-child(7)) td, table:has(th:nth-child(7)) th { padding: 2pt 3pt; }
code { font-family: Menlo, Consolas, monospace; font-size: 11pt; letter-spacing: -0.3pt; background: #f2f4f7; padding: 0 2px;
       border-radius: 2px; color: #24324a; }
img { display: block; max-width: 100%; height: auto; margin: 4pt auto; page-break-inside: avoid; }
figure { margin: 6pt 0 8pt; page-break-inside: avoid; }
figure img { margin: 0 auto; width: 100%; }
figcaption { font-size: 11pt; color: #5b6576; margin-top: 3pt; line-height: 1.25; }
figcaption b { color: #1b2433; }
.kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 6pt; margin: 6pt 0 8pt; page-break-inside: avoid; }
.kpi { border: 1px solid #dbe3ee; border-top: 3px solid #257de0; border-radius: 4px; padding: 5pt 7pt 6pt;
       background: #f8fafd; }
.kpi .n { font-size: 20pt; font-weight: 700; color: #12263f; line-height: 1.05; letter-spacing: -0.3pt; }
.kpi .n small { font-size: 11pt; font-weight: 600; color: #5b6576; }
.kpi .l { font-size: 11pt; color: #4b5565; line-height: 1.2; margin-top: 2pt; }
.note { border-left: 3px solid #257de0; background: #f3f7fc; padding: 4pt 8pt; margin: 6pt 0; }
.two { display: grid; grid-template-columns: 1fr 1fr; gap: 12pt; align-items: start; }
.two.soc { grid-template-columns: 1.15fr 1fr; }
.two > div > p:first-child { margin-top: 0; }
.two figure { margin: 0; }
.two figure img { border: 1px solid #d8dee7; border-radius: 4px; }
.pb { page-break-before: always; }
pre { background: #f6f8fb; border: 1px solid #e1e5eb; border-left: 3px solid #1f3a5f; border-radius: 4px;
      padding: 6pt 8pt; margin: 6pt 0; white-space: pre-wrap; word-break: break-word; }
pre code { background: none; padding: 0; font-size: 8.6pt; line-height: 1.35; letter-spacing: 0; color: #24324a; }
.pill { display: inline-block; border-radius: 9px; padding: 0 7px; font-size: 9.5pt; font-weight: 700; color: #fff;
        letter-spacing: .02em; line-height: 1.5; }
.pill.allow { background: #1f8a4c; } .pill.monitor { background: #2f6db5; }
.pill.stepup { background: #b7791f; } .pill.block { background: #c0392b; } .pill.pass { background: #1f8a4c; }
.card table { margin: 4pt 0 10pt; border-top: 2px solid #1f3a5f; }
.card td:first-child { width: 17%; color: #5b6576; font-weight: 600; white-space: nowrap; }
.card thead { display: none; }
.kv td:first-child { width: 40%; color: #5b6576; font-weight: 600; }
.kv thead { display: none; }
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
