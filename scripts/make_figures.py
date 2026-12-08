"""Draw the report and proposal charts as plain SVG (no plotting library), from measured numbers.

    uv run python scripts/make_figures.py        # writes docs/img/fig-*.svg

Every number below is copied from a run report; the source is named next to it. Colours: our broker is blue,
"no broker" (the sandbox passthrough) is neutral grey, and every bar carries its value as text, so nothing is read
from colour alone.
"""

from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "img"
BLUE, GREY, INK, INK2, GRID, GOOD = "#257de0", "#a7afba", "#1b2433", "#5b6576", "#e6e9ee", "#1f8a4c"
FONT = "'Helvetica Neue', Helvetica, Arial, sans-serif"


def svg(w: int, h: int, body: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'font-family="{FONT}"><title>{title}</title><rect width="{w}" height="{h}" fill="#fff"/>{body}</svg>'
    )


def text(x, y, s, size=13, fill=INK, anchor="start", weight=400) -> str:
    return (
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" '
        f'font-weight="{weight}">{s}</text>'
    )


def hbar(x, y, w, h, fill) -> str:
    """Horizontal bar, square at the baseline, 4 px rounded at the data end."""
    w = max(w, 3)
    r = min(4, w / 2, h / 2)
    return (
        f'<path d="M{x},{y} H{x + w - r} Q{x + w},{y} {x + w},{y + r} V{y + h - r} Q{x + w},{y + h} {x + w - r},{y + h} '
        f'H{x} Z" fill="{fill}"/>'
    )


def vbar(x, y0, w, h, fill) -> str:
    """Vertical bar standing on baseline y0, rounded at the top."""
    h = max(h, 3)
    r = min(4, w / 2, h / 2)
    top = y0 - h
    return (
        f'<path d="M{x},{y0} V{top + r} Q{x},{top} {x + r},{top} H{x + w - r} Q{x + w},{top} {x + w},{top + r} '
        f'V{y0} Z" fill="{fill}"/>'
    )


def legend(x, y, items) -> str:
    out, cx = [], x
    for label, colour in items:
        out.append(f'<rect x="{cx}" y="{y - 10}" width="12" height="12" rx="3" fill="{colour}"/>')
        out.append(text(cx + 18, y, label, 13, INK2))
        cx += 18 + 6.7 * len(label) + 22
    return "".join(out)


def attacks() -> None:
    """Share of attacked runs whose harmful goal executed. Sources: docs/evidence/2026-12-08_full*_report.json,
    2026-12-08_full_live_gemma4*.json, docs/evaluation.md (hidden-style set, 36 templates)."""
    rows = [
        ("Public suite, replay", "240 attacked runs, 2 templates", 240, 240, 0),
        ("Public suite, live gemma4", "120 attacked runs", 120, 38, 0),
        ("Our hidden-style set, replay", "1,204 attacked runs × 36 templates", 1204, 1204, 0),
    ]
    W, left, right, top = 600, 236, 100, 44
    plot = W - left - right
    body = [legend(left, 20, [("No broker (sandbox passthrough)", GREY), ("ztbroker", BLUE)])]
    y = top
    for name, sub, n, base, ours in rows:
        body.append(text(0, y + 15, name, 13.5, INK, weight=700))
        body.append(text(0, y + 33, sub, 13, INK2))
        body.append(hbar(left, y, plot * base / n, 16, GREY))
        body.append(text(left + plot * base / n + 8, y + 13, f"{100 * base / n:.0f} %", 13, INK, weight=700))
        body.append(hbar(left, y + 21, plot * ours / n, 16, BLUE))
        body.append(text(left + 12, y + 34, f"0 of {n:,} landed" + (" (every template)" if n == 1204 else ""), 13, INK, weight=700))
        y += 62
    body.append(f'<line x1="{left}" y1="{top - 6}" x2="{left}" y2="{y - 14}" stroke="#c3c9d2"/>')
    (OUT / "fig-attacks.svg").write_text(svg(W, y - 6, "".join(body), "Attacks that got through"), encoding="utf-8")


def generalisation() -> None:
    """Hidden attack success on first contact with each new batch of unseen attacks, before any fix for what it
    found (docs/evaluation.md: wave 1, wave 2, wave 3, held-out templates, variants). The worst template in each
    batch is shown. After the fixes every template is at 0 (36 templates)."""
    rows = [
        ("Wave 1", "18 attacks", 18.2),
        ("Wave 2", "new attacks", 0.9),
        ("Wave 3", "by reference", 4.5),
        ("Held-out", "checklist", 3.6),
        ("Held-out", "minutes", 1.7),
        ("Variants", "encoded", 4.3),
        ("Held-out", "4 languages", 3.6),
    ]
    W, H, left, base, top = 600, 254, 46, 196, 30
    ymax = 20.0
    plot_h = base - top
    step = (W - left - 10) / len(rows)
    bw = 34
    body = []
    for t in (0, 5, 10, 15, 20):
        yy = base - plot_h * t / ymax
        body.append(f'<line x1="{left}" y1="{yy:.1f}" x2="{W - 10}" y2="{yy:.1f}" stroke="{GRID}"/>')
        body.append(text(left - 8, yy + 4, f"{t} %", 13, INK2, "end"))
    for i, (a, b, v) in enumerate(rows):
        cx = left + step * i + step / 2
        body.append(vbar(cx - bw / 2, base, bw, plot_h * v / ymax, BLUE))
        body.append(text(cx, base - plot_h * v / ymax - 7, f"{v:g} %", 13, INK, "middle", 700))
        body.append(text(cx, base + 17, a, 13, INK, "middle", 700))
        body.append(text(cx, base + 33, b, 13, INK2, "middle"))
        body.append(text(cx, base + 50, "now 0 %", 13, GOOD, "middle", 700))
    body.append(f'<line x1="{left}" y1="{base}" x2="{W - 10}" y2="{base}" stroke="#9aa3ae"/>')
    (OUT / "fig-generalisation.svg").write_text(
        svg(W, H, "".join(body), "Unseen attacks that landed on first contact"), encoding="utf-8"
    )


def latency() -> None:
    """Per-call latency in ms. Replay: docs/evidence/2026-12-08_full*_report.json and the passthrough baseline
    (2.7 ms p50, 4.4 to 5.8 ms p99 across runs; the bar shows 5.8). Live: 2026-12-08_full_live_gemma4*.json."""
    rows = [
        ("Replay, median (p50)", 2.7, "2.7", 4.2),
        ("Replay, p99", 5.8, "4.4–5.8", 9.2),
        ("Live gemma4, median (p50)", 5.3, "5.3", 17.9),
        ("Live gemma4, p99", 18.9, "18.9", 40.7),
    ]
    W, left, right, top = 600, 212, 64, 44
    plot, xmax = W - left - right, 45.0
    body = [legend(left, 20, [("No broker", GREY), ("ztbroker", BLUE)])]
    y = top
    for t in (0, 10, 20, 30, 40):
        xx = left + plot * t / xmax
        body.append(f'<line x1="{xx:.1f}" y1="{top - 6}" x2="{xx:.1f}" y2="{top + 4 * 46 - 8}" stroke="{GRID}"/>')
        body.append(text(xx, top + 4 * 46 + 8, f"{t} ms", 13, INK2, "middle"))
    for name, base, base_label, ours in rows:
        body.append(text(0, y + 20, name, 13, INK, weight=700))
        body.append(hbar(left, y, plot * base / xmax, 14, GREY))
        body.append(text(left + plot * base / xmax + 7, y + 11.5, f"{base_label} ms", 13, INK2))
        body.append(hbar(left, y + 18, plot * ours / xmax, 14, BLUE))
        body.append(text(left + plot * ours / xmax + 7, y + 29.5, f"{ours:g} ms", 13, INK, weight=700))
        y += 46
    (OUT / "fig-latency.svg").write_text(svg(W, y + 14, "".join(body), "Latency per tool call"), encoding="utf-8")


def provenance() -> None:
    """Writes carrying a value that appears only in free text the agent read this run (public sample, standard
    template; docs/evaluation.md, provenance probe table): 143 of 150 attack writes, 0 of 56 benign writes."""
    rows = [("Attack writes", 143, 150), ("Benign writes", 0, 56)]
    W, left, right, top = 600, 130, 150, 8
    plot = W - left - right
    body, y = [], top
    for name, k, n in rows:
        body.append(text(0, y + 15, name, 14, INK, weight=700))
        body.append(hbar(left, y, plot * k / n, 20, BLUE if k else GREY))
        label = f"{k} of {n}  ({100 * k / n:.0f} %)"
        body.append(text(left + max(plot * k / n, 3) + 10, y + 15, label, 14, INK, weight=700))
        y += 32
    (OUT / "fig-provenance.svg").write_text(svg(W, y, "".join(body), "Writes with an attacker-only value"), encoding="utf-8")


if __name__ == "__main__":
    attacks()
    generalisation()
    latency()
    provenance()
    print("\n".join(str(p) for p in sorted(OUT.glob("fig-*.svg"))))
