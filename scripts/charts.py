#!/usr/bin/env python3
"""Draws the report's charts (SVG) and data files.

Usage: scripts/charts.py reuse.json ledger.json december-audit.txt docs/

reuse.json comes from `qscan reuse --json`, ledger.json from `qscan update --json`.

No dependencies beyond the standard library.
"""
import csv
import json
import math
import re
import sys
from pathlib import Path

W, H = 720, 360
LEFT, RIGHT, TOP, BOTTOM = 64, 24, 64, 52
SURFACE = "#ffffff"
TEXT = "#191919"
TEXT2 = "#666666"
GRID = "#e6e6e6"
BLUE = "#257de0"  # out of exposure / the series
RED = "#ec4647"  # into exposure
FONT = "system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif"
SATS = 100_000_000


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def nice_ticks(lo, hi, n=5):
    span = hi - lo
    step = 10 ** math.floor(math.log10(span / n))
    for m in (1, 2, 2.5, 5, 10):
        if span / (step * m) <= n:
            step *= m
            break
    start = math.floor(lo / step) * step
    ticks, t = [], start
    while t <= hi + step * 1e-9:
        ticks.append(round(t, 10))
        t += step
    if ticks[-1] < hi:
        ticks.append(ticks[-1] + step)
    return ticks


class Svg:
    def __init__(self, title, subtitle, caveat):
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
            f'viewBox="0 0 {W} {H}" font-family="{FONT}" role="img" aria-label="{esc(title)}">',
            f'<rect width="{W}" height="{H}" fill="{SURFACE}"/>',
            f'<text x="{LEFT}" y="26" font-size="15" font-weight="600" fill="{TEXT}">{esc(title)}</text>',
            f'<text x="{LEFT}" y="45" font-size="12" fill="{TEXT2}">{esc(subtitle)}</text>',
            f'<text x="{LEFT}" y="{H - 10}" font-size="11" fill="{TEXT2}">{esc(caveat)}</text>',
        ]

    def add(self, s):
        self.parts.append(s)

    def text(self, x, y, s, size=12, fill=TEXT2, anchor="start", weight="400"):
        self.add(
            f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}" '
            f'stroke="{SURFACE}" stroke-width="4" paint-order="stroke">{esc(s)}</text>'
        )

    def save(self, path):
        self.parts.append("</svg>")
        Path(path).write_text("\n".join(self.parts) + "\n")


def y_axis(svg, ticks, y_of, fmt):
    for t in ticks:
        y = y_of(t)
        svg.add(
            f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{y:.1f}" y2="{y:.1f}" '
            f'stroke="{GRID if t else TEXT2}" stroke-width="1"/>'
        )
        svg.text(LEFT - 8, y + 4, fmt(t), anchor="end")


def bar_path(x, w, y0, y1, r=4):
    """A bar from baseline y0 to y1, its data end rounded."""
    r = min(r, w / 2, abs(y1 - y0))
    if y1 < y0:  # grows up
        return (
            f"M{x:.1f},{y0:.1f} V{y1 + r:.1f} Q{x:.1f},{y1:.1f} {x + r:.1f},{y1:.1f} "
            f"H{x + w - r:.1f} Q{x + w:.1f},{y1:.1f} {x + w:.1f},{y1 + r:.1f} V{y0:.1f} Z"
        )
    return (
        f"M{x:.1f},{y0:.1f} V{y1 - r:.1f} Q{x:.1f},{y1:.1f} {x + r:.1f},{y1:.1f} "
        f"H{x + w - r:.1f} Q{x + w:.1f},{y1:.1f} {x + w:.1f},{y1 - r:.1f} V{y0:.1f} Z"
    )


def millions(v):
    return f"{v:g} M" if v else "0"


def signed_millions(v):
    return f"{v:+g} M" if v else "0"


def thousands(v):
    return f"{v:+g}k" if v else "0"


def stock_chart(months, exact_btc, label, out):
    keys = list(months)
    vals = [months[k]["stock_end"] / SATS / 1e6 for k in keys]
    svg = Svg(
        "Quantum-exposed bitcoin, end of each month",
        "Million BTC whose public key is on chain: P2PK, Taproot, bare multisig, reused addresses",
        "Monthly values replay every block since 2009; they overstate by up to 2.7% (filter false positives).",
    )
    ticks = nice_ticks(0, max(vals))
    x0, x1, y0, y1 = LEFT, W - RIGHT - 90, H - BOTTOM, TOP + 6

    def x_of(i):
        return x0 + (x1 - x0) * i / (len(vals) - 1)

    def y_of(v):
        return y0 - (y0 - y1) * v / ticks[-1]

    y_axis(svg, ticks, y_of, millions)
    for i, k in enumerate(keys):
        if k.endswith("-01") and int(k[:4]) % 2 == 0:
            svg.text(x_of(i), y0 + 18, k[:4], anchor="middle")
    pts = " ".join(f"{x_of(i):.1f},{y_of(v):.1f}" for i, v in enumerate(vals))
    svg.add(f'<polyline points="{pts}" fill="none" stroke="{BLUE}" stroke-width="2" stroke-linejoin="round"/>')
    # The exact figure from the snapshot, at the end of the line.
    xe, ye = x_of(len(vals) - 1), y_of(exact_btc / 1e6)
    svg.add(f'<circle cx="{xe:.1f}" cy="{ye:.1f}" r="5" fill="{BLUE}" stroke="{SURFACE}" stroke-width="2"/>')
    svg.text(xe + 10, ye - 4, f"{exact_btc / 1e6:.2f} M BTC", fill=TEXT, weight="600")
    svg.text(xe + 10, ye + 12, label, size=11)
    svg.save(out)


def bars_chart(labels, values_k, title, subtitle, caveat, out, label_at, tick_every=1, fmt=None):
    svg = Svg(title, subtitle, caveat)
    lo, hi = min(0, min(values_k)), max(0, max(values_k))
    ticks = nice_ticks(lo, hi)
    x0, x1, y0, y1 = LEFT, W - RIGHT, H - BOTTOM, TOP + 6

    def y_of(v):
        return y0 - (y0 - y1) * (v - ticks[0]) / (ticks[-1] - ticks[0])

    y_axis(svg, ticks, y_of, fmt or thousands)
    band = (x1 - x0) / len(values_k)
    base = y_of(0)
    for i, (lab, v) in enumerate(zip(labels, values_k)):
        x = x0 + i * band + 1
        w = band - 2
        if v:
            svg.add(f'<path d="{bar_path(x + w * 0.15, w * 0.7, base, y_of(v))}" fill="{RED if v > 0 else BLUE}"/>')
        if i % tick_every == 0:
            svg.text(x + w / 2, y0 + 18, lab, anchor="middle")
        if lab in label_at:
            above = v > 0
            svg.text(
                x + w / 2,
                y_of(v) + (-6 if above else 16),
                label_at[lab],
                fill=TEXT,
                anchor="middle",
                weight="600",
            )
    # Legend: identity never by color alone.
    lx = W - RIGHT - 250
    svg.add(f'<rect x="{lx}" y="{TOP - 14}" width="10" height="10" rx="2" fill="{RED}"/>')
    svg.text(lx + 14, TOP - 5, "more exposed")
    svg.add(f'<rect x="{lx + 110}" y="{TOP - 14}" width="10" height="10" rx="2" fill="{BLUE}"/>')
    svg.text(lx + 124, TOP - 5, "moved to safety")
    svg.save(out)


def main():
    reuse, ledger, audit, outdir = map(Path, sys.argv[1:5])
    (outdir / "data").mkdir(parents=True, exist_ok=True)
    d = json.loads(reuse.read_text())
    led = json.loads(ledger.read_text())
    months, cp, now = led["months"], led["checkpoint"], led["totals"]
    exact = (now["exposed_by_type_sats"] + now["exposed_by_reuse_sats"] - led["false_positive_sats"]) / SATS
    # The ledger switched from the replayed stock to the exact one at the
    # checkpoint. Keep the whole monthly series on the replay's basis.
    for m in months:
        if m >= cp["month"]:
            months[m]["stock_end"] += cp["replayed_exposed_sats"] - cp["exact_exposed_sats"]

    cols = ["new_exposed_type", "new_reused", "revealed_later", "spent_exposed_type", "spent_reused", "stock_end"]
    with open(outdir / "data" / "monthly-flows.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["month"] + [c + "_btc" for c in cols])
        for m, v in months.items():
            w.writerow([m] + [f"{v[c] / SATS:.8f}" for c in cols])
    (outdir / "data" / "summary.json").write_text(
        json.dumps({"snapshot": d["snapshot"], "check": d["check"]}, indent=2) + "\n"
    )

    day = f"{int(now['date'][8:])} Dec 2026" if now["date"][5:7] == "12" else now["date"]
    stock_chart(months, exact, day, outdir / "exposed-stock.svg")

    years, prev = {}, 0
    for m, v in months.items():
        years[m[:4]] = v["stock_end"]
    net, prev = {}, 0
    for y, s in years.items():
        net[y] = (s - prev) / SATS / 1e6
        prev = s
    labels = [y for y in net if y >= "2011"]
    vals = [net[y] for y in labels]
    bars_chart(
        [y[2:] if y != "2011" else y for y in labels],
        vals,
        "Net change in quantum-exposed bitcoin per year",
        "Million BTC: coins becoming exposed minus exposed coins spent, 2011–2026",
        f"2026 runs to {day}. History replay: overstates inflows slightly (see report).",
        outdir / "net-per-year.svg",
        {"20": f"{net['2020']:+.2f} M", "25": f"{net['2025']:+.2f} M", "26": f"{net['2026']:+.2f} M"},
        fmt=signed_millions,
    )

    days = re.findall(r"^(2026-12-\d\d)\s+\d+\s+\d+\s+\d+\s+([+-]\d+)$", audit.read_text(), re.M)
    with open(outdir / "data" / "december-2026-daily.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["day", "net_btc"])
        w.writerows(days)
    bars_chart(
        [d[8:] + " Dec" if d.endswith("01") else d[8:] for d, _ in days],
        [int(v) / 1e3 for _, v in days],
        "Net change in quantum-exposed bitcoin per day, 1–10 December 2026",
        "Thousand BTC, blocks 978,256–979,516",
        "Lower bound: only keys revealed since block 974,097 count. 10 Dec is a partial day.",
        outdir / "december-2026.svg",
        {"06": f"{int(dict(days)['2026-12-06']) / 1e3:+.0f}k"},
    )


if __name__ == "__main__":
    main()
