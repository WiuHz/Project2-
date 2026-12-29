"""Vẽ biểu đồ SVG thuần Python (không cần matplotlib) cho harness."""
from __future__ import annotations

from pathlib import Path

PALETTE = ["#2563eb", "#ea580c", "#16a34a", "#9333ea"]
FONT = "system-ui, -apple-system, 'Segoe UI', sans-serif"


def _header(width: int, height: int, title: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="24" y="30" font-family="{FONT}" font-size="16" font-weight="600" fill="#111827">{title}</text>',
    ]


def _axes(width: int, height: int, left: int, right: int, top: int, bottom: int) -> tuple[int, int, int, int]:
    return left, top, width - left - right, height - top - bottom


def bar_chart(
    title: str,
    categories: list[str],
    series: dict[str, list[float]],
    y_max: float,
    y_label: str,
    path: Path | None = None,
    width: int = 760,
    height: int = 420,
    value_fmt: str = "{:.0f}",
) -> str:
    left, right, top, bottom = 64, 24, 56, 72
    x0, y0, plot_w, plot_h = _axes(width, height, left, right, top, bottom)
    parts = _header(width, height, title)
    ticks = 5
    for i in range(ticks + 1):
        value = y_max * i / ticks
        y = y0 + plot_h * (1 - i / ticks)
        parts.append(f'<line x1="{x0}" y1="{y:.1f}" x2="{x0 + plot_w}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        parts.append(f'<text x="{x0 - 8}" y="{y + 4:.1f}" text-anchor="end" font-family="{FONT}" font-size="11" fill="#6b7280">{value:.0f}</text>')
    parts.append(f'<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0 + plot_h}" stroke="#9ca3af" stroke-width="1"/>')
    parts.append(f'<line x1="{x0}" y1="{y0 + plot_h}" x2="{x0 + plot_w}" y2="{y0 + plot_h}" stroke="#9ca3af" stroke-width="1"/>')
    parts.append(f'<text x="18" y="{y0 + plot_h / 2:.0f}" font-family="{FONT}" font-size="12" fill="#374151" transform="rotate(-90 18 {y0 + plot_h / 2:.0f})" text-anchor="middle">{y_label}</text>')

    names = list(series.keys())
    group_w = plot_w / max(len(categories), 1)
    bar_w = group_w * 0.72 / max(len(names), 1)
    for ci, category in enumerate(categories):
        gx = x0 + ci * group_w + group_w * 0.14
        parts.append(f'<text x="{x0 + ci * group_w + group_w / 2:.1f}" y="{y0 + plot_h + 20}" text-anchor="middle" font-family="{FONT}" font-size="12" fill="#374151">{category}</text>')
        for si, name in enumerate(names):
            value = series[name][ci]
            bar_h = plot_h * (value / y_max) if y_max else 0
            bx = gx + si * bar_w
            by = y0 + plot_h - bar_h
            color = PALETTE[si % len(PALETTE)]
            parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w - 2:.1f}" height="{max(bar_h, 0):.1f}" fill="{color}" rx="2"/>')
            if value > 0:
                parts.append(f'<text x="{bx + (bar_w - 2) / 2:.1f}" y="{by - 5:.1f}" text-anchor="middle" font-family="{FONT}" font-size="10" fill="#374151">{value_fmt.format(value)}</text>')
    for si, name in enumerate(names):
        lx = x0 + si * 170
        parts.append(f'<rect x="{lx}" y="{height - 28}" width="12" height="12" fill="{PALETTE[si % len(PALETTE)]}" rx="2"/>')
        parts.append(f'<text x="{lx + 18}" y="{height - 18}" font-family="{FONT}" font-size="12" fill="#374151">{name}</text>')
    parts.append("</svg>")
    svg = "\n".join(parts)
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(svg, encoding="utf-8")
    return svg


def line_chart(
    title: str,
    series: dict[str, list[tuple[float, float]]],
    x_label: str,
    y_label: str,
    x_max: float,
    y_max: float,
    path: Path | None = None,
    width: int = 760,
    height: int = 420,
) -> str:
    left, right, top, bottom = 64, 24, 56, 72
    x0, y0, plot_w, plot_h = _axes(width, height, left, right, top, bottom)
    parts = _header(width, height, title)

    def sx(v: float) -> float:
        return x0 + plot_w * (v / x_max if x_max else 0)

    def sy(v: float) -> float:
        return y0 + plot_h * (1 - v / y_max if y_max else 0)

    for i in range(6):
        value = y_max * i / 5
        y = sy(value)
        parts.append(f'<line x1="{x0}" y1="{y:.1f}" x2="{x0 + plot_w}" y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>')
        parts.append(f'<text x="{x0 - 8}" y="{y + 4:.1f}" text-anchor="end" font-family="{FONT}" font-size="11" fill="#6b7280">{value:.0f}</text>')
    for i in range(6):
        value = x_max * i / 5
        x = sx(value)
        parts.append(f'<line x1="{x:.1f}" y1="{y0}" x2="{x:.1f}" y2="{y0 + plot_h}" stroke="#f3f4f6" stroke-width="1"/>')
        parts.append(f'<text x="{x:.1f}" y="{y0 + plot_h + 20}" text-anchor="middle" font-family="{FONT}" font-size="11" fill="#6b7280">{value:.0f}</text>')
    parts.append(f'<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y0 + plot_h}" stroke="#9ca3af" stroke-width="1"/>')
    parts.append(f'<line x1="{x0}" y1="{y0 + plot_h}" x2="{x0 + plot_w}" y2="{y0 + plot_h}" stroke="#9ca3af" stroke-width="1"/>')
    parts.append(f'<text x="{x0 + plot_w / 2:.0f}" y="{height - 22}" text-anchor="middle" font-family="{FONT}" font-size="12" fill="#374151">{x_label}</text>')
    parts.append(f'<text x="18" y="{y0 + plot_h / 2:.0f}" font-family="{FONT}" font-size="12" fill="#374151" transform="rotate(-90 18 {y0 + plot_h / 2:.0f})" text-anchor="middle">{y_label}</text>')

    for si, (name, points) in enumerate(series.items()):
        color = PALETTE[si % len(PALETTE)]
        ordered = sorted(points)
        coords = " ".join(f"{sx(x):.1f},{sy(y):.1f}" for x, y in ordered)
        parts.append(f'<polyline points="{coords}" fill="none" stroke="{color}" stroke-width="2"/>')
        for x, y in ordered:
            parts.append(f'<circle cx="{sx(x):.1f}" cy="{sy(y):.1f}" r="3.5" fill="{color}"/>')
        lx = x0 + si * 190
        parts.append(f'<rect x="{lx}" y="{height - 30}" width="12" height="12" fill="{color}" rx="2"/>')
        parts.append(f'<text x="{lx + 18}" y="{height - 20}" font-family="{FONT}" font-size="12" fill="#374151">{name}</text>')
    parts.append("</svg>")
    svg = "\n".join(parts)
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(svg, encoding="utf-8")
    return svg
