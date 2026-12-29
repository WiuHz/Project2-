"""Harness thực nghiệm: chạy các cấu hình quét ở nhiều mức giới hạn request.

Kết quả ghi vào results/:
  harness_results.csv / .json   bảng số liệu thô
  chart_coverage.svg            coverage theo số request
  chart_detection.svg           detection theo giới hạn request
  harness_report.html           báo cáo tổng hợp (bảng + biểu đồ)

Chạy (từ thư mục gốc Đồ Án 2):
    python -m harness.compare --url http://127.0.0.1:5000
    python -m harness.compare --url http://127.0.0.1:5000 --request-limits 200,400
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent   # gốc Đồ Án 2
SCANNER_DIR = BASE_DIR / "adaptive-web-scanner"    # mã nguồn scanner
for _dir in (BASE_DIR, SCANNER_DIR):
    if str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

from config.settings import ScanSettings  # noqa: E402
from core.scanner import Scanner  # noqa: E402
from harness.plots import bar_chart, line_chart  # noqa: E402
from reporting.report_generator import (  # noqa: E402
    compute_coverage,
    compute_detection,
    load_ground_truth,
)

CONFIGS = [
    {"name": "baseline", "kind": "baseline"},
    {"name": "adaptive", "kind": "adaptive"},
    {"name": "ml-rf", "kind": "ml"},
]


def run_experiment(url: str, truth: dict, limits: list[int]) -> list[dict]:
    rows: list[dict] = []
    for limit in limits:
        for config in CONFIGS:
            settings = ScanSettings(max_requests=limit)
            started = time.perf_counter()
            if config["kind"] == "ml":
                from core.ml_scanner import MLScanner

                report = MLScanner(settings).scan(url)
            else:
                report = Scanner(settings).scan(url, mode=config["kind"])
            elapsed = time.perf_counter() - started

            coverage = compute_coverage(report, truth)
            detection = compute_detection(report, truth)
            findings = len(report.findings)
            matched = detection["matched"]
            total = detection["total"]
            precision = matched / findings if findings else 0.0
            recall = matched / total if total else 0.0
            f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

            row = {
                "config": config["name"],
                "max_requests": limit,
                "requests": report.request_count,
                "endpoints": len(report.endpoints),
                "coverage_matched": coverage["matched"],
                "coverage_total": coverage["total"],
                "detection_matched": matched,
                "detection_total": total,
                "findings": findings,
                "precision": round(precision, 3),
                "recall": round(recall, 3),
                "f1": round(f1, 3),
                "seconds": round(elapsed, 2),
                "stop_reason": report.stop_reason,
            }
            rows.append(row)
            print(
                f"  limit={limit:<5} {config['name']:<12} req={row['requests']:<4} "
                f"cov={coverage['matched']}/{coverage['total']} "
                f"det={matched}/{total} findings={findings} "
                f"P={row['precision']:.2f} R={row['recall']:.2f} F1={row['f1']:.2f} "
                f"{row['seconds']}s"
            )
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # File CSV có thể đang mở trong Excel → không để lỗi khoá file làm hỏng cả lượt harness
    for target in (path, path.with_name(path.stem + "_new" + path.suffix)):
        try:
            with target.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
                writer.writeheader()
                writer.writerows(rows)
            if target != path:
                print(f"Cảnh báo: {path.name} đang bị khóa, đã ghi CSV sang {target.name}")
            return
        except PermissionError:
            continue


def build_charts(rows: list[dict], out_dir: Path, truth: dict) -> dict[str, str]:
    names = [c["name"] for c in CONFIGS]
    limits = sorted({row["max_requests"] for row in rows})
    coverage_total = rows[0]["coverage_total"]
    detection_total = rows[0]["detection_total"]

    coverage_series = {
        name: [
            (row["requests"], row["coverage_matched"])
            for row in rows
            if row["config"] == name
        ]
        for name in names
    }
    max_requests = max(row["requests"] for row in rows) + 40
    svg_coverage = line_chart(
        "Coverage theo số request (càng lên nhanh, càng ít request)",
        coverage_series,
        "Số request",
        "Endpoint khớp ground truth",
        max_requests,
        coverage_total,
        out_dir / "chart_coverage.svg",
    )

    detection_series = {
        name: [
            next(r["detection_matched"] for r in rows if r["config"] == name and r["max_requests"] == b)
            for b in limits
        ]
        for name in names
    }
    svg_detection = bar_chart(
        "Số lỗ hổng phát hiện đúng theo giới hạn request",
        [str(b) for b in limits],
        detection_series,
        detection_total,
        "Lỗ hổng đúng / tổng ground truth",
        out_dir / "chart_detection.svg",
    )

    f1_series = {
        name: [
            next(r["f1"] for r in rows if r["config"] == name and r["max_requests"] == b)
            for b in limits
        ]
        for name in names
    }
    svg_f1 = bar_chart(
        "F1 của pha phát hiện lỗ hổng theo giới hạn request",
        [str(b) for b in limits],
        f1_series,
        1.0,
        "F1 (precision × recall)",
        out_dir / "chart_f1.svg",
        value_fmt="{:.2f}",
    )

    return {
        "coverage": svg_coverage,
        "detection": svg_detection,
        "f1": svg_f1,
    }


def write_html(rows: list[dict], charts: dict[str, str], path: Path, url: str) -> None:
    header = "".join(
        f"<th>{html.escape(k)}</th>"
        for k in ("config", "max_requests", "requests", "endpoints", "coverage_matched", "detection_matched", "findings", "precision", "recall", "f1", "seconds", "stop_reason")
    )
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(row[k]))}</td>" for k in (
            "config", "max_requests", "requests", "endpoints", "coverage_matched", "detection_matched", "findings", "precision", "recall", "f1", "seconds", "stop_reason"
        )) + "</tr>"
        for row in rows
    )

    document = f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><title>Harness — Adaptive Web Scanner</title>
<style>
body{{font-family:system-ui,sans-serif;margin:28px;color:#111827;line-height:1.5}}
h1{{font-size:20px}} h2{{font-size:16px;margin-top:28px}}
table{{border-collapse:collapse;font-size:12.5px;margin:8px 0 16px}}
th,td{{border:1px solid #d1d5db;padding:6px 9px;text-align:left}}
th{{background:#f3f4f6}}
.muted{{color:#6b7280;font-size:13px}}
svg{{max-width:100%;height:auto;border:1px solid #e5e7eb;border-radius:8px;margin:8px 0}}
</style></head><body>
<h1>Harness — so sánh phương pháp quét</h1>
<p class="muted">Target: {html.escape(url)}</p>
<h2>Bảng kết quả</h2>
<table><tr>{header}</tr>{body}</table>
<h2>Biểu đồ</h2>
{charts.get('coverage', '')}
{charts.get('detection', '')}
{charts.get('f1', '')}
</body></html>
"""
    path.write_text(document, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Harness thực nghiệm Adaptive Web Scanner")
    parser.add_argument("--url", default="http://127.0.0.1:5000")
    parser.add_argument("--request-limits", default="200,400", help="Danh sách giới hạn request tối đa, cách nhau bằng dấu phẩy")
    parser.add_argument("--truth", default=str(BASE_DIR / "target" / "ground_truth.json"))
    parser.add_argument("--out", default=str(BASE_DIR / "results"))
    args = parser.parse_args(argv)

    limits = [int(x) for x in args.request_limits.split(",") if x.strip()]
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    truth = load_ground_truth(args.truth)

    print(f"Chạy harness trên {args.url}, giới hạn request {limits}")
    rows = run_experiment(args.url, truth, limits)
    write_csv(rows, out_dir / "harness_results.csv")
    (out_dir / "harness_results.json").write_text(
        json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    charts = build_charts(rows, out_dir, truth)
    write_html(rows, charts, out_dir / "harness_report.html", args.url)
    print(f"\nĐã ghi báo cáo: {out_dir / 'harness_report.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
