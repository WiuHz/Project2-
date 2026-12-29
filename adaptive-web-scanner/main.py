"""Điểm khởi chạy CLI của Adaptive Web Scanner.

Ví dụ:
    python main.py --url http://127.0.0.1:5000 --mode both --max-requests 400
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

from config.settings import ScanSettings
from core.scanner import Scanner
from reporting.report_generator import (
    compute_coverage,
    compute_detection,
    load_ground_truth,
    write_html,
    write_json,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adaptive-web-scanner",
        description="Quét web thích ứng: khám phá endpoint từ response rồi kiểm chứng lỗ hổng.",
    )
    parser.add_argument("--url", required=True, help="URL target, ví dụ http://127.0.0.1:5000")
    parser.add_argument(
        "--mode",
        choices=["adaptive", "baseline", "ml", "both"],
        default="adaptive",
        help="adaptive = luật + khám phá thích ứng; baseline = wordlist; ml = chỉ dùng Random Forest",
    )
    parser.add_argument("--max-requests", type=int, default=400, help="Tổng số request tối đa")
    parser.add_argument("--depth", type=int, default=6, help="Độ sâu crawl tối đa")
    parser.add_argument("--delay", type=float, default=0.0, help="Nghỉ giữa các request (giây)")
    parser.add_argument(
        "--ground-truth",
        default=str(BASE_DIR.parent / "target" / "ground_truth.json"),
        help="Đường dẫn ground_truth.json để tính coverage/detection",
    )
    parser.add_argument("--out", default="../results", help="Thư mục xuất báo cáo (mặc định results/ ở gốc đồ án)")
    return parser


def print_table(rows: list[dict]) -> None:
    header = f"{'Chế độ':<10}{'Request':>9}{'Endpoint':>10}{'Coverage':>11}{'Detection':>11}{'Lỗ hổng':>9}{'Giây':>8}"
    print(header)
    print("-" * len(header))
    for row in rows:
        print(
            f"{row['mode']:<10}{row['requests']:>9}{row['endpoints']:>10}"
            f"{row['coverage']:>11}{row['detection']:>11}{row['findings']:>9}{row['seconds']:>8}"
        )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = ScanSettings(
        max_requests=args.max_requests,
        max_depth=args.depth,
        delay=args.delay,
        output_dir=args.out,
    )
    truth = load_ground_truth(args.ground_truth)
    modes = ["adaptive", "baseline"] if args.mode == "both" else [args.mode]
    out_path = Path(args.out)
    out_dir = out_path if out_path.is_absolute() else (BASE_DIR / out_path).resolve()

    rows: list[dict] = []
    for mode in modes:
        try:
            if mode == "ml":
                from core.ml_scanner import MLScanner

                report = MLScanner(settings).scan(args.url)
            else:
                report = Scanner(settings).scan(args.url, mode=mode)
                if mode != "baseline":
                    # Baseline giữ nguyên điểm mặc định; adaptive chấm rủi ro
                    # cùng công thức (1) để ưu tiên finding như báo cáo ML.
                    from ml.risk import assign_risk

                    assign_risk(report.findings)
        except ValueError as exc:
            print(f"Lỗi: {exc}", file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            print("\nĐã dừng theo yêu cầu.", file=sys.stderr)
            return 130

        coverage = compute_coverage(report, truth)
        detection = compute_detection(report, truth)
        metrics = {"coverage": coverage, "detection": detection}

        suffix = "ml_rf" if mode == "ml" else mode
        json_path = write_json(report, out_dir / f"report_{suffix}.json", metrics)
        html_path = write_html(report, out_dir / f"report_{suffix}.html", metrics)

        rows.append(
            {
                "mode": mode,
                "requests": report.request_count,
                "endpoints": len(report.endpoints),
                "coverage": f"{coverage['matched']}/{coverage['total']}",
                "detection": f"{detection['matched']}/{detection['total']}",
                "findings": len(report.findings),
                "seconds": f"{report.duration_s:.1f}",
            }
        )

        print(f"\n[{mode}] dừng vì: {report.stop_reason or '-'}")
        for finding in report.sorted_findings():
            print(
                f"  - {finding.severity:<8} {finding.vuln_type:<32} "
                f"{finding.method} {finding.url} [{finding.parameter}]"
            )
        if coverage.get("missing"):
            print(f"  endpoint bỏ sót: {', '.join(coverage['missing'])}")
        if detection.get("missing"):
            print(f"  lỗ hổng bỏ sót: {', '.join(detection['missing'])}")
        print(f"  báo cáo: {json_path.name}, {html_path.name}")

    print()
    print_table(rows)
    print(f"\nBáo cáo đầy đủ trong: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
