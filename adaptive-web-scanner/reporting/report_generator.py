"""Xuất báo cáo JSON/HTML và đối chiếu kết quả với ground truth."""
from __future__ import annotations

import html
import json
from pathlib import Path

from models.finding import ScanReport
from models.target import pattern_key

SEVERITY_COLOR = {
    "critical": "#b3261e",
    "high": "#d4622a",
    "medium": "#8a6d1f",
    "low": "#3c6e47",
    "info": "#4a5568",
}


def load_ground_truth(path: str | Path) -> dict:
    file = Path(path)
    if not file.exists():
        return {}
    return json.loads(file.read_text(encoding="utf-8"))


def _truth_key(method: str, path: str) -> str:
    sample = path if path.startswith("http") else f"http://truth.local{path}"
    return pattern_key(method, sample)


def _path_key(method: str, url: str) -> str:
    """Khoá chỉ theo path: ground truth ghi '/download', finding ghi '/download?file=…'."""
    return pattern_key(method, url).split("?", 1)[0]


def compute_coverage(report: ScanReport, truth: dict) -> dict:
    """So khớp endpoint tìm được với bản đồ endpoint kỳ vọng."""
    endpoints = truth.get("endpoints", [])
    if not endpoints:
        return {"total": 0, "matched": 0, "found": len(report.endpoints), "missing": []}

    found_keys = {e.key for e in report.endpoints}
    matched, missing = [], []
    for item in endpoints:
        key = _truth_key(item["method"], item.get("sample") or item["path"])
        (matched if key in found_keys else missing).append(item["id"])

    return {
        "total": len(endpoints),
        "matched": len(matched),
        "found": len(report.endpoints),
        "missing": missing,
    }


def compute_detection(report: ScanReport, truth: dict) -> dict:
    """So khớp finding với danh sách lỗ hổng kỳ vọng."""
    block = truth.get("vulnerabilities", {})
    items = block.get("items", []) if isinstance(block, dict) else []
    if not items:
        return {"total": 0, "matched": 0, "missing": []}

    matched, missing = [], []
    for item in items:
        key = _path_key(item["method"], item["path"])
        params = item.get("params") or []
        hit = False
        for finding in report.findings:
            if _path_key(finding.method, finding.url) != key:
                continue
            if not params:
                hit = True
                break
            found_params = {p.strip() for p in finding.parameter.split(",") if p.strip()}
            if found_params & set(params):
                hit = True
                break
        (matched if hit else missing).append(item["id"])

    return {"total": len(items), "matched": len(matched), "missing": missing}


def write_json(report: ScanReport, path: str | Path, extra: dict | None = None) -> Path:
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    payload = report.to_dict()
    if extra:
        payload["metrics"] = extra
    file.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return file


def write_html(report: ScanReport, path: str | Path, extra: dict | None = None) -> Path:
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    summary = report.summary()
    metrics = extra or {}

    rows = []
    for finding in report.sorted_findings():
        color = SEVERITY_COLOR.get(finding.severity, "#4a5568")
        rows.append(
            "<tr>"
            f'<td><span class="sev" style="background:{color}">{html.escape(finding.severity)}</span></td>'
            f"<td>{html.escape(finding.vuln_type)}<br><small>{html.escape(finding.cwe)}</small></td>"
            f"<td><code>{html.escape(finding.method)} {html.escape(finding.url)}</code>"
            f"<br><small>param: {html.escape(finding.parameter or '-')}</small></td>"
            f"<td><code>{html.escape(finding.payload)}</code></td>"
            f"<td>{html.escape(finding.evidence)}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="5">Không phát hiện lỗ hổng nào.</td></tr>')

    endpoint_rows = "".join(
        f"<tr><td><code>{html.escape(e.method)} {html.escape(e.url)}</code></td>"
        f"<td>{html.escape(e.source)}</td><td>{len(e.probe_params())}</td></tr>"
        for e in report.endpoints
    ) or '<tr><td colspan="3">Không có endpoint.</td></tr>'

    coverage = metrics.get("coverage", {})
    detection = metrics.get("detection", {})

    document = f"""<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><title>Báo cáo quét — {html.escape(report.target)}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:32px;color:#1f2933;line-height:1.5}}
h1{{font-size:20px;font-weight:600;margin-bottom:4px}}
h2{{font-size:15px;font-weight:600;margin-top:28px}}
table{{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}}
th,td{{border:1px solid #d8dee9;padding:8px;text-align:left;vertical-align:top}}
th{{background:#f4f6f8;font-weight:600}}
code{{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}}
.sev{{color:#fff;padding:1px 6px;border-radius:4px;font-size:11px}}
.kpi{{display:flex;gap:24px;margin-top:12px;font-size:13px}}
.kpi div{{border:1px solid #d8dee9;border-radius:8px;padding:10px 14px;min-width:120px}}
.kpi b{{display:block;font-size:18px}}
small{{color:#616e7c}}
</style></head><body>
<h1>Báo cáo quét bảo mật</h1>
<small>Target: {html.escape(report.target)} · chế độ {html.escape(report.mode)} · {html.escape(report.started_at)}</small>
<div class="kpi">
  <div><b>{summary['request_count']}</b>request</div>
  <div><b>{summary['endpoint_count']}</b>endpoint</div>
  <div><b>{summary['finding_count']}</b>lỗ hổng</div>
  <div><b>{coverage.get('matched', 0)}/{coverage.get('total', 0)}</b>coverage</div>
  <div><b>{detection.get('matched', 0)}/{detection.get('total', 0)}</b>detection</div>
  <div><b>{summary['duration_s']}s</b>thời gian</div>
</div>
<h2>Lỗ hổng phát hiện</h2>
<table><tr><th>Mức</th><th>Loại</th><th>Vị trí</th><th>Payload</th><th>Bằng chứng</th></tr>
{''.join(rows)}
</table>
<h2>Endpoint đã khám phá</h2>
<table><tr><th>Endpoint</th><th>Nguồn</th><th>Số tham số</th></tr>
{endpoint_rows}
</table>
<h2>Ghi chú phương pháp</h2>
<ul>{''.join(f'<li>{html.escape(n)}</li>' for n in report.notes)}</ul>
<p><small>Dừng vì: {html.escape(report.stop_reason or '-')}</small></p>
</body></html>
"""
    file.write_text(document, encoding="utf-8")
    return file
