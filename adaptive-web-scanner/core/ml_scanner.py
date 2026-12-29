"""MLScanner — quét lỗ hổng CHỈ bằng mô hình Random Forest, theo pipeline của paper.

    crawl tìm input → fuzz payload OWASP → trích 20 đặc trưng → Random Forest
    phân lớp → chấm điểm rủi ro (công thức 1) → báo cáo

Không có detector luật, không có adaptive engine: mọi kết luận lỗ hổng đều do
mô hình đưa ra kèm xác suất. Crawler ở đây chỉ làm đúng một việc là tìm các
trường nhập liệu (input field) để đưa vào pha fuzzing, giống bước "automated
crawling to identify input fields" trong paper.
"""
from __future__ import annotations

import time
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

from config.settings import ScanSettings
from core.analyzer import SoftNotFoundDetector
from core.crawler import Crawler, is_static, normalize_url, params_from_url, parse_page
from core.http_client import HttpClient, HttpResult
from detectors.ml_detector import MODEL_PATH, MODEL_RF_PATH, VULN_TYPES, load_model
from ml.features import extract_features
from ml.risk import assign_risk
from models.finding import Finding, ScanReport
from models.target import Endpoint, Parameter

# Bộ payload fuzzing: đại diện cho 6 họ lỗ hổng, bỏ payload time-based để
# không tốn ~12 giây mỗi lần gửi.
FUZZ_PAYLOADS: list[tuple[str, str]] = [
    ("'", "sqli"),
    ("\"", "sqli"),
    ("%' OR '1'='1", "sqli"),
    ("%' UNION SELECT 1,2,3--", "sqli"),
    ("<script>alert(1)</script>", "xss"),
    ("<img src=x onerror=alert(1)>", "xss"),
    ("\"><svg onload=alert(1)>", "xss"),
    ("127.0.0.1 & echo VULN_MARKER", "cmdi"),
    ("../app.py", "lfi"),
    ("..\\app.py", "lfi"),
    ("https://example.org", "open_redirect"),
    ("http://example.org/x", "open_redirect"),
    ("//example.org", "open_redirect"),
    ("{{7*7}}", "ssti"),
    ("{{7*8}}", "ssti"),
]


def _send_value(
    client: HttpClient, endpoint: Endpoint, param: Parameter, value: str
) -> HttpResult:
    parts = urlsplit(endpoint.url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return client.get(base, params={param.name: value}, allow_redirects=False)


class MLScanner:
    def __init__(
        self,
        settings: ScanSettings,
        threshold: float = 0.5,
    ) -> None:
        self.settings = settings
        self.threshold = threshold
        path = MODEL_RF_PATH if MODEL_RF_PATH.exists() else MODEL_PATH
        self.model = load_model(path)

    def scan(self, target: str) -> ScanReport:
        if self.model is None:
            raise RuntimeError("Chưa có ml/model.json — chạy `python -m ml.train` trước")
        if not target.startswith(("http://", "https://")):
            raise ValueError("target phải bắt đầu bằng http:// hoặc https://")

        started = datetime.now()
        began = time.perf_counter()
        report = ScanReport(
            target=target,
            mode="ml",
            started_at=started.isoformat(timespec="seconds"),
        )
        report.notes.append(
            "Pipeline ML: crawl tìm input → fuzz payload → 20 đặc trưng → "
            "Random Forest phân lớp → risk score (công thức 1)"
        )
        report.notes.append("Bộ phân lớp: Random Forest (50 cây)")
        report.notes.append(
            f"Ngưỡng xác suất {self.threshold}; giới hạn {self.settings.max_requests} request "
            f"({self.settings.crawl_limit} crawl / {self.settings.detection_limit} fuzz)"
        )

        parts = urlsplit(target)
        origin = f"{parts.scheme}://{parts.netloc}"
        seed = normalize_url(target, target, origin) or target
        client = HttpClient(self.settings)
        soft = SoftNotFoundDetector()
        try:
            if soft.calibrate(client, origin).ok:
                report.notes.append("Đã hiệu chỉnh soft-404 bằng 1 request dò path ngẫu nhiên")
            endpoints = self._crawl(seed, origin, client, soft, report)
            report.notes.append(f"Crawler tìm được {len(endpoints)} endpoint có tham số")
            self._fuzz(endpoints, client, report)
            report.stop_reason = (
                "max_requests"
                if client.request_count >= self.settings.max_requests
                else "completed"
            )
        finally:
            report.request_count = client.request_count
            report.duration_s = time.perf_counter() - began
            client.close()
        return report

    def _crawl(
        self,
        seed: str,
        origin: str,
        client: HttpClient,
        soft: SoftNotFoundDetector,
        report: ScanReport,
    ) -> list[Endpoint]:
        crawler = Crawler(self.settings)
        crawler.push(seed, 0, "seed")
        endpoints: list[Endpoint] = []
        by_key: dict[str, Endpoint] = {}
        crawl_count = 0

        def add(endpoint: Endpoint) -> Endpoint:
            existing = by_key.get(endpoint.key)
            if existing is not None:
                known = {(p.name, p.location) for p in existing.params}
                for param in endpoint.params:
                    if (param.name, param.location) not in known:
                        existing.params.append(param)
                        known.add((param.name, param.location))
                return existing
            by_key[endpoint.key] = endpoint
            endpoints.append(endpoint)
            report.endpoints.append(endpoint)
            return endpoint

        while len(crawler) and crawl_count < self.settings.crawl_limit:
            if client.request_count >= self.settings.max_requests:
                break
            item = crawler.pop()
            crawl_count += 1
            result = client.get(item.url, allow_redirects=False)
            if not result.ok:
                continue

            if 300 <= (result.status or 0) < 400:
                next_url = normalize_url(result.redirect_to, item.url, origin)
                if next_url and not is_static(next_url) and item.depth < self.settings.max_depth:
                    crawler.push(next_url, item.depth + 1, "redirect")
                continue

            if result.status != 200 or soft.is_soft_404(result):
                continue

            page = parse_page(result.text, result.content_type, item.url)
            add(
                Endpoint(
                    url=item.url,
                    method="GET",
                    source=item.source,
                    depth=item.depth,
                    status=200,
                    content_type=result.content_type,
                    title=page.title,
                    params=params_from_url(item.url),
                )
            )

            for form in page.forms:
                if form.method != "GET":
                    # Crawler có thấy form POST nên vẫn ghi nhận endpoint;
                    # mô hình hiện chỉ phân tích tham số GET nên không fuzz.
                    add(
                        Endpoint(
                            url=form.action,
                            method="POST",
                            source="form",
                            depth=item.depth,
                            form=form,
                        )
                    )
                    continue
                params = [Parameter(f.name, "query") for f in form.text_fields()]
                if params:
                    add(
                        Endpoint(
                            url=form.action,
                            method="GET",
                            source="form",
                            depth=item.depth,
                            params=params,
                        )
                    )
                if crawl_count < self.settings.crawl_limit:
                    crawl_count += 1
                    probe = client.get(form.action, params=form.base_data(), allow_redirects=False)
                    if probe.ok and probe.status == 200 and not soft.is_soft_404(probe):
                        sub_page = parse_page(probe.text, probe.content_type, form.action)
                        for candidate in sub_page.urls:
                            next_url = normalize_url(candidate, form.action, origin)
                            if next_url and not is_static(next_url):
                                crawler.push(next_url, item.depth + 1, "form")

            if item.depth >= self.settings.max_depth:
                continue
            for candidate in page.urls:
                next_url = normalize_url(candidate, item.url, origin)
                if next_url and not is_static(next_url):
                    crawler.push(next_url, item.depth + 1, "link")

        return endpoints

    def _fuzz(self, endpoints: list[Endpoint], client: HttpClient, report: ScanReport) -> None:
        for endpoint in endpoints:
            params = [p for p in endpoint.params if p.location == "query"]
            for param in params:
                if client.request_count >= self.settings.max_requests:
                    return
                baseline = _send_value(client, endpoint, param, "test")
                if not baseline.ok:
                    continue

                # Với mỗi nhãn lỗ hổng chỉ giữ lần dự đoán tự tin nhất
                best: dict[str, tuple[float, str, HttpResult]] = {}
                for payload, _family in FUZZ_PAYLOADS:
                    if client.request_count >= self.settings.max_requests:
                        break
                    result = _send_value(client, endpoint, param, payload)
                    if not result.ok:
                        continue
                    features = extract_features(payload, baseline, result, endpoint.url)
                    proba = dict(zip(self.model.classes_, self.model.predict_proba(features)))
                    label = max(proba, key=proba.get)
                    confidence = proba[label]
                    if label == "benign" or confidence < self.threshold:
                        continue
                    if label not in best or confidence > best[label][0]:
                        best[label] = (confidence, payload, result)

                for label, (confidence, payload, result) in best.items():
                    vuln_type, cwe, _severity = VULN_TYPES.get(label, (label, "CWE-20", "medium"))
                    report.add_finding(
                        Finding(
                            vuln_type=vuln_type,
                            cwe=cwe,
                            severity="medium",
                            method=endpoint.method,
                            url=endpoint.url,
                            parameter=param.name,
                            payload=payload,
                            technique="ml-rf",
                            evidence=(
                                f"Random Forest phân lớp '{label}' với xác suất "
                                f"{confidence:.2f} (ngưỡng {self.threshold:.2f})"
                            ),
                            confidence=f"{confidence:.2f}",
                            request_excerpt=f"GET {endpoint.url} [{param.name}={payload}]",
                            response_excerpt=result.excerpt,
                        )
                    )

        assign_risk(report.findings)
