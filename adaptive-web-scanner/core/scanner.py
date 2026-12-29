"""Điều phối vòng lặp quét: khám phá → kiểm chứng → điều chỉnh → kết luận."""
from __future__ import annotations

import time
from datetime import datetime
from urllib.parse import urljoin, urlsplit

from config.settings import ScanSettings, load_wordlist
from core.adaptive_engine import AdaptiveEngine
from core.analyzer import SoftNotFoundDetector
from core.crawler import Crawler, is_static, normalize_url, params_from_url, parse_page
from core.http_client import HttpClient
from detectors.base_detector import BaseDetector
from detectors.access_control_detector import AccessControlDetector
from detectors.common_detector import (
    CommandInjectionDetector,
    OpenRedirectDetector,
    PathTraversalDetector,
    SstiDetector,
)
from detectors.sqli_detector import SqliDetector
from detectors.xss_detector import XssDetector
from models.finding import ScanReport
from models.target import Endpoint, Parameter


def default_detectors(
    client: HttpClient, settings: ScanSettings
) -> list[BaseDetector]:
    detectors: list[BaseDetector] = [AccessControlDetector(client, settings)]
    detectors += [
        SqliDetector(client, settings),
        XssDetector(client, settings),
        PathTraversalDetector(client, settings),
        CommandInjectionDetector(client, settings),
        OpenRedirectDetector(client, settings),
        SstiDetector(client, settings),
    ]
    return detectors


class Scanner:
    """Quét theo luật: khám phá thích ứng + detector luật (không dùng ML)."""

    def __init__(self, settings: ScanSettings) -> None:
        self.settings = settings
        self.detectors: list[BaseDetector] = []
        self._crawl_count = 0

    def scan(self, target: str, mode: str = "adaptive", detect: bool = True) -> ScanReport:
        if not target.startswith(("http://", "https://")):
            raise ValueError("target phải bắt đầu bằng http:// hoặc https://")

        started = datetime.now()
        report = ScanReport(
            target=target,
            mode=mode,
            started_at=started.isoformat(timespec="seconds"),
        )
        report.notes.append(
            f"Giới hạn: {self.settings.max_requests} request "
            f"({self.settings.crawl_limit} khám phá / {self.settings.detection_limit} kiểm chứng)"
        )

        parts = urlsplit(target)
        origin = f"{parts.scheme}://{parts.netloc}"
        seed = normalize_url(target, target, origin) or target

        client = HttpClient(self.settings)
        soft = SoftNotFoundDetector()
        engine = AdaptiveEngine(self.settings)
        self.detectors = default_detectors(client, self.settings) if detect else []
        self._crawl_count = 0

        began = time.perf_counter()
        try:
            if mode == "baseline":
                report.notes.append("Chế độ baseline: chỉ duyệt wordlist, không phân tích response")
                self._scan_baseline(seed, origin, report, client, soft, engine)
            else:
                report.notes.append(
                    "Chế độ adaptive: đọc response để sinh request tiếp theo, "
                    "hiệu chỉnh soft-404 trước khi đếm endpoint"
                )
                if soft.calibrate(client, origin).ok:
                    report.notes.append("Đã hiệu chỉnh soft-404 bằng 1 request dò path ngẫu nhiên")
                self._scan_adaptive(seed, origin, report, client, soft, engine)
        finally:
            report.request_count = client.request_count
            report.duration_s = time.perf_counter() - began
            client.close()

        return report

    def _scan_adaptive(
        self,
        seed: str,
        origin: str,
        report: ScanReport,
        client: HttpClient,
        soft: SoftNotFoundDetector,
        engine: AdaptiveEngine,
    ) -> None:
        crawler = Crawler(self.settings)
        crawler.push(seed, 0, "seed")
        report.stop_reason = "queue_empty"

        while len(crawler):
            stop, reason = engine.should_stop(client)
            if stop:
                report.stop_reason = reason
                break
            if self._crawl_count >= self.settings.crawl_limit:
                report.stop_reason = "crawl_limit"
                break

            item = crawler.pop()
            self._crawl_count += 1
            result = client.get(item.url, allow_redirects=False)
            engine.observe(result)

            if not result.ok:
                continue

            if 300 <= (result.status or 0) < 400:
                # Endpoint redirect vẫn là endpoint: ghi nhận rồi đi tiếp theo Location
                self._add_endpoint(
                    report,
                    Endpoint(
                        url=item.url,
                        method="GET",
                        source=item.source,
                        depth=item.depth,
                        status=result.status or 0,
                        content_type=result.content_type,
                        params=params_from_url(item.url),
                    ),
                )
                target_url = normalize_url(result.redirect_to, item.url, origin)
                if target_url and not is_static(target_url) and item.depth < self.settings.max_depth:
                    crawler.push(target_url, item.depth + 1, "redirect")
                continue

            if result.status != 200 or soft.is_soft_404(result):
                continue

            page = parse_page(result.text, result.content_type, item.url)
            endpoint = self._add_endpoint(
                report,
                Endpoint(
                    url=item.url,
                    method="GET",
                    source=item.source,
                    depth=item.depth,
                    status=200,
                    content_type=result.content_type,
                    title=page.title,
                    params=params_from_url(item.url),
                    ids=list(page.ids),
                ),
            )
            self._probe(endpoint, report, client, engine)

            for form in page.forms:
                if form.method == "POST":
                    form_endpoint = self._add_endpoint(
                        report,
                        Endpoint(
                            url=form.action,
                            method="POST",
                            source="form",
                            depth=item.depth,
                            form=form,
                        ),
                    )
                else:
                    # Form GET: tham số nằm trên query string
                    form_endpoint = self._add_endpoint(
                        report,
                        Endpoint(
                            url=form.action,
                            method="GET",
                            source="form",
                            depth=item.depth,
                            params=[Parameter(f.name, "query") for f in form.text_fields()],
                        ),
                    )
                self._probe(form_endpoint, report, client, engine)

                # Form GET: gửi thử với giá trị mặc định để lộ nhánh nội dung
                # phụ thuộc tham số (bẫy T5 — link chỉ hiện khi q khác rỗng).
                if form.method == "GET" and self._crawl_count < self.settings.crawl_limit:
                    self._crawl_count += 1
                    probe = client.get(
                        form.action, params=form.base_data(), allow_redirects=False
                    )
                    engine.observe(probe)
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

    def _scan_baseline(
        self,
        seed: str,
        origin: str,
        report: ScanReport,
        client: HttpClient,
        soft: SoftNotFoundDetector,
        engine: AdaptiveEngine,
    ) -> None:
        entries = load_wordlist()
        report.notes.append(f"Wordlist: {len(entries)} mục")
        report.notes.append(
            "Baseline KHÔNG hiệu chỉnh soft-404 (bẫy T6): mọi path trả 200 đều được "
            "coi là endpoint, nên finding trên các path không tồn tại là dương tính giả"
        )
        report.stop_reason = "wordlist_exhausted"

        base = seed if seed.endswith("/") else f"{seed}/"
        for entry in entries:
            stop, reason = engine.should_stop(client)
            if stop:
                report.stop_reason = reason
                break
            if self._crawl_count >= self.settings.crawl_limit:
                report.stop_reason = "crawl_limit"
                break

            url = normalize_url(entry if entry.startswith("http") else urljoin(base, entry), seed, origin)
            if url is None:
                continue

            self._crawl_count += 1
            result = client.get(url, allow_redirects=False)
            engine.observe(result)
            # Baseline không hiệu chỉnh soft-404: mọi status 200 đều bị coi là endpoint
            if not result.ok or result.status != 200:
                continue

            endpoint = Endpoint(
                url=url,
                method="GET",
                source="wordlist",
                depth=0,
                status=200,
                content_type=result.content_type,
                params=params_from_url(url),
            )
            report.endpoints.append(endpoint)
            self._probe(endpoint, report, client, engine)

    @staticmethod
    def _add_endpoint(report: ScanReport, endpoint: Endpoint) -> Endpoint:
        """Gộp endpoint trùng khoá: giữ một bản ghi, bổ sung tham số mới."""
        for existing in report.endpoints:
            if existing.key != endpoint.key:
                continue
            known = {(p.name, p.location) for p in existing.params}
            for param in endpoint.params:
                if (param.name, param.location) not in known:
                    existing.params.append(param)
                    known.add((param.name, param.location))
            if existing.form is None and endpoint.form is not None:
                existing.form = endpoint.form
            return existing
        report.endpoints.append(endpoint)
        return endpoint

    def _probe(
        self,
        endpoint: Endpoint,
        report: ScanReport,
        client: HttpClient,
        engine: AdaptiveEngine,
    ) -> None:
        if endpoint.key in engine.detected_endpoints:
            return

        # Lớp 1: kiểm tra mức endpoint (kiểm soát truy cập) — chỉ chạy một lần
        if endpoint.key not in engine.access_checked:
            engine.access_checked.add(endpoint.key)
            for detector in self.detectors:
                if client.request_count >= self.settings.max_requests:
                    return
                for finding in detector.check_endpoint(endpoint):
                    report.add_finding(finding)

        # Lớp 2: kiểm tra theo tham số (injection)
        params = endpoint.probe_params()
        if not params:
            return

        for param in params:
            for detector in self.detectors:
                if client.request_count >= self.settings.max_requests:
                    return
                if detector.exhausted():
                    continue
                for finding in detector.check(endpoint, param):
                    report.add_finding(finding)
        engine.mark_done(endpoint)
