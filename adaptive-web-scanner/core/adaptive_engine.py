"""Bộ não thích ứng: quyết định hành động tiếp theo dựa trên kết quả phân tích.

Ba quyết định chính:
  1. Có nên dừng không (chạm giới hạn request / bị WAF chặn liên tiếp).
  2. Endpoint nào đáng đem đi kiểm chứng trước (có tham số, đường dẫn nhạy cảm).
  3. Mỗi tham số được thử bao nhiêu payload, theo thứ tự nào.
"""
from __future__ import annotations

from config.settings import ScanSettings
from core.analyzer import looks_blocked
from core.http_client import HttpClient, HttpResult
from detectors.base_detector import BaseDetector
from models.target import Endpoint, Parameter

SENSITIVE_HINTS = ("admin", "internal", "account", "order", "login", "tools", "download")


class AdaptiveEngine:
    def __init__(self, settings: ScanSettings) -> None:
        self.settings = settings
        self.blocked_streak = 0
        self.blocked_total = 0
        self.detected_endpoints: set[str] = set()
        self.access_checked: set[str] = set()

    def should_stop(self, client: HttpClient) -> tuple[bool, str]:
        if client.request_count >= self.settings.max_requests:
            return True, "max_requests"
        if self.blocked_streak >= 3:
            return True, "waf_blocked"
        return False, ""

    def observe(self, result: HttpResult) -> None:
        """Cập nhật trạng thái sau mỗi response."""
        if looks_blocked(result):
            self.blocked_streak += 1
            self.blocked_total += 1
        else:
            self.blocked_streak = 0

    def worth_probing(self, endpoint: Endpoint) -> bool:
        if endpoint.key in self.detected_endpoints:
            return False
        return bool(endpoint.probe_params())

    def priority(self, endpoint: Endpoint) -> int:
        """Điểm ưu tiên kiểm chứng: tham số nhiều và path nhạy cảm lên trước."""
        score = 0
        if any(hint in endpoint.url.lower() for hint in SENSITIVE_HINTS):
            score -= 10
        score -= len(endpoint.probe_params()) * 2
        if endpoint.form is not None:
            score -= 3
        return score

    def order_endpoints(self, endpoints: list[Endpoint]) -> list[Endpoint]:
        return sorted(endpoints, key=self.priority)

    def payload_limit(self, param: Parameter) -> int:
        """Tham số GET rẻ hơn POST nên cho thử nhiều payload hơn."""
        base = self.settings.max_payloads_per_param
        return base if param.location == "query" else max(2, base // 2)

    def mark_done(self, endpoint: Endpoint) -> None:
        self.detected_endpoints.add(endpoint.key)
