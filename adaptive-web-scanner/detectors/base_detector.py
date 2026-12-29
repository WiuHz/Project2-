"""Lớp cơ sở: quy trình chèn payload, gửi request và xác nhận lỗ hổng."""
from __future__ import annotations

from abc import ABC, abstractmethod
from urllib.parse import urlsplit, urlunsplit

from config.settings import ScanSettings, load_payloads
from core.http_client import HttpClient, HttpResult
from models.finding import Finding
from models.target import Endpoint, Parameter


class BaseDetector(ABC):
    """Mỗi detector biết một nhóm lỗ hổng và một kho payload.

    Hợp đồng: check() chỉ trả Finding khi có BẰNG CHỨNG quan sát được
    (chữ ký lỗi, phản chiếu nguyên văn, marker, chênh lệch thời gian),
    không kết luận dựa trên phỏng đoán.
    """

    name: str = ""
    cwe: str = ""
    severity: str = "high"
    payload_group: str = ""

    def __init__(self, client: HttpClient, settings: ScanSettings) -> None:
        self.client = client
        self.settings = settings
        self.payloads = load_payloads(self.payload_group)
        # Trần request là giới hạn TOÀN CỤC của phiên quét, không phải chia riêng
        # cho từng detector — chia riêng sẽ khiến endpoint phát hiện muộn bị bỏ đói.
        self.max_requests: int = settings.max_requests

    def by_technique(self, *techniques: str) -> list[dict]:
        return [p for p in self.payloads if p.get("technique") in techniques]

    def exhausted(self) -> bool:
        return self.max_requests is not None and self.client.request_count >= self.max_requests

    def send(self, endpoint: Endpoint, param: Parameter, payload: str) -> HttpResult:
        if param.location == "body" and endpoint.form is not None:
            data = endpoint.form.base_data({param.name: payload})
            return self.client.request(
                endpoint.form.method,
                endpoint.form.action,
                data=data,
                allow_redirects=False,
            )
        # Bỏ query cũ trước khi chèn payload: nếu giữ lại, requests sẽ NỐI thêm
        # tham số và server lấy giá trị đầu tiên → payload không bao giờ tới nơi.
        parts = urlsplit(endpoint.url)
        base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        return self.client.get(
            base, params={param.name: payload}, allow_redirects=False
        )

    def target_of(self, endpoint: Endpoint, param: Parameter) -> tuple[str, str]:
        if param.location == "body" and endpoint.form is not None:
            return endpoint.form.method, endpoint.form.action
        return endpoint.method, endpoint.url

    def make_finding(
        self,
        endpoint: Endpoint,
        param: Parameter,
        payload: str,
        evidence: str,
        *,
        technique: str = "",
        confidence: str = "high",
        severity: str | None = None,
        result: HttpResult | None = None,
    ) -> Finding:
        method, url = self.target_of(endpoint, param)
        request_line = f"{method} {url} [{param.location}: {param.name}={payload}]"
        return Finding(
            vuln_type=self.name,
            cwe=self.cwe,
            severity=severity or self.severity,
            method=method,
            url=url,
            parameter=param.name,
            payload=payload,
            technique=technique,
            evidence=evidence,
            confidence=confidence,
            request_excerpt=request_line,
            response_excerpt=result.excerpt if result is not None else "",
        )

    @abstractmethod
    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        """Kiểm tra một tham số của endpoint, trả danh sách finding."""

    def check_endpoint(self, endpoint: Endpoint) -> list[Finding]:
        """Kiểm tra ở mức endpoint (dùng cho lỗi kiểm soát truy cập)."""
        return []
