"""Phát hiện lỗi kiểm soát truy cập: thiếu xác thực, IDOR, bypass đăng nhập, CSRF.

Khác với các detector khác, nhóm này kiểm tra ở mức ENDPOINT (không phải từng
tham số), nên cài đặt qua check_endpoint() thay vì check().
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from core.analyzer import text_similarity
from detectors.base_detector import BaseDetector
from models.finding import Finding
from models.target import Endpoint, Parameter

PROTECTED_PREFIXES = ("admin", "internal")
IDOR_HINTS = ("order", "user", "account", "invoice", "profile", "customer")
DIGITS = re.compile(r"/(\d+)(?:/|$)")


class AccessControlDetector(BaseDetector):
    name = "Broken access control"
    cwe = "CWE-862"
    severity = "high"
    payload_group = ""

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        return []

    def check_endpoint(self, endpoint: Endpoint) -> list[Finding]:
        findings: list[Finding] = []
        findings += self._missing_auth(endpoint)
        findings += self._idor(endpoint)
        findings += self._auth_bypass(endpoint)
        findings += self._csrf(endpoint)
        return findings

    def _missing_auth(self, endpoint: Endpoint) -> list[Finding]:
        """Endpoint quản trị/nội bộ trả dữ liệu khi gửi request không kèm cookie."""
        if endpoint.method != "GET" or self.exhausted():
            return []
        path = urlsplit(endpoint.url).path.strip("/").lower()
        if not path.startswith(PROTECTED_PREFIXES):
            return []

        result = self.client.get(endpoint.url, fresh=True)
        if not result.ok or result.status != 200:
            return []

        cwe = "CWE-862"
        vuln = "Missing function-level authorization"
        severity = "critical" if path.startswith("admin") else "high"
        if path.startswith("internal"):
            cwe, vuln, severity = "CWE-200", "Information exposure", "high"

        return [
            Finding(
                vuln_type=vuln,
                cwe=cwe,
                severity=severity,
                method=endpoint.method,
                url=endpoint.url,
                parameter="",
                payload="request không kèm cookie/session",
                technique="missing-authorization",
                evidence=f"Trả 200 kèm dữ liệu thật dù không xác thực "
                f"(đường dẫn thuộc nhóm bảo vệ: /{path.split('/')[0]})",
                confidence="medium",
                request_excerpt=f"GET {endpoint.url} (fresh session)",
                response_excerpt=result.excerpt,
            )
        ]

    def _idor(self, endpoint: Endpoint) -> list[Finding]:
        """Đổi id sang bản ghi kế cận: nội dung khác đi nghĩa là không kiểm tra chủ sở hữu."""
        if endpoint.method != "GET" or self.exhausted():
            return []
        parts = urlsplit(endpoint.url)
        if not any(hint in parts.path.lower() for hint in IDOR_HINTS):
            return []
        match = DIGITS.search(parts.path)
        if not match:
            return []

        original_id = int(match.group(1))
        other_path = (
            parts.path[: match.start(1)]
            + str(original_id + 1)
            + parts.path[match.end(1) :]
        )
        other_url = urlunsplit((parts.scheme, parts.netloc, other_path, parts.query, ""))

        first = self.client.get(endpoint.url, fresh=True)
        if not first.ok or first.status != 200:
            return []
        second = self.client.get(other_url, fresh=True)
        if not second.ok or second.status != 200:
            return []
        if text_similarity(first.text, second.text) > 0.95:
            return []

        return [
            Finding(
                vuln_type="Insecure direct object reference",
                cwe="CWE-639",
                severity="high",
                method="GET",
                url=endpoint.url,
                parameter="id",
                payload=f"{original_id} → {original_id + 1}",
                technique="idor",
                evidence=f"Đổi id từ {original_id} sang {original_id + 1} vẫn trả dữ liệu "
                f"của bản ghi khác, không cần xác thực",
                confidence="medium",
                request_excerpt=f"GET {other_url} (fresh session)",
                response_excerpt=second.excerpt,
            )
        ]

    def _auth_bypass(self, endpoint: Endpoint) -> list[Finding]:
        """Gửi thông tin đăng nhập sai: nếu vẫn được chuyển vào trang bảo vệ là lỗi."""
        form = endpoint.form
        if form is None or form.method != "POST" or self.exhausted():
            return []
        if not any(f.field_type == "password" for f in form.fields):
            return []

        data = form.base_data(
            {
                next((f.name for f in form.fields if f.field_type == "password"), "password"): "sai-mat-khau",
                next((f.name for f in form.fields if f.name == "username"), "username"): "khong-ton-tai",
            }
        )
        result = self.client.request("POST", form.action, data=data, allow_redirects=False)
        location = result.redirect_to or ""
        if result.status not in {301, 302, 303, 307} or "login" in location:
            return []

        return [
            Finding(
                vuln_type="Authentication bypass",
                cwe="CWE-287",
                severity="critical",
                method="POST",
                url=form.action,
                parameter="username, password",
                payload="username=khong-ton-tai&password=sai-mat-khau",
                technique="weak-authentication",
                evidence=f"Đăng nhập bằng thông tin sai vẫn được chuyển hướng tới {location}",
                confidence="high",
                request_excerpt=f"POST {form.action} (sai thông tin đăng nhập)",
                response_excerpt=f"{result.status} → {location}",
            )
        ]

    def _csrf(self, endpoint: Endpoint) -> list[Finding]:
        """Gửi lại form nhưng bỏ hẳn token: nếu vẫn được nhận là thiếu kiểm tra CSRF."""
        form = endpoint.form
        if form is None or form.method != "POST" or self.exhausted():
            return []
        token_fields = [f.name for f in form.fields if "csrf" in f.name.lower() or "token" in f.name.lower()]
        if not token_fields:
            return []

        data = form.base_data()
        for name in token_fields:
            data.pop(name, None)

        result = self.client.request("POST", form.action, data=data, allow_redirects=False)
        if result.status not in {200, 302, 303}:
            return []

        return [
            Finding(
                vuln_type="Cross-site request forgery",
                cwe="CWE-352",
                severity="medium",
                method="POST",
                url=form.action,
                parameter=", ".join(token_fields),
                payload="bỏ hẳn token khỏi body",
                technique="missing-token-validation",
                evidence=f"Form có trường token nhưng server vẫn xử lý khi thiếu "
                f"(status {result.status})",
                confidence="medium",
                request_excerpt=f"POST {form.action} (không có {', '.join(token_fields)})",
                response_excerpt=result.excerpt,
            )
        ]
