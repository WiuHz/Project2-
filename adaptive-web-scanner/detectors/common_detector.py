"""Phát hiện path traversal, command injection, open redirect và SSTI."""
from __future__ import annotations

import html

from detectors.base_detector import BaseDetector
from models.finding import Finding
from models.target import Endpoint, Parameter


def _escaped(value: str) -> str:
    return html.escape(value, quote=True)


class _TechniqueDetector(BaseDetector):
    """Khung chung: lọc payload theo technique rồi tìm marker trong response."""

    payload_group = "common"
    technique = ""

    def items(self) -> list[dict]:
        return self.by_technique(self.technique)


class PathTraversalDetector(_TechniqueDetector):
    name = "Path traversal"
    cwe = "CWE-22"
    severity = "high"
    technique = "path_traversal"

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        for item in self.items():
            if self.exhausted():
                break
            result = self.send(endpoint, param, item["payload"])
            marker = item.get("marker", "")
            if result.ok and result.status == 200 and marker and marker in result.text:
                return [
                    self.make_finding(
                        endpoint,
                        param,
                        item["payload"],
                        f"Đọc được nội dung ngoài thư mục cho phép "
                        f"(tìm thấy dấu hiệu '{marker}' trong response)",
                        technique="path_traversal",
                        result=result,
                    )
                ]
        return []


class CommandInjectionDetector(_TechniqueDetector):
    name = "OS command injection"
    cwe = "CWE-78"
    severity = "critical"
    technique = "command_injection"

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        for item in self.items():
            if self.exhausted():
                break
            payload = item["payload"]
            result = self.send(endpoint, param, payload)
            marker = item.get("marker", "")
            if not (result.ok and marker and marker in result.text):
                continue
            # Marker có thể xuất hiện chỉ vì server phản chiếu lại payload.
            # Phần "lệnh" (payload bỏ marker) phải BIẾN MẤT thì mới là thực thi thật.
            fragment = payload.replace(marker, "").strip()
            if fragment and (fragment in result.text or _escaped(fragment) in result.text):
                continue
            return [
                self.make_finding(
                    endpoint,
                    param,
                    payload,
                    f"Lệnh phụ được thực thi, marker '{marker}' xuất hiện trong output "
                    f"trong khi phần lệnh không bị phản chiếu lại",
                    technique="command_injection",
                    result=result,
                )
            ]
        return []


class OpenRedirectDetector(_TechniqueDetector):
    name = "Open redirect"
    cwe = "CWE-601"
    severity = "medium"
    technique = "open_redirect"

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        for item in self.items():
            if self.exhausted():
                break
            result = self.send(endpoint, param, item["payload"])
            marker = item.get("marker", "")
            if result.status in {301, 302, 303, 307, 308} and marker in result.redirect_to:
                return [
                    self.make_finding(
                        endpoint,
                        param,
                        item["payload"],
                        f"Server redirect sang domain ngoài: {result.redirect_to}",
                        technique="open_redirect",
                        result=result,
                    )
                ]
        return []


class SstiDetector(_TechniqueDetector):
    name = "Server-side template injection"
    cwe = "CWE-1336"
    severity = "critical"
    technique = "ssti"

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        for item in self.items():
            if self.exhausted():
                break
            payload = item["payload"]
            result = self.send(endpoint, param, payload)
            marker = item.get("marker", "")
            # Marker phải xuất hiện trong khi chính payload đã biến mất
            if result.ok and marker and marker in result.text and payload not in result.text:
                return [
                    self.make_finding(
                        endpoint,
                        param,
                        payload,
                        f"Template engine đã đánh giá payload: chuỗi '{payload}' "
                        f"biến thành '{marker}' trong response",
                        technique="ssti",
                        result=result,
                    )
                ]
        return []
