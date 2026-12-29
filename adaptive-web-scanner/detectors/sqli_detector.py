"""Phát hiện SQL injection: error-based, boolean-based, time-based."""
from __future__ import annotations

from core.analyzer import find_db_error, text_similarity
from core.http_client import HttpResult
from detectors.base_detector import BaseDetector
from models.finding import Finding
from models.target import Endpoint, Parameter


class SqliDetector(BaseDetector):
    name = "SQL injection"
    cwe = "CWE-89"
    severity = "high"
    payload_group = "sqli"

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        found = self._error_based(endpoint, param)
        if found:
            return found
        found = self._boolean_based(endpoint, param)
        if found:
            return found
        return self._time_based(endpoint, param)

    def _error_based(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        """Chèn ký tự phá cú pháp rồi tìm chữ ký lỗi của DB trong response."""
        for item in self.by_technique("error", "union"):
            if self.exhausted():
                break
            result = self.send(endpoint, param, item["payload"])
            signature = find_db_error(result.text)
            if signature:
                return [
                    self.make_finding(
                        endpoint,
                        param,
                        item["payload"],
                        f"Response chứa chữ ký lỗi cơ sở dữ liệu: '{signature}' "
                        f"(status {result.status})",
                        technique="error-based",
                        result=result,
                    )
                ]
        return []

    def _boolean_based(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        """So sánh cặp payload đúng/sai: nội dung phải khác nhau rõ rệt."""
        true_items = self.by_technique("boolean_true")
        false_items = self.by_technique("boolean_false")
        if not true_items or not false_items:
            return []

        for true_item in true_items:
            for false_item in false_items:
                if self.exhausted():
                    return []
                true_result = self.send(endpoint, param, true_item["payload"])
                false_result = self.send(endpoint, param, false_item["payload"])
                if not true_result.ok or not false_result.ok:
                    continue
                if true_result.status != false_result.status:
                    continue

                sim = text_similarity(true_result.text, false_result.text)
                len_true, len_false = len(true_result.text), len(false_result.text)
                bigger = max(len_true, len_false, 1)
                delta = abs(len_true - len_false) / bigger

                if sim < 0.90 and delta > 0.20:
                    return [
                        self.make_finding(
                            endpoint,
                            param,
                            f"{true_item['payload']}  vs  {false_item['payload']}",
                            "Cặp payload đúng/sai cho nội dung khác nhau: "
                            f"độ giống {sim:.2f}, chênh lệch độ dài {delta:.0%}",
                            technique="boolean-based",
                            confidence="medium",
                            result=true_result,
                        )
                    ]
        return []

    def _time_based(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        """Payload gây trễ: thời gian phản hồi vượt ngưỡng cấu hình."""
        for item in self.by_technique("time"):
            if self.exhausted():
                break
            result = self.send(endpoint, param, item["payload"])
            if result.ok and result.elapsed_ms / 1000 >= self.settings.time_based_threshold_s:
                return [
                    self.make_finding(
                        endpoint,
                        param,
                        item["payload"],
                        f"Thời gian phản hồi {result.elapsed_ms / 1000:.2f}s "
                        f"vượt ngưỡng {self.settings.time_based_threshold_s}s",
                        technique="time-based",
                        confidence="medium",
                        result=result,
                    )
                ]
        return []
