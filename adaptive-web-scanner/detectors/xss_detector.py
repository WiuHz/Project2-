"""Phát hiện XSS: reflected (kiểm tra ngữ cảnh phản chiếu) và stored (gửi form rồi đọc lại)."""
from __future__ import annotations

from core.analyzer import find_reflection
from core.http_client import HttpClient
from config.settings import ScanSettings
from detectors.base_detector import BaseDetector
from models.finding import Finding
from models.target import Endpoint, Parameter

STORED_PAYLOAD = "<img src=x onerror=alert(1)>"

CONTEXT_LABEL = {
    "html": "thẻ HTML",
    "attribute": "thuộc tính",
    "attribute_double": "thuộc tính bao bằng nháy kép",
    "attribute_single": "thuộc tính bao bằng nháy đơn",
    "script": "khối <script>",
    "none": "không xác định",
}


class XssDetector(BaseDetector):
    name = "Cross-site scripting"
    cwe = "CWE-79"
    severity = "high"
    payload_group = "xss"

    def __init__(self, client: HttpClient, settings: ScanSettings) -> None:
        super().__init__(client, settings)
        self._stored_done: set[str] = set()

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        reflected = self._reflected(endpoint, param)
        if reflected:
            return reflected
        return self._stored(endpoint, param)

    def _reflected(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        for item in self.payloads:
            if self.exhausted():
                break
            payload = item["payload"]
            # Payload không chứa '<' thì không tạo được thẻ, phản chiếu nguyên văn
            # cũng không gây thực thi — bỏ qua để tránh dương tính giả.
            if "<" not in payload:
                continue
            result = self.send(endpoint, param, payload)
            reflection = find_reflection(result.text, payload)

            if not reflection.found:
                continue
            if reflection.escaped:
                # Phản chiếu nhưng đã bị escape → không phải lỗ hổng
                continue

            context = CONTEXT_LABEL.get(reflection.context, reflection.context)
            return [
                self.make_finding(
                    endpoint,
                    param,
                    payload,
                    f"Payload phản chiếu nguyên văn trong ngữ cảnh {context} "
                    f"(không escape) — trình duyệt sẽ thực thi",
                    technique="reflected",
                    result=result,
                )
            ]
        return []

    def _stored(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        """Gửi payload qua form rồi đọc lại trang để tìm phản chiếu đã lưu."""
        if endpoint.form is None or endpoint.form.method != "POST":
            return []
        if endpoint.key in self._stored_done or self.exhausted():
            return []

        data = endpoint.form.base_data({param.name: STORED_PAYLOAD})
        submitted = self.client.request(
            "POST", endpoint.form.action, data=data, allow_redirects=False
        )
        if not submitted.ok:
            return []

        self._stored_done.add(endpoint.key)
        if self.exhausted():
            return []

        page = self.client.get(endpoint.form.action)
        reflection = find_reflection(page.text, STORED_PAYLOAD)
        if not reflection.found or reflection.escaped:
            return []

        context = CONTEXT_LABEL.get(reflection.context, reflection.context)
        return [
            self.make_finding(
                endpoint,
                param,
                STORED_PAYLOAD,
                f"Payload gửi qua form được lưu và render lại nguyên văn "
                f"trong ngữ cảnh {context}",
                technique="stored",
                result=page,
            )
        ]
