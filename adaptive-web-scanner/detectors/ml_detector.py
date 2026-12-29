"""Phân lớp injection bằng mô hình Random Forest đã huấn luyện (ml/model.json).

Mỗi tham số query được gửi một bộ payload đại diện; đặc trưng của từng cặp
(payload, response) được đưa qua Random Forest để phân lớp benign / sqli / xss /
cmdi / lfi / open_redirect / ssti. Kết luận chỉ đưa ra khi xác suất lớp lỗ hổng
vượt ngưỡng — ngưỡng mặc định 0.5.
"""
from __future__ import annotations

import json
from pathlib import Path

from config.settings import ScanSettings
from core.http_client import HttpClient
from detectors.base_detector import BaseDetector
from ml.classifiers import RandomForest
from ml.features import extract_features
from models.finding import Finding
from models.target import Endpoint, Parameter

ML_DIR = Path(__file__).resolve().parent.parent / "ml"
MODEL_PATH = ML_DIR / "model.json"
MODEL_RF_PATH = ML_DIR / "model_rf.json"

VULN_TYPES = {
    "sqli": ("SQL injection", "CWE-89", "high"),
    "xss": ("Cross-site scripting", "CWE-79", "high"),
    "cmdi": ("OS command injection", "CWE-78", "critical"),
    "lfi": ("Path traversal", "CWE-22", "high"),
    "open_redirect": ("Open redirect", "CWE-601", "medium"),
    "ssti": ("Server-side template injection", "CWE-1336", "critical"),
}

# Bộ payload rút gọn cho pha kiểm chứng: mỗi họ lỗ hổng 1-2 payload đại diện.
# Bản đầy đủ (dùng để huấn luyện) nằm trong ml/dataset.py.
DETECT_PAYLOADS: list[tuple[str, str]] = [
    ("'", "sqli"),
    ("%' OR '1'='1", "sqli"),
    ("<script>alert(1)</script>", "xss"),
    ("<img src=x onerror=alert(1)>", "xss"),
    ("127.0.0.1 & echo VULN_MARKER", "cmdi"),
    ("../app.py", "lfi"),
    ("https://example.org", "open_redirect"),
    ("{{7*7}}", "ssti"),
]


def load_model(path: Path = MODEL_PATH) -> RandomForest | None:
    """Nạp Random Forest đã lưu (ml/model_rf.json hoặc ml/model.json)."""
    if not path.exists():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return RandomForest.from_dict(data)


class MLDetector(BaseDetector):
    name = "Machine learning classifier"
    cwe = "CWE-20"
    severity = "high"
    payload_group = ""

    def __init__(
        self,
        client: HttpClient,
        settings: ScanSettings,
        model_path: Path = MODEL_PATH,
        threshold: float = 0.5,
    ) -> None:
        super().__init__(client, settings)
        self.model = load_model(model_path)
        self.threshold = threshold
        self.payloads = []

    def check(self, endpoint: Endpoint, param: Parameter) -> list[Finding]:
        if self.model is None or param.location != "query" or self.exhausted():
            return []

        baseline = self.send(endpoint, param, "test")
        if not baseline.ok:
            return []

        for payload, family in DETECT_PAYLOADS:
            if self.exhausted():
                break
            result = self.send(endpoint, param, payload)
            if not result.ok:
                continue

            features = extract_features(payload, baseline, result, endpoint.url)
            proba = dict(zip(self.model.classes_, self.model.predict_proba(features)))
            label = max(proba, key=proba.get)
            confidence = proba[label]
            if label == "benign" or confidence < self.threshold:
                continue

            vuln_type, cwe, severity = VULN_TYPES.get(label, (label, "CWE-20", "medium"))
            return [
                Finding(
                    vuln_type=vuln_type,
                    cwe=cwe,
                    severity=severity,
                    method=endpoint.method,
                    url=endpoint.url,
                    parameter=param.name,
                    payload=payload,
                    technique="ml-rf",
                    evidence=(
                        f"Random Forest phân lớp '{label}' với xác suất {confidence:.2f} "
                        f"(payload họ {family}; ngưỡng {self.threshold:.2f})"
                    ),
                    confidence=f"{confidence:.2f}",
                    request_excerpt=f"GET {endpoint.url} [{param.name}={payload}]",
                    response_excerpt=result.excerpt,
                )
            ]
        return []
