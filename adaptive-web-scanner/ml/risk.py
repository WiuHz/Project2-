"""Chấm điểm rủi ro cho finding — công thức (1) của paper IJSREM62733.

    Risk_norm = (Risk_i - Risk_min) / (Risk_max - Risk_min)

Risk_i là điểm thô của từng finding: trọng số theo nhóm CWE nhân với độ tin cậy
do mô hình phân lớp trả về. Sau khi chuẩn hoá về [0, 1], finding được xếp mức High / Medium /
Low để ưu tiên xử lý — đúng tinh thần "severity scoring and risk prioritization"
mà paper mô tả.
"""
from __future__ import annotations

CWE_WEIGHT = {
    "CWE-78": 9.5,   # OS command injection
    "CWE-89": 9.0,   # SQL injection
    "CWE-1336": 9.0,  # SSTI
    "CWE-287": 8.5,  # authentication bypass
    "CWE-862": 8.0,  # missing authorization
    "CWE-22": 8.0,   # path traversal
    "CWE-79": 7.5,   # XSS
    "CWE-639": 7.0,  # IDOR
    "CWE-352": 6.5,  # CSRF
    "CWE-200": 6.0,  # information exposure
    "CWE-601": 5.5,  # open redirect
}
DEFAULT_WEIGHT = 5.0

# Mức kiểm chứng của detector luật là chuỗi ("high"/"medium") thay vì xác suất
# của mô hình — quy đổi sang [0, 1] để công thức (1) dùng chung được cho cả hai.
CONFIDENCE_SCALE = {"high": 0.9, "medium": 0.7, "low": 0.5}


def raw_risk(cwe: str, confidence: float) -> float:
    return CWE_WEIGHT.get(cwe, DEFAULT_WEIGHT) * max(0.0, min(1.0, confidence))


def to_score(confidence) -> float:
    """Đưa confidence về [0, 1]: số giữ nguyên, chuỗi high/medium/low quy đổi."""
    if isinstance(confidence, (int, float)):
        return max(0.0, min(1.0, float(confidence)))
    return CONFIDENCE_SCALE.get(str(confidence).lower(), 0.5)


def normalized_risk(values: list[float]) -> list[float]:
    if not values:
        return []
    low, high = min(values), max(values)
    if high <= low:
        return [1.0 for _ in values]
    return [(value - low) / (high - low) for value in values]


def level_of(raw: float) -> str:
    """Mức độ ưu tiên lấy từ điểm thô (trọng số CWE × độ tin cậy).

    Dùng điểm thô thay vì điểm đã chuẩn hoá vì công thức (1) luôn đẩy finding
    thấp nhất về 0 — nếu lấy ngưỡng trên điểm chuẩn hoá thì finding yếu nhất
    lúc nào cũng bị xếp Low một cách máy móc.
    """
    if raw >= 6.5:
        return "High"
    if raw >= 4.5:
        return "Medium"
    return "Low"


def assign_risk(findings: list) -> None:
    """Gán risk_score (đã chuẩn hoá) và risk_level cho từng Finding."""
    raw: list[float] = []
    for finding in findings:
        raw.append(raw_risk(finding.cwe, to_score(finding.confidence)))

    for finding, raw_value, norm in zip(findings, raw, normalized_risk(raw)):
        finding.risk_score = round(norm, 3)
        finding.risk_level = level_of(raw_value)
        finding.severity = finding.risk_level.lower()
