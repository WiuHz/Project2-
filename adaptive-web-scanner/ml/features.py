"""Trích đặc trưng từ cặp (payload, response nền, response sau fuzz).

Bám theo Bảng I của paper IJSREM62733: mã phản hồi HTTP, độ dài payload,
entropy, từ khoá SQL/JavaScript, tần suất ký tự đặc biệt, mẫu thông điệp lỗi,
thời gian phản hồi — bổ sung độ biến thiên response (response variability)
được nhắc trong phần tóm tắt.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

from core.analyzer import find_db_error, find_reflection, text_similarity
from core.http_client import HttpResult

FEATURE_NAMES: tuple[str, ...] = (
    "status_code",
    "status_changed",
    "payload_length",
    "payload_entropy",
    "payload_special_ratio",
    "payload_sql_keywords",
    "payload_js_keywords",
    "payload_shell_chars",
    "payload_traversal",
    "response_length",
    "response_length_delta",
    "response_entropy",
    "response_similarity",
    "response_time_ms",
    "response_time_ratio",
    "error_signature",
    "reflection_raw",
    "reflection_escaped",
    "script_keyword_in_response",
    "redirect_external",
)

_SPECIAL = set("'\"<>;()=-/*%\\`&|$#{}[]")
_SQL_KW = re.compile(
    r"(?i)\b(select|union|or|and|where|sleep|drop|insert|update|delete|from)\b|--|/\*|\*/"
)
_JS_KW = re.compile(r"(?i)<script|alert\s*\(|onerror|onload|javascript:|<svg|<img|<iframe")
_SCRIPT_IN_RESP = re.compile(r"(?i)<script|onerror\s*=|onload\s*=|javascript:")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _host(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


def extract_features(
    payload: str,
    baseline: HttpResult | None,
    response: HttpResult,
    target_url: str = "",
) -> list[float]:
    """Trả vector đặc trưng theo đúng thứ tự FEATURE_NAMES."""
    base = baseline
    base_len = len(base.text) if base is not None else 0
    resp_len = len(response.text)
    base_status = base.status if base is not None and base.status is not None else 0
    status = response.status or 0

    length_delta = (resp_len - base_len) / max(base_len, 1) if base is not None else 0.0
    similarity = text_similarity(base.text, response.text) if base is not None else 0.0
    base_ms = max(base.elapsed_ms, 1.0) if base is not None else 1.0
    time_ratio = response.elapsed_ms / base_ms

    reflection = find_reflection(response.text, payload)
    redirect_external = 0.0
    if 300 <= status < 400 and response.redirect_to:
        redirect_external = 1.0 if _host(response.redirect_to) != _host(target_url or response.url) else 0.0

    special = sum(1 for ch in payload if ch in _SPECIAL) / max(len(payload), 1)

    return [
        float(status),
        1.0 if status != base_status else 0.0,
        float(len(payload)),
        shannon_entropy(payload),
        special,
        float(len(_SQL_KW.findall(payload))),
        float(len(_JS_KW.findall(payload))),
        float(sum(payload.count(ch) for ch in "&|;$`")),
        float(payload.lower().count("../") + payload.lower().count("..\\") + payload.lower().count("%2e")),
        float(resp_len),
        length_delta,
        shannon_entropy(response.text[:4000]),
        similarity,
        response.elapsed_ms,
        time_ratio,
        1.0 if find_db_error(response.text) else 0.0,
        1.0 if reflection.found and not reflection.escaped else 0.0,
        1.0 if reflection.found and reflection.escaped else 0.0,
        1.0 if _SCRIPT_IN_RESP.search(response.text) else 0.0,
        redirect_external,
    ]
