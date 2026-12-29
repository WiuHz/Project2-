"""Phân tích response: soft-404, chữ ký lỗi DB, ngữ cảnh phản chiếu, dấu hiệu WAF."""
from __future__ import annotations

import html
import re
import uuid
from dataclasses import dataclass

from bs4 import BeautifulSoup

from core.http_client import HttpClient, HttpResult

DB_ERROR_SIGNATURES = (
    "unrecognized token",
    "incomplete input",
    "sqlite3",
    "sqlite error",
    "you have an error in your sql syntax",
    "mysql_fetch",
    "mysqli_sql_exception",
    "pg_query",
    "pg::syntaxerror",
    "postgresql",
    "syntax error at or near",
    "unterminated quoted string",
    "quoted string not properly terminated",
    "ora-0",
    "odbc sql server driver",
    "sqlstate",
    "sql command not properly ended",
    "microsoft ole db provider for sql server",
)

BLOCK_SIGNATURES = (
    "access denied",
    "request blocked",
    "web application firewall",
    "cloudflare",
    "mod_security",
    "not acceptable",
)

_WORD = re.compile(r"\w+")


@dataclass(slots=True)
class Reflection:
    found: bool
    escaped: bool
    context: str
    index: int = -1


@dataclass(slots=True)
class Fingerprint:
    title: str
    tokens: frozenset[str]


def fingerprint(text: str) -> Fingerprint:
    soup = BeautifulSoup(text, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    title = soup.title.get_text(" ", strip=True).casefold() if soup.title else ""
    body = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).casefold()[:20000]
    return Fingerprint(title=title, tokens=frozenset(_WORD.findall(body)))


def similarity(left: Fingerprint, right: Fingerprint) -> float:
    if left.title != right.title or not left.tokens or not right.tokens:
        return 0.0
    union = left.tokens | right.tokens
    return len(left.tokens & right.tokens) / len(union) if union else 0.0


def text_similarity(a: str, b: str) -> float:
    left = frozenset(_WORD.findall(a.casefold()))
    right = frozenset(_WORD.findall(b.casefold()))
    if not left or not right:
        return 1.0 if left == right else 0.0
    return len(left & right) / len(left | right)


def find_db_error(text: str) -> str | None:
    lowered = text.casefold()
    for signature in DB_ERROR_SIGNATURES:
        if signature in lowered:
            return signature
    return None


def looks_blocked(result: HttpResult) -> bool:
    if result.status in {403, 406, 429, 503}:
        return True
    lowered = result.text.casefold()[:4000]
    return any(sig in lowered for sig in BLOCK_SIGNATURES)


def _escaped_forms(payload: str) -> tuple[str, ...]:
    manual = (
        payload.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&#34;")
        .replace("'", "&#39;")
    )
    return (html.escape(payload), manual, html.escape(payload, quote=False))


def _context_at(text: str, index: int) -> str:
    before = text[max(0, index - 160) : index]
    last_lt = before.rfind("<")
    last_gt = before.rfind(">")
    if last_lt > last_gt:
        tag = before[last_lt:]
        if tag.count('"') % 2 == 1:
            return "attribute_double"
        if tag.count("'") % 2 == 1:
            return "attribute_single"
        return "attribute"
    if before.rfind("<script") > before.rfind("</script>"):
        return "script"
    return "html"


def find_reflection(text: str, payload: str) -> Reflection:
    """Tìm payload trong response và cho biết nó có bị escape hay không."""
    index = text.find(payload)
    if index >= 0:
        return Reflection(True, False, _context_at(text, index), index)
    for escaped in _escaped_forms(payload):
        index = text.find(escaped)
        if index >= 0:
            return Reflection(True, True, _context_at(text, index), index)
    return Reflection(False, False, "none", -1)


class SoftNotFoundDetector:
    """Hiệu chỉnh trang 404 giả: gửi 1 path ngẫu nhiên rồi so độ giống."""

    def __init__(self) -> None:
        self._missing: Fingerprint | None = None

    def calibrate(self, client: HttpClient, origin: str) -> HttpResult:
        probe = f"{origin}/__awscan_missing_{uuid.uuid4().hex}__"
        result = client.get(probe)
        if result.ok and result.status == 200 and "html" in result.content_type:
            self._missing = fingerprint(result.text)
        return result

    @property
    def enabled(self) -> bool:
        return self._missing is not None

    def is_soft_404(self, result: HttpResult) -> bool:
        if self._missing is None or result.status != 200:
            return False
        if "html" not in result.content_type:
            return False
        threshold = 0.94 if self._missing.title else 0.97
        return similarity(fingerprint(result.text), self._missing) >= threshold
