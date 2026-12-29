"""Thu thập URL, form, tham số GET/POST; quản lý hàng đợi và lọc trùng."""
from __future__ import annotations

import heapq
import json
import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup, Comment

from config.settings import ScanSettings
from models.target import Form, FormField, Parameter, pattern_key

STATIC_EXTENSIONS = {
    ".avif", ".bmp", ".css", ".eot", ".gif", ".ico", ".jpeg", ".jpg", ".js",
    ".map", ".mp3", ".mp4", ".otf", ".png", ".svg", ".ttf", ".wav", ".webm",
    ".webp", ".woff", ".woff2",
}
INTERESTING_TERMS = (
    "api", "admin", "login", "internal", "config", "tools", "download", "upload",
)

_PATH_PATTERN = re.compile(r"(?<![:/])/(?!/)[^\s\"'<>`\\]+")
_ABSOLUTE_URL = re.compile(r"https?://[^\s\"'<>`\\]+", re.IGNORECASE)
_PROTOCOL_RELATIVE = re.compile(r"(?<!:)//[^\s\"'<>`\\]+")
_ID_TEMPLATE = re.compile(r"\{id\}", re.IGNORECASE)


@dataclass(slots=True)
class ParsedPage:
    urls: tuple[str, ...] = ()
    forms: tuple[Form, ...] = ()
    ids: tuple[str, ...] = ()
    title: str = ""


@dataclass(slots=True)
class QueuedURL:
    url: str
    depth: int
    source: str


def _origin(parts) -> str:
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    default = (scheme == "http" and port in (None, 80)) or (
        scheme == "https" and port in (None, 443)
    )
    return f"{scheme}://{host}" if default else f"{scheme}://{host}:{port}"


def normalize_url(candidate: str, base_url: str, origin: str) -> str | None:
    candidate = (candidate or "").strip()
    if not candidate:
        return None
    try:
        parts = urlsplit(urljoin(base_url, candidate))
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return None
        if parts.username or parts.password or _origin(parts) != origin:
            return None
    except ValueError:
        return None

    path = re.sub(r"/{2,}", "/", parts.path or "/")
    trailing = path.endswith("/")
    path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = f"/{path}"
    if trailing and path != "/":
        path += "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((parts.scheme.lower(), _origin(parts).split("://", 1)[1], path, query, ""))


def is_static(url: str) -> bool:
    return posixpath.splitext(urlsplit(url).path)[1].lower() in STATIC_EXTENSIONS


def _clean_path(value: str) -> str:
    value = value.strip().replace("\\/", "/").rstrip(".,;")
    while value.endswith(")") and value.count(")") > value.count("("):
        value = value[:-1].rstrip(".,;")
    while value.endswith("]") and value.count("]") > value.count("["):
        value = value[:-1].rstrip(".,;")
    return value


def _extract_paths(text: str, base_url: str) -> list[str]:
    text = text.replace("\\/", "/")
    chars = list(text)
    found: list[str] = []
    for pattern in (_ABSOLUTE_URL, _PROTOCOL_RELATIVE):
        for match in pattern.finditer(text):
            value = _clean_path(match.group(0))
            if value:
                found.append(urljoin(base_url, value))
            for i in range(match.start(), match.end()):
                chars[i] = " "
    for match in _PATH_PATTERN.finditer("".join(chars)):
        value = _clean_path(match.group(0))
        if value:
            found.append(urljoin(base_url, value))
    return found


def _parse_form(tag, base_url: str) -> Form:
    fields: list[FormField] = []
    for item in tag.find_all(["input", "select", "textarea"]):
        name = item.get("name")
        if not name:
            continue
        if item.name == "select":
            option = item.find("option", selected=True) or item.find("option")
            value = "" if option is None else option.get("value", option.get_text(strip=True))
        elif item.name == "textarea":
            value = item.get_text()
        else:
            value = item.get("value", "")
        field_type = str(item.get("type", "text" if item.name != "select" else "select")).lower()
        fields.append(
            FormField(
                name=str(name),
                field_type=field_type,
                value=str(value),
                hidden=field_type == "hidden",
                required=item.has_attr("required"),
            )
        )
    action = urljoin(base_url, str(tag.get("action") or base_url))
    return Form(action=action, method=str(tag.get("method", "GET")).upper(), fields=fields)


def parse_page(text: str, content_type: str, base_url: str) -> ParsedPage:
    stripped = text.lstrip()
    looks_json = stripped.startswith(("{", "["))
    looks_html = stripped[:512].lower().startswith(("<!doctype", "<html"))

    if "json" in content_type or (not content_type and looks_json):
        return _parse_json(text, base_url)
    if "html" in content_type or (not content_type and looks_html):
        return _parse_html(text, base_url)
    return ParsedPage()


def _parse_html(text: str, base_url: str) -> ParsedPage:
    soup = BeautifulSoup(text, "html.parser")
    base_tag = soup.find("base", href=True)
    effective = urljoin(base_url, str(base_tag["href"])) if base_tag else base_url
    title = soup.title.get_text(" ", strip=True) if soup.title else ""

    urls: list[str] = []
    for tag in soup.find_all("a", href=True):
        urls.append(urljoin(effective, str(tag["href"])))

    forms = tuple(_parse_form(tag, effective) for tag in soup.find_all("form"))
    urls.extend(form.action for form in forms)

    for tag in soup.find_all("script"):
        content = tag.string if tag.string is not None else tag.get_text()
        urls.extend(_extract_paths(str(content), effective))

    for comment in soup.find_all(string=lambda v: isinstance(v, Comment)):
        urls.extend(_extract_paths(str(comment), effective))

    return ParsedPage(
        urls=tuple(dict.fromkeys(urls)), forms=forms, ids=(), title=title
    )


def _is_id_key(key: str) -> bool:
    lowered = key.lower()
    return (
        lowered in {"id", "_id", "uuid", "guid"}
        or lowered.endswith("_id")
        or lowered.endswith("uuid")
    )


def _collect(value, paths: list[str], ids: list[str]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if _is_id_key(str(key)) and isinstance(child, (str, int, float)) and not isinstance(child, bool):
                ids.append(str(child))
            _collect(child, paths, ids)
    elif isinstance(value, list):
        for child in value:
            _collect(child, paths, ids)
    elif isinstance(value, str) and value.startswith("/"):
        paths.append(value)


def _parse_json(text: str, base_url: str) -> ParsedPage:
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return ParsedPage()
    paths: list[str] = []
    ids: list[str] = []
    _collect(payload, paths, ids)
    unique_ids = tuple(dict.fromkeys(ids))

    urls: list[str] = []
    for path in paths:
        if _ID_TEMPLATE.search(path):
            for identifier in unique_ids:
                urls.append(urljoin(base_url, _ID_TEMPLATE.sub(identifier, path)))
        else:
            urls.append(urljoin(base_url, path))
    return ParsedPage(urls=tuple(dict.fromkeys(urls)), ids=unique_ids)


def url_priority(url: str) -> int:
    parts = urlsplit(url)
    path = parts.path.lower()
    score = 0
    if any(term in path for term in INTERESTING_TERMS):
        score -= 20
    if re.search(r"/\d+(?:/|$)", path):
        score -= 12
    if parts.query:
        score -= 4
    if path.count("/") >= 5:
        score += 5
    return score


class Crawler:
    """Hàng đợi URL ưu tiên, lọc trùng theo pattern (số → {id})."""

    def __init__(self, settings: ScanSettings) -> None:
        self.settings = settings
        self._heap: list[tuple[int, int, int, str, str]] = []
        self._seen: set[str] = set()
        self._sequence = 0
        self.discovered: list[str] = []

    def push(self, url: str, depth: int, source: str) -> bool:
        key = pattern_key("GET", url)
        if key in self._seen:
            return False
        self._seen.add(key)
        heapq.heappush(self._heap, (depth, url_priority(url), self._sequence, url, source))
        self._sequence += 1
        self.discovered.append(url)
        return True

    def pop(self) -> QueuedURL:
        depth, _, _, url, source = heapq.heappop(self._heap)
        return QueuedURL(url=url, depth=depth, source=source)

    def __len__(self) -> int:
        return len(self._heap)


def params_from_url(url: str) -> list[Parameter]:
    query = urlsplit(url).query
    return [Parameter(name, "query") for name, _ in parse_qsl(query, keep_blank_values=True)]
