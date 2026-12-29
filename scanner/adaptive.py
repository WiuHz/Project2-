"""Bounded adaptive crawler with a priority queue and soft-404 filtering."""

from __future__ import annotations

import heapq
import posixpath
import re
import uuid
from dataclasses import asdict, dataclass
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from .fetcher import Endpoint, Fetcher, FetchResult, RequestRecord, ScanResult
from .parser import parse_response


_STATIC_EXTENSIONS = {
    ".avif", ".bmp", ".css", ".eot", ".gif", ".ico", ".jpeg", ".jpg",
    ".js", ".map", ".mp3", ".mp4", ".otf", ".png", ".svg", ".ttf",
    ".wav", ".webm", ".webp", ".woff", ".woff2",
}
_INTERESTING_TERMS = ("api", "admin", "login", "dashboard", "upload", "config")


def _origin(parts: urlsplit) -> str:
    scheme = parts.scheme.lower()
    hostname = (parts.hostname or "").lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    port = parts.port
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{hostname}"
    return f"{scheme}://{hostname}:{port}"


def prepare_start_url(url: str) -> tuple[str, str]:
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise ValueError("start URL must be a valid HTTP or HTTPS URL")
    if parts.username or parts.password:
        raise ValueError("credentials in URLs are not supported")

    try:
        origin = _origin(parts)
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid start URL: {exc}") from exc

    hostname = (parts.hostname or "").lower()
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    default_port = (parts.scheme.lower() == "http" and port == 80) or (
        parts.scheme.lower() == "https" and port == 443
    )
    netloc = hostname if port is None or default_port else f"{hostname}:{port}"
    normalized = urlunsplit(
        (parts.scheme.lower(), netloc, parts.path or "/", parts.query, "")
    )
    return normalized, origin


def normalize_url(candidate: str, base_url: str, origin: str) -> str | None:
    candidate = candidate.strip()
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
    trailing_slash = path.endswith("/")
    path = posixpath.normpath(path)
    if not path.startswith("/"):
        path = f"/{path}"
    if trailing_slash and path != "/":
        path += "/"

    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)), doseq=True)
    return urlunsplit((parts.scheme.lower(), _origin(parts).split("://", 1)[1], path, query, ""))


def is_static_url(url: str) -> bool:
    return posixpath.splitext(urlsplit(url).path)[1].lower() in _STATIC_EXTENSIONS


def _priority(url: str) -> int:
    parts = urlsplit(url)
    path = parts.path.lower()
    score = 0
    if any(term in path for term in _INTERESTING_TERMS):
        score -= 20
    if re.search(r"/\d+(?:/|$)", path):
        score -= 12
    if parts.query:
        score -= 4
    if path.count("/") >= 5:
        score += 5
    return score


@dataclass(frozen=True, slots=True)
class QueuedURL:
    url: str
    depth: int
    source: str


class PriorityURLQueue:
    def __init__(self) -> None:
        self._heap: list[tuple[int, int, int, str, str]] = []
        self._sequence = 0
        self._seen: set[str] = set()
        self._queued: set[str] = set()

    def push(self, url: str, depth: int, source: str) -> bool:
        if url in self._seen:
            return False
        self._seen.add(url)
        self._queued.add(url)
        heapq.heappush(
            self._heap,
            (depth, _priority(url), self._sequence, url, source),
        )
        self._sequence += 1
        return True

    def pop(self) -> QueuedURL:
        depth, _, _, url, source = heapq.heappop(self._heap)
        self._queued.discard(url)
        return QueuedURL(url=url, depth=depth, source=source)

    def __len__(self) -> int:
        return len(self._queued)


@dataclass(frozen=True, slots=True)
class _HtmlFingerprint:
    title: str
    tokens: frozenset[str]


def _fingerprint(content: str) -> _HtmlFingerprint:
    soup = BeautifulSoup(content, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    title = soup.title.get_text(" ", strip=True).casefold() if soup.title else ""
    text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).casefold()[:20000]
    return _HtmlFingerprint(title=title, tokens=frozenset(re.findall(r"\w+", text)))


def _similarity(left: _HtmlFingerprint, right: _HtmlFingerprint) -> float:
    if left.title != right.title or not left.tokens or not right.tokens:
        return 0.0
    union = left.tokens | right.tokens
    if not union:
        return 0.0
    return len(left.tokens & right.tokens) / len(union)


class Soft404Detector:
    def __init__(self, seed_content: str) -> None:
        self._seed = _fingerprint(seed_content)
        self._missing_page: _HtmlFingerprint | None = None

    def calibrate(self, fetcher: Fetcher, origin: str) -> FetchResult:
        missing_url = f"{origin}/__adaptive_scan_missing_{uuid.uuid4().hex}__"
        response = fetcher.fetch(missing_url)
        if response.error or response.status_code != 200 or "html" not in response.content_type:
            return response

        candidate = _fingerprint(response.text)
        if not candidate.tokens or _similarity(candidate, self._seed) >= 0.95:
            return response
        self._missing_page = candidate
        return response

    def is_soft_404(self, response: FetchResult) -> bool:
        if (
            self._missing_page is None
            or response.status_code != 200
            or "html" not in response.content_type
        ):
            return False
        threshold = 0.94 if self._missing_page.title else 0.97
        return _similarity(_fingerprint(response.text), self._missing_page) >= threshold


def _record_from_response(response: FetchResult, item: QueuedURL) -> RequestRecord:
    return RequestRecord(
        request_number=response.request_number,
        url=item.url,
        source=item.source,
        depth=item.depth,
        status_code=response.status_code,
        content_type=response.content_type,
        elapsed_ms=response.elapsed_ms,
        error=response.error,
    )


def adaptive_scan(
    start_url: str,
    *,
    fetcher: Fetcher | None = None,
    max_requests: int = 300,
    max_depth: int = 6,
    timeout: float = 10.0,
    delay: float = 0.0,
) -> ScanResult:
    if max_requests < 1:
        raise ValueError("max_requests must be at least 1")
    if max_depth < 0:
        raise ValueError("max_depth must be greater than or equal to 0")

    seed, origin = prepare_start_url(start_url)
    seed = normalize_url(seed, seed, origin)
    if seed is None:
        raise ValueError("invalid start URL")

    result = ScanResult(mode="adaptive", start_url=seed)
    queue = PriorityURLQueue()
    queue.push(seed, depth=0, source="seed")
    owns_fetcher = fetcher is None
    client = fetcher or Fetcher(timeout=timeout, delay=delay)
    request_limit = client.request_count + max_requests

    try:
        seed_item = QueuedURL(url=seed, depth=0, source="seed")
        queue.pop()
        seed_response = client.fetch(seed)
        seed_record = _record_from_response(seed_response, seed_item)
        result.requests.append(seed_record)
        detector = Soft404Detector(seed_response.text)
        seed_urls: tuple[str, ...] = ()

        if seed_response.error is None and 300 <= seed_response.status_code < 400:
            location = seed_response.headers.get("location")
            if location:
                redirect = normalize_url(location, seed, origin)
                seed_record.redirect_to = redirect
                if (
                    redirect
                    and max_depth > 0
                    and not is_static_url(redirect)
                    and queue.push(redirect, 1, "redirect")
                ):
                    result.discovered_urls.append(redirect)

        if seed_response.error is None and seed_response.status_code == 200:
            parsed_seed = parse_response(seed_response)
            seed_urls = parsed_seed.urls
            if not detector.is_soft_404(seed_response):
                result.endpoints.append(
                    Endpoint(
                        url=seed,
                        status_code=200,
                        source="seed",
                        depth=0,
                        content_type=seed_response.content_type,
                        title=parsed_seed.title,
                        ids=list(parsed_seed.ids),
                        forms=[asdict(form) for form in parsed_seed.forms],
                    )
                )
                seed_record.is_endpoint = True

        if client.request_count + 2 <= request_limit:
            calibration = detector.calibrate(client, origin)
            calibration_record = _record_from_response(
                calibration,
                QueuedURL(url=calibration.url, depth=0, source="calibration"),
            )
            result.requests.append(calibration_record)

        if max_depth > 0:
            for candidate in seed_urls:
                normalized = normalize_url(candidate, seed, origin)
                if not normalized or is_static_url(normalized):
                    continue
                if queue.push(normalized, 1, "link"):
                    result.discovered_urls.append(normalized)
                    seed_record.discovered_count += 1

        while queue and client.request_count < request_limit:
            item = queue.pop()
            response = client.fetch(item.url)
            record = _record_from_response(response, item)
            result.requests.append(record)

            if response.error is not None:
                continue

            if 300 <= response.status_code < 400:
                location = response.headers.get("location")
                if location:
                    redirect = normalize_url(location, item.url, origin)
                    record.redirect_to = redirect
                    if (
                        redirect
                        and item.depth < max_depth
                        and not is_static_url(redirect)
                        and queue.push(redirect, item.depth + 1, "redirect")
                    ):
                        result.discovered_urls.append(redirect)
                continue

            if response.status_code == 404:
                continue

            if response.status_code != 200:
                continue

            if detector.is_soft_404(response):
                record.is_soft_404 = True
                continue

            parsed = parse_response(response)
            result.endpoints.append(
                Endpoint(
                    url=item.url,
                    status_code=200,
                    source=item.source,
                    depth=item.depth,
                    content_type=response.content_type,
                    title=parsed.title,
                    ids=list(parsed.ids),
                    forms=[asdict(form) for form in parsed.forms],
                )
            )
            record.is_endpoint = True

            if item.depth >= max_depth:
                continue

            for candidate in parsed.urls:
                normalized = normalize_url(candidate, item.url, origin)
                if not normalized or is_static_url(normalized):
                    continue
                if queue.push(normalized, item.depth + 1, item.source if item.source == "redirect" else "link"):
                    result.discovered_urls.append(normalized)
                    record.discovered_count += 1

        result.stop_reason = "queue_empty" if not queue else "max_requests"
        return result
    finally:
        if owns_fetcher:
            client.close()
