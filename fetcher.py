"""HTTP transport, request counting, and scan result models."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx


@dataclass(slots=True)
class FetchResult:
    request_number: int
    url: str
    method: str
    status_code: int | None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content_type: str = ""
    elapsed_ms: float = 0.0
    error: str | None = None


@dataclass(slots=True)
class RequestRecord:
    request_number: int
    url: str
    source: str
    depth: int
    status_code: int | None = None
    content_type: str = ""
    elapsed_ms: float = 0.0
    error: str | None = None
    redirect_to: str | None = None
    discovered_count: int = 0
    is_endpoint: bool = False
    is_soft_404: bool = False


@dataclass(slots=True)
class Endpoint:
    url: str
    status_code: int
    source: str
    depth: int
    content_type: str = ""
    title: str = ""
    ids: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class ScanResult:
    mode: str
    start_url: str
    endpoints: list[Endpoint] = field(default_factory=list)
    requests: list[RequestRecord] = field(default_factory=list)
    discovered_urls: list[str] = field(default_factory=list)
    stop_reason: str = ""

    @property
    def request_count(self) -> int:
        return len(self.requests)

    @property
    def endpoint_urls(self) -> set[str]:
        return {endpoint.url for endpoint in self.endpoints}

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "start_url": self.start_url,
            "request_count": self.request_count,
            "endpoint_count": len(self.endpoints),
            "endpoint_urls": sorted(self.endpoint_urls),
            "endpoints": [asdict(endpoint) for endpoint in self.endpoints],
            "requests": [asdict(record) for record in self.requests],
            "discovered_urls": self.discovered_urls,
            "stop_reason": self.stop_reason,
        }


class Fetcher:
    def __init__(
        self,
        timeout: float = 10.0,
        delay: float = 0.0,
        headers: dict[str, str] | None = None,
        trust_env: bool = False,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be greater than 0")
        if delay < 0:
            raise ValueError("delay must be greater than or equal to 0")

        default_headers = {
            "User-Agent": "AdaptiveScanner/1.0 (authorized-security-testing)",
            "Accept": "text/html,application/json,application/xhtml+xml,*/*;q=0.8",
        }
        default_headers.update(headers or {})
        self.delay = delay
        self.request_count = 0
        self._client = httpx.Client(
            headers=default_headers,
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            trust_env=trust_env,
        )

    def fetch(self, url: str) -> FetchResult:
        if self.delay:
            time.sleep(self.delay)

        self.request_count += 1
        request_number = self.request_count
        try:
            response = self._client.get(url)
        except (httpx.HTTPError, ValueError) as exc:
            return FetchResult(
                request_number=request_number,
                url=url,
                method="GET",
                status_code=None,
                error=f"{type(exc).__name__}: {exc}",
            )

        content_type = response.headers.get("content-type", "")
        content_type = content_type.split(";", 1)[0].strip().lower()
        return FetchResult(
            request_number=request_number,
            url=url,
            method="GET",
            status_code=response.status_code,
            headers=dict(response.headers),
            text=response.text,
            content_type=content_type,
            elapsed_ms=response.elapsed.total_seconds() * 1000,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Fetcher:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
