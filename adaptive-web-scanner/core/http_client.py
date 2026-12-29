"""Tầng HTTP: gửi request, quản lý session/cookie, đo thời gian phản hồi."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

import requests
import urllib3

from config.settings import ScanSettings

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


@dataclass(slots=True)
class HttpResult:
    request_number: int
    method: str
    url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content_type: str = ""
    elapsed_ms: float = 0.0
    redirect_to: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.error == "" and self.status is not None

    @property
    def excerpt(self) -> str:
        return " ".join(self.text.split())[:400]


class HttpClient:
    """Bọc requests.Session để đếm request và đo latency.

    fresh=True dùng một session rỗng (không cookie) để kiểm tra endpoint
    có thật sự yêu cầu xác thực hay không.
    """

    def __init__(self, settings: ScanSettings) -> None:
        self.settings = settings
        self.request_count = 0
        self._session = requests.Session()
        self._session.headers.update(
            {
                "User-Agent": settings.user_agent,
                "Accept": "text/html,application/json,application/xhtml+xml,*/*;q=0.8",
                "Accept-Language": "vi,en;q=0.8",
            }
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        fresh: bool = False,
        allow_redirects: bool | None = None,
    ) -> HttpResult:
        if self.settings.delay:
            time.sleep(self.settings.delay)

        self.request_count += 1
        number = self.request_count
        follow = (
            self.settings.follow_redirects if allow_redirects is None else allow_redirects
        )
        kwargs = {
            "params": params,
            "data": data,
            "timeout": self.settings.timeout,
            "allow_redirects": follow,
            "verify": self.settings.verify_tls,
        }

        started = time.perf_counter()
        try:
            if fresh:
                response = requests.request(
                    method, url, headers=dict(self._session.headers), **kwargs
                )
            else:
                response = self._session.request(method, url, **kwargs)
        except requests.RequestException as exc:
            elapsed = (time.perf_counter() - started) * 1000
            return HttpResult(
                request_number=number,
                method=method,
                url=url,
                elapsed_ms=elapsed,
                error=f"{type(exc).__name__}: {exc}",
            )

        elapsed = (time.perf_counter() - started) * 1000
        content_type = response.headers.get("content-type", "").split(";")[0].strip().lower()
        return HttpResult(
            request_number=number,
            method=method,
            url=str(response.url),
            status=response.status_code,
            headers={k.lower(): v for k, v in response.headers.items()},
            text=response.text,
            content_type=content_type,
            elapsed_ms=elapsed,
            redirect_to=response.headers.get("location", ""),
        )

    def get(self, url: str, **kwargs) -> HttpResult:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> HttpResult:
        return self.request("POST", url, **kwargs)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()
