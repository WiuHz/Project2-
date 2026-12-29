"""Traditional fixed-wordlist scanning without response-driven discovery."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable
from urllib.parse import urljoin

from .adaptive import normalize_url, prepare_start_url
from .fetcher import Endpoint, Fetcher, RequestRecord, ScanResult


def load_wordlist(path: str | Path) -> list[str]:
    wordlist_path = Path(path)
    return [
        line.strip()
        for line in wordlist_path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def baseline_scan(
    start_url: str,
    wordlist: Iterable[str] | str | Path,
    *,
    fetcher: Fetcher | None = None,
    max_requests: int = 500,
    timeout: float = 10.0,
    delay: float = 0.0,
) -> ScanResult:
    if max_requests < 1:
        raise ValueError("max_requests must be at least 1")

    seed, origin = prepare_start_url(start_url)
    seed = normalize_url(seed, seed, origin)
    if seed is None:
        raise ValueError("invalid start URL")

    if isinstance(wordlist, (str, Path)):
        entries: Iterable[str] = load_wordlist(wordlist)
    else:
        entries = wordlist

    result = ScanResult(mode="baseline", start_url=seed)
    seen: set[str] = set()
    owns_fetcher = fetcher is None
    client = fetcher or Fetcher(timeout=timeout, delay=delay)
    request_limit = client.request_count + max_requests

    try:
        for raw_url in entries:
            if client.request_count >= request_limit:
                result.stop_reason = "max_requests"
                break

            candidate = raw_url.strip()
            if not candidate or candidate.startswith("#"):
                continue
            if not candidate.lower().startswith(("http://", "https://")):
                candidate = urljoin(seed if seed.endswith("/") else f"{seed}/", candidate)

            normalized = normalize_url(candidate, seed, origin)
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)

            response = client.fetch(normalized)
            record = RequestRecord(
                request_number=response.request_number,
                url=normalized,
                source="wordlist",
                depth=0,
                status_code=response.status_code,
                content_type=response.content_type,
                elapsed_ms=response.elapsed_ms,
                error=response.error,
            )
            result.requests.append(record)

            if response.status_code == 200:
                record.is_endpoint = True
                result.endpoints.append(
                    Endpoint(
                        url=normalized,
                        status_code=200,
                        source="wordlist",
                        depth=0,
                        content_type=response.content_type,
                    )
                )
        else:
            result.stop_reason = "wordlist_exhausted"

        return result
    finally:
        if owns_fetcher:
            client.close()
