"""Tham số cấu hình chung cho toàn bộ quá trình quét."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = BASE_DIR / "payloads"
WORDLIST_PATH = BASE_DIR / "wordlist.txt"


@dataclass(slots=True)
class ScanSettings:
    """Tham số điều khiển hành vi quét.

    crawl_ratio quyết định bao nhiêu phần request dành cho khám phá,
    phần còn lại dành cho kiểm chứng lỗ hổng. Tách hạn mức để scanner
    không "cháy" hết request vào việc crawl rồi không còn để kiểm tra.
    """

    timeout: float = 10.0
    max_requests: int = 400
    max_depth: int = 6
    delay: float = 0.0
    user_agent: str = "AdaptiveWebScanner/2.0 (+authorized-lab-testing)"
    max_payloads_per_param: int = 8
    verify_tls: bool = False
    follow_redirects: bool = False
    time_based_threshold_s: float = 2.0
    crawl_ratio: float = 0.6
    output_dir: str = "../results"

    @property
    def crawl_limit(self) -> int:
        return max(1, int(self.max_requests * self.crawl_ratio))

    @property
    def detection_limit(self) -> int:
        return max(0, self.max_requests - self.crawl_limit)


def load_payloads(name: str) -> list[dict]:
    """Đọc kho payload theo nhóm: sqli, xss, common."""
    path = PAYLOAD_DIR / f"{name}.json"
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        return list(raw.get("payloads", []))
    return list(raw)


def load_wordlist() -> list[str]:
    """Wordlist cho chế độ quét truyền thống (đối chứng)."""
    if not WORDLIST_PATH.exists():
        return []
    return [
        line.strip()
        for line in WORDLIST_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
