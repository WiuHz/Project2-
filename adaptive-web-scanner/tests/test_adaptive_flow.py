"""Kiểm thử luồng thích ứng: phần offline chạy mọi lúc, phần live cần TARGET_URL.

Chạy:
    python tests/test_adaptive_flow.py
    TARGET_URL=http://127.0.0.1:5000 python tests/test_adaptive_flow.py
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from config.settings import ScanSettings, load_payloads, load_wordlist
from core.analyzer import find_db_error, find_reflection, text_similarity
from core.crawler import normalize_url, parse_page
from models.target import pattern_key

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    RESULTS.append((name, condition, detail))


def test_pattern_key() -> None:
    same = {
        pattern_key("GET", "http://h/product/1"),
        pattern_key("GET", "http://h/product/2"),
        pattern_key("GET", "http://h/product/99"),
    }
    check("pattern_key gộp id", len(same) == 1 and same.pop() == "GET /product/{id}")

    differ = pattern_key("POST", "http://h/product/1") != pattern_key("GET", "http://h/product/1")
    check("pattern_key phân biệt method", differ)

    query = pattern_key("GET", "http://h/search?q=a&scope=b")
    check("pattern_key bỏ query value", query == "GET /search?q&scope", query)


def test_normalize_url() -> None:
    origin = "http://127.0.0.1:5000"
    got = normalize_url("/products", f"{origin}/", origin)
    check("normalize_url giữ path", got == f"{origin}/products", str(got))

    external = normalize_url("https://evil.example/x", f"{origin}/", origin)
    check("normalize_url chặn domain ngoài", external is None)


def test_reflection() -> None:
    raw = find_reflection("<p>hello <script>alert(1)</script></p>", "<script>alert(1)</script>")
    check("phát hiện phản chiếu nguyên văn", raw.found and not raw.escaped, raw.context)

    escaped = find_reflection("<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>", "<script>alert(1)</script>")
    check("phát hiện phản chiếu đã escape", escaped.found and escaped.escaped)

    attr = find_reflection('<input value="PAYLOAD">', "PAYLOAD")
    check("nhận diện ngữ cảnh thuộc tính", attr.context == "attribute_double", attr.context)

    missing = find_reflection("<p>không có gì</p>", "<script>x</script>")
    check("không báo nhầm khi không phản chiếu", not missing.found)


def test_db_error() -> None:
    hit = find_db_error('sqlite3.OperationalError: unrecognized token: "\'"')
    check("nhận diện chữ ký lỗi SQLite", hit is not None, str(hit))

    miss = find_db_error("<h1>Không tìm thấy</h1>")
    check("không báo nhầm lỗi DB", miss is None)


def test_text_similarity() -> None:
    high = text_similarity("một hai ba bốn", "một hai ba bốn")
    low = text_similarity("một hai ba bốn", "năm sáu bảy tám")
    check("similarity đồng nhất = 1", abs(high - 1.0) < 1e-9, str(high))
    check("similarity khác biệt thấp", low < 0.2, str(low))


def test_parse_page() -> None:
    markup = """
    <html><head><title>Demo</title></head><body>
    <a href="/products">sp</a>
    <form method="post" action="/cart/add">
      <input type="hidden" name="product_id" value="1">
      <input name="qty" type="number">
    </form>
    <script>const u = "/admin/reports";</script>
    <!-- TODO: /internal/health -->
    </body></html>
    """
    page = parse_page(markup, "text/html", "http://127.0.0.1:5000/")
    check("parse thấy link thường", any("/products" in u for u in page.urls))
    check("parse thấy path trong script", any("/admin/reports" in u for u in page.urls))
    check("parse thấy path trong comment", any("/internal/health" in u for u in page.urls))
    check("parse thấy form", len(page.forms) == 1 and page.forms[0].method == "POST")
    hidden = [f for f in page.forms[0].fields if f.hidden]
    check("parse giữ hidden field", len(hidden) == 1 and hidden[0].name == "product_id")
    check("parse lấy title", page.title == "Demo", page.title)


def test_payloads() -> None:
    sqli = load_payloads("sqli")
    xss = load_payloads("xss")
    common = load_payloads("common")
    check("kho payload sqli", len(sqli) >= 5, str(len(sqli)))
    check("kho payload xss", len(xss) >= 4, str(len(xss)))
    check("kho payload common", len(common) >= 6, str(len(common)))
    check("wordlist có mục", len(load_wordlist()) >= 40, str(len(load_wordlist())))


def test_ml_model() -> None:
    from detectors.ml_detector import MODEL_PATH, MODEL_RF_PATH, load_model

    model = load_model(MODEL_RF_PATH if MODEL_RF_PATH.exists() else MODEL_PATH)
    check("ml: model Random Forest tồn tại", model is not None and len(model.trees_) == 50,
          str(len(model.trees_) if model else 0))
    expected = {"benign", "sqli", "xss", "cmdi", "lfi", "open_redirect", "ssti"}
    check("ml: đủ 7 lớp phân loại", model is not None and expected <= set(model.classes_),
          ",".join(model.classes_) if model else "")
    if model is not None:
        benign_like = [200.0, 0.0, 4.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 5200.0, 0.0, 4.5, 1.0, 15.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0]
        pred = model.predict(benign_like)
        check("ml: mẫu bình thường dự đoán benign", pred == "benign", pred)

    default_model = load_model(MODEL_PATH)
    check("ml: model mặc định cũng là Random Forest",
          default_model is not None and len(default_model.trees_) == 50,
          str(len(default_model.trees_) if default_model else 0))


def test_live_scan() -> None:
    target = os.environ.get("TARGET_URL")
    if not target:
        check("live scan (bỏ qua — chưa đặt TARGET_URL)", True, "skipped")
        return

    from core.scanner import Scanner

    settings = ScanSettings(max_requests=250, max_depth=5)
    report = Scanner(settings).scan(target, mode="adaptive")
    types = {f.vuln_type for f in report.findings}
    check("live: tìm được endpoint", len(report.endpoints) >= 10, str(len(report.endpoints)))
    check("live: tìm được lỗ hổng", len(report.findings) >= 5, str(len(report.findings)))
    check("live: có ít nhất 3 loại lỗ hổng", len(types) >= 3, ", ".join(sorted(types)))


def main() -> int:
    for test in (
        test_pattern_key,
        test_normalize_url,
        test_reflection,
        test_db_error,
        test_text_similarity,
        test_parse_page,
        test_payloads,
        test_ml_model,
        test_live_scan,
    ):
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - báo lỗi để thấy ngay
            check(test.__name__, False, f"{type(exc).__name__}: {exc}")

    failed = 0
    for name, ok, detail in RESULTS:
        status = "PASS" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))

    print(f"\n{len(RESULTS) - failed}/{len(RESULTS)} kiểm thử đạt")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
