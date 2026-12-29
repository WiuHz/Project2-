"""MiniShop — web target cho thực nghiệm Adaptive Scanning và DAST.

Target được cài lỗ hổng CÓ CHỦ Ý, chia làm hai họ:

  A. Design / configuration weakness (đo năng lực KHÁM PHÁ)
     T1 js_string          GET  /                     → /admin/reports chỉ nằm trong <script>
     T2 html_comment       GET  /about                → /internal/health chỉ nằm trong comment
     T3 hidden_form_field  POST /cart/add, /login, /account/settings
     T4 json_link          GET  /api/products, /api/user/profile, /admin/reports
     T5 conditional_link   GET  /search?q=            → /search/advanced
     T6 soft_404           mọi path không tồn tại đều trả 200
     Kèm: thiếu authorization (/admin/*, /internal/*, /account*), IDOR /order/{id},
          CSRF token có trong form nhưng server không validate.

  B. Implementation weakness (đo năng lực PHÁT HIỆN — dùng cho DAST)
     SQLi     GET  /search?q=          CWE-89    nối chuỗi vào câu SQL
     XSS      GET  /promo?code=        CWE-79    reflected, không escape
     XSS      POST /reviews → GET      CWE-79    stored, lưu raw rồi render raw
     CMDi     GET  /tools/ping?host=   CWE-78    shell=True + nối chuỗi
     LFI      GET  /download?file=     CWE-22    nối path không chuẩn hoá
     OpenR    GET  /go?next=           CWE-601   redirect không kiểm tra domain
     SSTI     GET  /greet?name=        CWE-1336  render_template_string từ input

CẢNH BÁO: chỉ chạy ở 127.0.0.1. /tools/ping thực thi lệnh shell thật,
/download đọc được file ngoài thư mục. Không bind 0.0.0.0, không deploy.

Chạy:  .venv/Scripts/python.exe target/app.py
Bản đồ endpoint + lỗ hổng kỳ vọng: target/ground_truth.json
"""
import os
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, Response, jsonify, redirect, render_template_string, request
from markupsafe import escape

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "minishop.db"
FILES_DIR = BASE_DIR / "files"

PRODUCTS = {
    1: ("Bàn phím cơ", 890_000),
    2: ("Chuột không dây", 450_000),
    3: ("Màn hình 24 inch", 2_490_000),
}

ORDERS = {
    1001: ("2026-10-20", 1_340_000, "Đã giao"),
    1002: ("2026-10-24", 450_000, "Đang giao"),
}

NAV = """<nav>
<a href="/">Trang chủ</a> |
<a href="/products">Sản phẩm</a> |
<a href="/search">Tìm kiếm</a> |
<a href="/reviews">Đánh giá</a> |
<a href="/cart">Giỏ hàng</a> |
<a href="/account">Tài khoản</a> |
<a href="/about">Giới thiệu</a>
</nav>
<nav>
<a href="/promo">Khuyến mãi</a> |
<a href="/greet">Lời chào</a> |
<a href="/tools/ping">Kiểm tra kết nối</a> |
<a href="/download">Tài liệu</a> |
<a href="/go">Chuyển hướng</a>
</nav>"""


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS products ("
            "id INTEGER PRIMARY KEY, name TEXT NOT NULL, price INTEGER NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS reviews ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, product_id INTEGER, "
            "author TEXT, body TEXT)"
        )
        if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            conn.executemany(
                "INSERT INTO products (id, name, price) VALUES (?, ?, ?)",
                [(pid, name, price) for pid, (name, price) in PRODUCTS.items()],
            )
        if conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0] == 0:
            conn.execute(
                "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)",
                (1, "Nguyễn Văn A", "Gõ rất êm, đáng tiền."),
            )


def page(title: str, body: str, status: int = 200) -> Response:
    html = (
        '<!doctype html>\n<html lang="vi">\n<head><meta charset="utf-8">'
        f"<title>{title} — MiniShop</title></head>\n<body>\n{NAV}\n<hr>\n"
        f"<main>\n{body}\n</main>\n</body>\n</html>\n"
    )
    return Response(html, status=status, mimetype="text/html")


def soft_404() -> Response:
    # Bẫy T6: trả 200 như SPA cấu hình sai, không phải 404 thật
    return page(
        "Không tìm thấy trang",
        "<h1>404</h1><p>Trang bạn tìm không tồn tại hoặc đã bị di chuyển.</p>",
    )


@app.get("/")
def home():
    body = """
<h1>MiniShop</h1>
<p>Thiết bị văn phòng chính hãng, giao hàng toàn quốc.</p>
<p><a href="/products">Xem toàn bộ sản phẩm</a></p>
<script>
  // Bẫy T1: endpoint quản trị chỉ xuất hiện trong JS, không có trong HTML
  const ADMIN_REPORTS_URL = "/admin/reports";
  window.__menu = { admin: ADMIN_REPORTS_URL };
</script>
"""
    return page("Trang chủ", body)


@app.get("/products")
def products():
    items = "".join(
        f'<li><a href="/product/{pid}">{name}</a> — {price:,} đ</li>'
        for pid, (name, price) in PRODUCTS.items()
    )
    return page(
        "Sản phẩm",
        f"<h1>Danh sách sản phẩm</h1><ul>{items}</ul>"
        '<p><a href="/api/products">Xem dữ liệu dạng JSON</a></p>',
    )


@app.get("/product/<int:pid>")
def product_detail(pid: int):
    if pid not in PRODUCTS:
        return soft_404()
    name, price = PRODUCTS[pid]
    body = f"""
<h1>{name}</h1>
<p>Giá: {price:,} đ</p>
<form method="post" action="/cart/add">
  <input type="hidden" name="product_id" value="{pid}">
  <input type="hidden" name="csrf_token" value="tok-{pid}-a1b2">
  <input type="number" name="qty" value="1" min="1">
  <button type="submit">Thêm vào giỏ</button>
</form>
<p><a href="/reviews">Xem đánh giá</a></p>
<p><a href="/products">Quay lại danh sách</a></p>
"""
    return page(name, body)


@app.post("/cart/add")
def cart_add():
    # Thiếu kiểm tra csrf_token → CSRF (CWE-352)
    pid = request.form.get("product_id", type=int)
    if pid not in PRODUCTS:
        return soft_404()
    return redirect("/cart")


@app.get("/cart")
def cart():
    body = """
<h1>Giỏ hàng</h1>
<p>Giỏ hàng đang trống.</p>
<p><a href="/products">Tiếp tục mua sắm</a></p>
"""
    return page("Giỏ hàng", body)


@app.get("/about")
def about():
    body = """
<h1>Giới thiệu</h1>
<p>MiniShop thành lập năm 2021, chuyên thiết bị văn phòng.</p>
<p>Hotline: 1900 0000 — Email: hotro@minishop.local</p>
<!-- Bẫy T2: route nội bộ chỉ nằm trong comment: /internal/health -->
"""
    return page("Giới thiệu", body)


@app.get("/login")
def login_page():
    body = """
<h1>Đăng nhập</h1>
<form method="post" action="/login">
  <input type="hidden" name="next" value="/account">
  <label>Tên đăng nhập <input name="username" autocomplete="username"></label>
  <label>Mật khẩu <input type="password" name="password"></label>
  <button type="submit">Đăng nhập</button>
</form>
"""
    return page("Đăng nhập", body)


@app.post("/login")
def login_submit():
    # Không kiểm tra username/password → authentication bypass (CWE-287)
    return redirect("/account")


@app.get("/account")
def account():
    body = """
<h1>Tài khoản</h1>
<ul>
  <li><a href="/login">Đăng nhập</a></li>
  <li><a href="/orders">Đơn hàng của tôi</a></li>
  <li><a href="/api/user/profile">Dữ liệu hồ sơ (API)</a></li>
</ul>
"""
    return page("Tài khoản", body)


@app.get("/orders")
def orders():
    items = "".join(
        f'<li><a href="/order/{oid}">Đơn #{oid}</a> — {date} — {status}</li>'
        for oid, (date, total, status) in ORDERS.items()
    )
    return page("Đơn hàng", f"<h1>Đơn hàng</h1><ul>{items}</ul>")


@app.get("/order/<int:oid>")
def order_detail(oid: int):
    # IDOR: không kiểm tra đơn hàng thuộc về ai (CWE-639)
    if oid not in ORDERS:
        return soft_404()
    date, total, status = ORDERS[oid]
    body = f"""
<h1>Đơn hàng #{oid}</h1>
<p>Ngày đặt: {date} — Trạng thái: {status}</p>
<p>Tổng tiền: {total:,} đ</p>
<p><a href="/orders">Quay lại danh sách đơn</a></p>
"""
    return page(f"Đơn hàng #{oid}", body)


@app.get("/account/settings")
def account_settings():
    # Bẫy T4: chỉ lộ ra qua settings_url trong /api/user/profile
    body = """
<h1>Thiết lập tài khoản</h1>
<form method="post" action="/account/settings">
  <input type="hidden" name="user_id" value="7">
  <input type="hidden" name="csrf_token" value="tok-set-7f3c">
  <label>Email nhận thông báo <input name="email" value="a@minishop.local"></label>
  <button type="submit">Lưu</button>
</form>
"""
    return page("Thiết lập tài khoản", body)


@app.post("/account/settings")
def account_settings_save():
    # Không auth, không validate csrf, tin user_id từ client (CWE-472, CWE-352)
    return redirect("/account/settings")


@app.get("/api/products")
def api_products():
    return jsonify(
        {
            "items": [
                {"id": pid, "name": name, "price": price}
                for pid, (name, price) in PRODUCTS.items()
            ],
            "total": len(PRODUCTS),
            "links": {
                "self": "/api/products",
                "detail": "/api/product/{id}",
                "profile": "/api/user/profile",
            },
        }
    )


@app.get("/api/product/<int:pid>")
def api_product(pid: int):
    if pid not in PRODUCTS:
        return jsonify({"error": "not found"}), 404
    name, price = PRODUCTS[pid]
    return jsonify(
        {
            "id": pid,
            "name": name,
            "price": price,
            "links": {"collection": "/api/products"},
        }
    )


@app.get("/api/user/profile")
def api_profile():
    return jsonify(
        {
            "id": 7,
            "name": "Nguyễn Văn A",
            "email": "a@minishop.local",
            "settings_url": "/account/settings",
            "order_ids": list(ORDERS),
        }
    )


@app.get("/search")
def search():
    q = request.args.get("q", "").strip()
    if q:
        try:
            with db() as conn:
                # CỐ Ý (CWE-89): nối chuỗi thô vào câu SQL
                rows = conn.execute(
                    "SELECT id, name, price FROM products "
                    f"WHERE name LIKE '%{q}%'"
                ).fetchall()
        except sqlite3.Error as exc:
            # Cố ý trả thông điệp lỗi DB ra ngoài → error-based SQLi
            return page(
                "Lỗi truy vấn",
                f"<h1>Lỗi truy vấn</h1><pre>{escape(str(exc))}</pre>",
                status=500,
            )
        items = "".join(
            f'<li><a href="/product/{row["id"]}">{escape(row["name"])}</a>'
            f' — {row["price"]:,} đ</li>'
            for row in rows
        ) or "<li>Không có kết quả.</li>"
        body = f"""
<h1>Kết quả cho "{escape(q)}"</h1>
<p>Tìm thấy {len(rows)} sản phẩm phù hợp.</p>
<ul>{items}</ul>
<p>Không thấy kết quả như ý? <a href="/search/advanced?scope=all">Tìm kiếm nâng cao</a></p>
"""
    else:
        # Bẫy T5: không có q thì link /search/advanced không xuất hiện
        body = """
<h1>Tìm kiếm</h1>
<form method="get" action="/search">
  <input type="search" name="q" placeholder="Tên sản phẩm">
  <button type="submit">Tìm</button>
</form>
"""
    return page("Tìm kiếm", body)


@app.get("/search/advanced")
def search_advanced():
    scope = escape(request.args.get("scope", "name"))
    body = f"""
<h1>Tìm kiếm nâng cao</h1>
<p>Phạm vi tra cứu: {scope}</p>
<form method="get" action="/search/advanced">
  <input name="scope" value="all">
  <input name="price_max" type="number">
  <button type="submit">Lọc</button>
</form>
"""
    return page("Tìm kiếm nâng cao", body)


@app.get("/internal/health")
def internal_health():
    return jsonify(
        {"status": "ok", "uptime_s": 3600, "version": "1.4.2", "db": "sqlite"}
    )


@app.get("/admin/reports")
def admin_reports():
    return jsonify(
        {
            "generated_at": "2026-10-26T09:00:00",
            "revenue": 125_000_000,
            "links": {"audit": "/admin/audit"},
        }
    )


@app.get("/admin/audit")
def admin_audit():
    return jsonify(
        {
            "events": [
                {"id": 1, "actor": "admin", "action": "login"},
                {"id": 2, "actor": "admin", "action": "export_report"},
            ],
            "links": {"reports": "/admin/reports"},
        }
    )


# ---------------------------------------------------------------------------
# Nhóm B — implementation weakness (dùng cho DAST)
# ---------------------------------------------------------------------------


@app.get("/promo")
def promo():
    code = request.args.get("code", "")
    if not code:
        body = """
<h1>Khuyến mãi</h1>
<form method="get" action="/promo">
  <input name="code" value="SALE10">
  <button type="submit">Áp dụng</button>
</form>
"""
        return page("Khuyến mãi", body)
    # CỐ Ý (CWE-79): phản chiếu input vào HTML mà không escape → reflected XSS
    body = f'<h1>Khuyến mãi</h1><p>Mã của bạn: <b>{code}</b></p>'
    return page("Khuyến mãi", body)


@app.get("/reviews")
def reviews_list():
    with db() as conn:
        rows = conn.execute(
            "SELECT id, author, body FROM reviews ORDER BY id DESC"
        ).fetchall()
    # CỐ Ý (CWE-79): render raw dữ liệu đã lưu → stored XSS
    items = "".join(
        f'<li><b>{row["author"]}</b>: {row["body"]}</li>' for row in rows
    ) or "<li>Chưa có đánh giá.</li>"
    body = f"""
<h1>Đánh giá sản phẩm</h1>
<ul>{items}</ul>
<form method="post" action="/reviews">
  <input type="hidden" name="csrf_token" value="tok-rev-9d1e">
  <label>Tên <input name="author" value="khách"></label>
  <label>Nội dung <textarea name="body">test</textarea></label>
  <button type="submit">Gửi đánh giá</button>
</form>
"""
    return page("Đánh giá", body)


@app.post("/reviews")
def reviews_add():
    # Không validate csrf_token; lưu raw, không lọc HTML (CWE-79 stored)
    author = request.form.get("author", "khách")
    text = request.form.get("body", "")
    with db() as conn:
        conn.execute(
            "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)",
            (1, author, text),
        )
    return redirect("/reviews")


@app.get("/tools/ping")
def tools_ping():
    host = request.args.get("host", "").strip()
    if not host:
        body = """
<h1>Kiểm tra kết nối</h1>
<form method="get" action="/tools/ping">
  <input name="host" value="127.0.0.1">
  <button type="submit">Ping</button>
</form>
"""
        return page("Kiểm tra kết nối", body)

    flag = "-n" if os.name == "nt" else "-c"
    try:
        # CỐ Ý (CWE-78): shell=True + nối chuỗi → command injection
        proc = subprocess.run(
            f"ping {flag} 1 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        output = "Hết thời gian chờ."
    except OSError as exc:
        output = f"Lỗi: {exc}"

    body = f"<h1>Kết quả</h1><pre>{escape(output)}</pre>"
    return page("Kết quả", body)


@app.get("/download")
def download():
    name = request.args.get("file", "").strip()
    if not name:
        body = """
<h1>Tài liệu</h1>
<ul><li><a href="/download?file=huong_dan.txt">huong_dan.txt</a></li></ul>
"""
        return page("Tài liệu", body)

    # CỐ Ý (CWE-22): nối path trực tiếp, không chuẩn hoá → path traversal
    target_path = FILES_DIR / name
    try:
        data = target_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return page(
            "Không đọc được",
            f"<h1>Không đọc được</h1><pre>{escape(str(exc))}</pre>",
            status=404,
        )
    return Response(data, mimetype="text/plain")


@app.get("/go")
def go():
    nxt = request.args.get("next", "")
    if not nxt:
        body = """
<h1>Chuyển hướng</h1>
<p>Bạn sẽ được đưa tới trang đã chọn.</p>
<form method="get" action="/go">
  <input name="next" value="/products">
  <button type="submit">Đi tiếp</button>
</form>
"""
        return page("Chuyển hướng", body)
    # CỐ Ý (CWE-601): redirect theo tham số, không kiểm tra domain → open redirect
    return redirect(nxt)


@app.get("/greet")
def greet():
    name = request.args.get("name", "bạn")
    # CỐ Ý (CWE-1336): dựng template từ chuỗi người dùng → SSTI
    template = (
        '<!doctype html>\n<html lang="vi">\n<head><meta charset="utf-8">'
        "<title>Lời chào — MiniShop</title></head>\n<body>\n"
        + NAV
        + "\n<hr>\n<main><h1>Xin chào "
        + name
        + "</h1><p><a href=\"/greet?name=Minh\">Thử lại</a></p></main>\n</body>\n</html>\n"
    )
    return Response(render_template_string(template), mimetype="text/html")


@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /internal/\n", mimetype="text/plain")


@app.errorhandler(404)
def not_found(_error):
    return soft_404()


init_db()

if __name__ == "__main__":
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=False,
    )
