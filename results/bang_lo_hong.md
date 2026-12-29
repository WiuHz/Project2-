# Bảng lỗ hổng — quét bằng Random Forest (ml-rf)

Target: http://127.0.0.1:5055 · 179 request · 31 endpoint · 6 lỗ hổng · 20.78s

| # | Mức | Risk | Tin cậy | Loại lỗ hổng | CWE | Vị trí | Tham số | Payload | Bằng chứng |
|---|---|---|---|---|---|---|---|---|---|
| 1 | High | 0.94 | 0.88 | Path traversal | CWE-22 | `GET /download?file=huong_dan.txt` | `file` | `../app.py` | Random Forest phân lớp 'lfi' với xác suất 0.88 (ngưỡng 0.50) |
| 2 | High | 0.54 | 0.87 | Cross-site scripting | CWE-79 | `GET /greet?name=Minh` | `name` | `<img src=x onerror=alert(1)>` | Random Forest phân lớp 'xss' với xác suất 0.87 (ngưỡng 0.50) |
| 3 | High | 1.00 | 0.79 | SQL injection | CWE-89 | `GET /search` | `q` | `'` | Random Forest phân lớp 'sqli' với xác suất 0.79 (ngưỡng 0.50) |
| 4 | Medium | 0.00 | 0.65 | Server-side template injection | CWE-1336 | `GET /greet?name=Minh` | `name` | `{{7*8}}` | Random Forest phân lớp 'ssti' với xác suất 0.65 (ngưỡng 0.50) |
| 5 | Medium | 0.42 | 0.85 | Cross-site scripting | CWE-79 | `GET /promo` | `code` | `<script>alert(1)</script>` | Random Forest phân lớp 'xss' với xác suất 0.85 (ngưỡng 0.50) |
| 6 | Medium | 0.03 | 0.62 | OS command injection | CWE-78 | `GET /tools/ping` | `host` | `127.0.0.1 & echo VULN_MARKER` | Random Forest phân lớp 'cmdi' với xác suất 0.62 (ngưỡng 0.50) |

## Toàn bộ lỗ hổng của target và phương pháp bắt được

| # | ID | Loại lỗ hổng | CWE | Endpoint | Tham số | Mức (ground truth) | adaptive (luật) | ml-rf (Random Forest) |
|---|---|---|---|---|---|---|---|---|
| 1 | `sqli_search` | SQL injection | CWE-89 | `GET /search` | q | high | ✅ | ✅ |
| 2 | `xss_reflected_promo` | Cross-site scripting | CWE-79 | `GET /promo` | code | high | ✅ | ✅ |
| 3 | `xss_stored_reviews` | Cross-site scripting | CWE-79 | `POST /reviews` | body, author | high | ✅ | — |
| 4 | `xss_reflected_greet` | Cross-site scripting | CWE-79 | `GET /greet` | name | high | ✅ | ✅ |
| 5 | `cmdi_ping` | OS command injection | CWE-78 | `GET /tools/ping` | host | critical | ✅ | ✅ |
| 6 | `lfi_download` | Path traversal | CWE-22 | `GET /download` | file | high | ✅ | ✅ |
| 7 | `open_redirect_go` | Open redirect | CWE-601 | `GET /go` | next | medium | ✅ | — |
| 8 | `ssti_greet` | Server-side template injection | CWE-1336 | `GET /greet` | name | critical | ✅ | ✅ |
| 9 | `auth_bypass_login` | Authentication bypass | CWE-287 | `POST /login` | username, password | critical | ✅ | — |
| 10 | `missing_auth_admin` | Missing function-level authorization | CWE-862 | `GET /admin/reports` | — | critical | ✅ | — |
| 11 | `info_disclosure_internal` | Information exposure | CWE-200 | `GET /internal/health` | — | high | ✅ | — |
| 12 | `idor_order` | Insecure direct object reference | CWE-639 | `GET /order/{id}` | id | high | ✅ | — |
| 13 | `csrf_cart_add` | Cross-site request forgery | CWE-352 | `POST /cart/add` | product_id, csrf_token | medium | ✅ | — |
| 14 | `csrf_reviews` | Cross-site request forgery | CWE-352 | `POST /reviews` | csrf_token | medium | ✅ | — |
| 15 | `csrf_account_settings` | Cross-site request forgery | CWE-352 | `POST /account/settings` | csrf_token | medium | ✅ | — |
