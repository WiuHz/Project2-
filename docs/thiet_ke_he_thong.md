---
title: "THIẾT KẾ HỆ THỐNG QUÉT THÍCH ỨNG (ADAPTIVE SCANNING)"
---

# 1. Ý tưởng

**Quét truyền thống** gửi lần lượt từng đường dẫn có sẵn trong wordlist, không quan tâm server trả về gì.

**Quét thích ứng** bắt đầu từ trang chủ, **đọc từng response để tìm đường dẫn mới**, rồi dùng chính những đường dẫn đó cho request tiếp theo:

> Gửi request → Nhận response → Phân tích → Quyết định request tiếp theo → lặp lại.

# 2. Kiến trúc tổng quan

![Kiến trúc](img/hinh1_kien_truc.png)

Hệ thống gồm 3 thành phần chính tạo thành một vòng lặp:

| Thành phần | Nhiệm vụ |
|---|---|
| **Hàng đợi URL** (State Queue) | Chứa các URL chờ quét. Bỏ URL đã gặp, ưu tiên URL "đáng giá" hơn |
| **Bộ gửi request** (Fetcher) | Gửi HTTP request tới target bằng `httpx`, đếm số request đã gửi |
| **Bộ phân tích response** (Parser) | Đọc response, trích ra link, form và tham số mới để đưa lại vào hàng đợi |

# 3. Phân tích response

| Response | Cách xử lý |
|---|---|
| Status 200 | Endpoint hợp lệ, phân tích tiếp nội dung |
| Status 3xx | Lấy URL trong header `Location` |
| Status 404, hoặc trang giống trang 404 giả | Bỏ qua, không tính là endpoint |
| HTML | BeautifulSoup lấy `<a href>`, `<form>` (cả input `hidden`), comment `<!-- -->`, và chuỗi đường dẫn trong `<script>` |
| JSON | Duyệt các giá trị, lấy chuỗi bắt đầu bằng `/`. Nếu có `{id}` thì thay bằng một id có trong JSON |

**Trang 404 giả:** MiniShop trả về 200 cho cả đường dẫn không tồn tại. Vì vậy trước khi quét, công cụ gửi 1 request tới một đường dẫn ngẫu nhiên và ghi nhớ nội dung trả về. Response nào giống nội dung đó sẽ bị bỏ qua.

**Form:** tự điền rồi gửi. Input ẩn giữ nguyên giá trị, ô chữ điền `test`, ô số điền `1`. Ví dụ gửi form `/search` với `q=test` thì link `/search/advanced` mới xuất hiện.

# 4. Thuật toán vòng lặp

![Lưu đồ](img/hinh2_vong_lap.png)

```
queue ← ["/"];  seen ← {}
ghi nhớ trang 404 giả
while queue không rỗng và số request < giới hạn:
    url ← lấy URL có ưu tiên cao nhất trong queue
    resp ← gửi request(url)
    if resp là 404 hoặc giống trang 404 giả: continue
    lưu url vào danh sách endpoint
    for mỗi url_mới trích được từ resp:
        key ← chuẩn hoá(url_mới)
        if key ∉ seen và cùng domain:
            seen.add(key); queue.add(url_mới)
```

- **Lọc trùng:** chuẩn hoá URL, trong đó số trong path được thay bằng `{id}`. Như vậy `/product/1`, `/product/2`, `/product/3` chỉ quét 1 lần.
- **Ưu tiên:** form, JSON, JS và comment được quét trước, link thường quét sau. Cách đơn giản là dùng 2 mức ưu tiên.

# 5. Cấu trúc code

```
scanner/
  fetcher.py     # gửi request, đếm số request
  parser.py      # phân tích HTML / JSON, trích link + form
  adaptive.py    # vòng lặp quét thích ứng (hàng đợi, lọc trùng, 404 giả)
  baseline.py    # quét truyền thống: duyệt wordlist cố định
harness/
  compare.py     # chạy 2 cách quét, so với ground_truth.json, vẽ biểu đồ
  wordlist.txt
results/         # bảng so sánh + biểu đồ
```

# 6. Thực nghiệm so sánh

Chạy **quét truyền thống** và **quét thích ứng** trên MiniShop, so với `target/ground_truth.json` (21 endpoint):

| Tiêu chí | Truyền thống | Thích ứng |
|---|---|---|
| Số request | | |
| Thời gian (giây) | | |
| Số endpoint tìm đúng / 21 | | |

Kèm 2 biểu đồ: cột so sánh 3 tiêu chí trên, và đường "số endpoint tìm được theo số request".
