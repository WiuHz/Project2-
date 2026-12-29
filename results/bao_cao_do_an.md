# BÁO CÁO TỔNG KẾT ĐỒ ÁN
## Công cụ quét lỗ hổng web thích ứng kết hợp phân lớp Random Forest

---

## Mở đầu

Đề tài xuất phát từ một vấn đề khá quen thuộc khi quét web bằng các công cụ dựa trên danh sách đường dẫn cố định: nếu ứng dụng trả về mã 200 cho cả đường dẫn không tồn tại, kết quả quét sẽ phình lên rất nhiều endpoint giả, và không thể đi tới những trang chỉ xuất hiện sau khi đã tương tác với trang trước đó. Bài toán vì thế được chia làm hai phần: **khám phá** được bao nhiêu endpoint thật với bao nhiêu request, và **phát hiện** được bao nhiêu lỗ hổng trên các endpoint đó.

Bài báo tham khảo chính là *Automated Vulnerability Detection and Classification using Adaptive Machine Learning* (IJSREM62733, 5/2026). Hệ thống của đồ án gồm ba chế độ quét song song: quét truyền thống (baseline), quét thích ứng (adaptive) và quét bằng Random Forest (ml). Hai chế độ đầu dùng **bộ detector luật tự cài đặt** để khám phá và kiểm chứng — mỗi luật là một cặp (payload kiểm thử, điều kiện xác nhận trên response), được tổ chức thành các lớp detector theo họ lỗ hổng và trình bày chi tiết ở mục 2.2; riêng chế độ ml dùng Random Forest để phân lớp đặc trưng trích từ cặp (payload, response). Mục tiêu không phải là đạt số phần trăm phát hiện cao nhất, mà là làm rõ mỗi cách tiếp cận làm được gì, bỏ sót cái gì và vì sao lại bỏ sót.

Mọi con số trong báo cáo này đều lấy từ các lần chạy thật trên môi trường cục bộ, được lưu lại trong `results/` và `adaptive-web-scanner/ml/data/`.

---

## 1. Target thử nghiệm và chuẩn đánh giá

### 1.1. Sự hình thành của MiniShop

Target là một ứng dụng Flask nhỏ chạy duy nhất trên `127.0.0.1`, lưu dữ liệu bằng SQLite. Ban đầu (`target/app.py` phiên bản 1.0) chỉ có 21 endpoint và toàn bộ lỗ hổng nằm ở nhóm kiểm soát truy cập: thiếu phân quyền tại `/admin/*`, lộ `/internal/health`, IDOR trên `/order/{id}`, đăng nhập không kiểm tra mật khẩu, CSRF không validate. Ở phiên bản này không có SQLi hay XSS vì câu truy vấn dùng tham số hoá và đầu ra được escape bằng `markupsafe.escape`. Điều này khiến phần kiểm chứng lỗ hổng gần như không có gì để đo.

Vì vậy target được mở rộng lên phiên bản 2.0, giữ nguyên 21 endpoint cũ và bổ sung thêm 7 endpoint ở nhóm implementation weakness. Tổng cộng hiện có **28 endpoint** và **15 lỗ hổng**, chia thành hai nhóm rõ ràng:

| Nhóm | Mục đích đo | Lỗ hổng tiêu biểu |
|---|---|---|
| Design / configuration weakness | Năng lực khám phá endpoint | Bẫy T1–T6, thiếu authorization, IDOR, auth bypass, CSRF, lộ thông tin |
| Implementation weakness | Năng lực phát hiện injection | SQLi (`/search`), XSS reflected (`/promo`, `/greet`), XSS stored (`/reviews`), CMDi (`/tools/ping`), path traversal (`/download`), open redirect (`/go`), SSTI (`/greet`) |

Điểm cần phân biệt trong báo cáo là các bẫy T1–T6 không phải lỗ hổng tấn công, mà là rào cản khám phá: link chỉ nằm trong chuỗi `<script>` (T1), comment HTML (T2), trường `input type=hidden` trong form (T3), chuỗi đường dẫn trong JSON (T4), link chỉ xuất hiện khi tham số `q` khác rỗng (T5), và mọi path không tồn tại đều trả 200 kèm một trang lỗi dùng chung layout (T6). Chính T6 là nguyên nhân trực tiếp làm quét truyền thống thất bại.

### 1.2. Cách chấm điểm

`target/ground_truth.json` đóng vai trò chuẩn đối chiếu. Hai chỉ số được tính trong `reporting/report_generator.py`:

- **Coverage**: số endpoint tìm đúng trên tổng 28. Một endpoint chỉ tính là tìm thấy khi scanner gọi đúng method lên đúng path pattern và nhận response không phải soft-404. Path pattern được chuẩn hoá bằng cách thay số trong path bằng `{id}` và bỏ giá trị query nhưng giữ tên tham số, nên `/order/1001` và `/order/1002` chỉ là một đơn vị.
- **Detection**: số lỗ hổng trong 15 mục của ground truth có ít nhất một finding trùng method, path và tham số. Từ hai chỉ số này suy ra precision, recall và F1 của từng finding so với danh sách lỗ hổng thật.

Giới hạn số request được cố định để so sánh công bằng; harness chạy cả ba phương pháp ở mức 200 và 400 request.

---

## 2. Thiết kế và cài đặt

### 2.1. Bộ detector luật

Ngoài `sqli_detector.py` và `xss_detector.py`, dự án bổ sung `common_detector.py` (path traversal, command injection, open redirect, SSTI) và `access_control_detector.py` (thiếu authorization, IDOR, auth bypass, CSRF). Lý do thực tế rất đơn giản: nếu chỉ cài hai detector đầu thì trên target 15 lỗ hổng tỉ lệ phát hiện tối đa chỉ là 2/15.

**Luật ở đây là gì.** Mỗi luật không phải là danh sách từ khoá cần tìm trên trang, mà là một cặp: *một payload kiểm thử (hoặc một thao tác gửi request đặc thù)* và *một điều kiện kiểm chứng quan sát được trên response*. Điều kiện đó thuộc các dạng: chữ ký lỗi cơ sở dữ liệu trong thân trang; payload phản chiếu nguyên văn, chưa bị escape, rơi đúng ngữ cảnh thực thi HTML; marker của lệnh hoặc template xuất hiện trong response trong khi chính payload đã biến mất; cặp payload đúng/sai cho hai nội dung khác nhau rõ rệt (độ giống dưới 0.90, chênh lệch độ dài trên 20%); status 3xx kèm `Location` trỏ ra domain ngoài; hoặc request không kèm cookie, đổi id sang bản ghi kế cận, bỏ token CSRF nhưng vẫn trả dữ liệu thật. Vì vậy detector không kết luận chỉ từ mã 200 hay từ việc payload xuất hiện lại trên trang — đây là điểm khác giữa kiểm chứng bằng bằng chứng và đoán theo từ khoá.

**Cấu trúc bộ luật.** Tất cả detector kế thừa `BaseDetector` (`detectors/base_detector.py`), khai báo bốn thuộc tính `name`, `cwe`, `severity`, `payload_group`, nạp payload từ `config/payloads/` và dùng chung các hàm `send()` (chèn payload vào query hoặc vào field của form, giữ nguyên hidden field, bỏ query cũ, tắt redirect tự động), `by_technique()`, `exhausted()` và `make_finding()`. Lớp cơ sở định nghĩa hai hợp đồng: `check(endpoint, param)` cho luật chèn payload theo từng tham số, và `check_endpoint(endpoint)` cho luật kiểm tra ở mức endpoint. Kho payload gồm ba file JSON: `sqli.json` (8 mục, chia theo `technique`: error, union, boolean_true, boolean_false, time), `xss.json` (5 mục, kèm nhãn `context` của ngữ cảnh chèn), `common.json` (10 mục, chia theo bốn `technique`: path_traversal, command_injection, open_redirect, ssti, mỗi mục có `marker` để đối chiếu).

Trên nền đó là bảy lớp detector, được đăng ký theo thứ tự trong `core/scanner.py`:

| Lớp | Phạm vi | Điều kiện xác nhận chính |
|---|---|---|
| `SqliDetector` | tham số | error-based → boolean-based → time-based, dừng ở bước đầu tiên tìm thấy bằng chứng |
| `XssDetector` | tham số | phản chiếu nguyên văn, không escape, đúng ngữ cảnh; riêng form POST gửi payload rồi đọc lại trang để phát hiện stored XSS |
| `PathTraversalDetector` | tham số | status 200 và xuất hiện `marker` đọc được ngoài thư mục tĩnh (ví dụ `root:`) |
| `CommandInjectionDetector` | tham số | `marker` có trong output trong khi đoạn lệnh phụ đã biến mất, loại trường hợp server chỉ phản chiếu payload |
| `OpenRedirectDetector` | tham số | 3xx có `Location` trỏ sang domain ngoài |
| `SstiDetector` | tham số | `marker` xuất hiện trong khi chuỗi payload gốc không còn trong response |
| `AccessControlDetector` | endpoint | bốn kiểm tra không dùng payload: thiếu authorization trên `/admin`, `/internal`; IDOR bằng đổi id sang bản ghi kế cận; auth bypass trên form đăng nhập; CSRF trên form POST thiếu token |

Bốn detector họ injection thứ ba đến thứ sáu dùng chung khung `_TechniqueDetector`: lọc payload theo trường `technique` rồi đối chiếu `marker`. Nhóm kiểm soát truy cập đi qua `check_endpoint()` riêng vì không cần chèn payload vào từng tham số. Vòng lặp của `core/scanner.py` xử lý từng endpoint theo thứ tự đã xếp, chạy `check_endpoint()` một lần rồi `check()` trên các tham số có thể nhận payload (`Endpoint.probe_params()`), tất cả dùng chung một trần request toàn cục `settings.max_requests` thay vì chia riêng cho từng detector.

Trong quá trình chạy thử phát hiện và sửa năm lỗi cài đặt đáng nhớ:

1. `requests` nối thêm params vào URL vốn đã có query sẵn, làm payload không tới được server; sửa bằng cách tách bỏ query trong `BaseDetector.send()`.
2. XSS báo nhầm khi payload `javascript:alert(1)` bị phản chiếu nguyên văn nhưng nằm ngoài ngữ cảnh thực thi HTML; bổ sung kiểm tra ngữ cảnh phản chiếu trong `core/analyzer.py`.
3. Command injection báo nhầm khi chính chuỗi marker xuất lại trong phần input được render ra trang; đổi sang kiểm tra đoạn lệnh phụ đã biến mất khỏi output.
4. Endpoint trả 302 không được ghi nhận dù `/go?next=...` là một endpoint hợp lệ; sửa để vẫn lưu endpoint trước khi đi theo `Location`.
5. Form GET ban đầu không được submit nên mất hoàn toàn bẫy T5.

Kho payload được chia thành ba file `sqli.json` (8 mục), `xss.json` (5 mục), `common.json` (10 mục). Khi xây dataset cho nhánh ML, một số payload không kích hoạt được lỗi trên môi trường Windows + SQLite đã bị loại khỏi bank, vì nếu giữ lại chúng sẽ tạo mẫu mang nhãn dương nhưng đặc trưng gần như không khác mẫu bình thường, làm nhiễu quá trình huấn luyện.


### 2.2. Phương pháp quét

Ba chế độ quét dùng chung một trần request toàn cục và cùng bộ detector luật ở mục 2.1; khác biệt nằm ở cách sinh request và cách quyết định endpoint cần kiểm chứng.

#### 2.2.1. Quét truyền thống (baseline)

Chế độ baseline (`_scan_baseline` trong `core/scanner.py`) đóng vai trò đối chứng cho cách quét dựa trên danh sách đường dẫn cố định. Scanner không gọi `SoftNotFoundDetector.calibrate()` và không duy trì hàng đợi khám phá: nó lần lượt lấy 90 mục trong `config/wordlist.txt` — danh sách kiểu dirsearch gồm các tên thường đoán trước như `admin`, `admin/login`, `administrator`, `internal` — ghép vào gốc target rồi gửi từng request GET với `allow_redirects=False`. Mọi response có `status == 200` đều được tạo thành một `Endpoint(source="wordlist", depth=0)` và đưa ngay vào `_probe()` để chạy lần lượt bảy detector luật; response lỗi hoặc 3xx bị bỏ qua. Quét dừng khi cạn wordlist (`stop_reason = wordlist_exhausted`) hoặc khi chạm `settings.max_requests`.

Điểm cần nhấn mạnh là baseline dùng **cùng bộ detector luật** với adaptive, nên sự khác biệt về kết quả không đến từ năng lực phát hiện của detector mà hoàn toàn đến từ pha khám phá: vì không hiệu chỉnh trang 404 giả (T6), gần như toàn bộ 90 mục wordlist đều được coi là endpoint hợp lệ, dẫn đến 90 "endpoint" và phần lớn finding nằm trên path không tồn tại ở mục 3.2.

#### 2.2.2. Quét thích ứng (adaptive)

`core/scanner.py` điều phối hai pha: khám phá rồi kiểm chứng, với tỉ lệ phân bổ mặc định 60/40 (`ScanSettings.crawl_ratio = 0.6`). Ở chế độ adaptive, scanner bắt đầu từ `/`, mỗi response được đưa qua `core/crawler.py` để trích link mới, rồi đẩy vào hàng đợi ưu tiên. Bộ phân tích không chỉ đọc `<a href>` mà còn xử lý cả `<form>` (giữ nguyên giá trị hidden field), comment HTML, chuỗi đường dẫn trong `<script>` và các giá trị dạng `/...` trong JSON, đồng thời nội suy `{id}` từ danh sách `items` có sẵn. Riêng form GET được gửi thử với giá trị mặc định ngay trong cùng phiên để lộ nhánh nội dung phụ thuộc tham số — đây là cách bắt bẫy T5 (`/search/advanced` chỉ xuất hiện khi `q` có giá trị).

Trước khi bắt đầu đếm endpoint, `SoftNotFoundDetector` gửi một request tới một path ngẫu nhiên có dạng `/__awscan_missing_<uuid>__`, lưu lại dấu vân của trang 404 giả, sau đó so độ tương đồng Jaccard trên tập token chữ cái của title và thân trang (bỏ `<script>`, `<style>`) với ngưỡng 0.94 nếu có title, 0.97 nếu không. Nhờ đó những path không tồn tại nhưng vẫn trả 200 bị loại trước khi đưa vào danh sách endpoint.

`core/adaptive_engine.py` đảm nhiệm ba quyết định: dừng khi chạm giới hạn request hoặc bị chặn liên tiếp ba lần, xếp thứ tự endpoint cần kiểm chứng (ưu tiên path chứa `admin`, `account`, `order`, `tools`, `download` và endpoint có nhiều tham số), và giới hạn số payload theo vị trí tham số (GET thử nhiều payload hơn POST vì chi phí thấp hơn).


#### 2.2.3. Nhánh Random Forest

Nhánh này nằm ở `core/ml_scanner.py`, tách hẳn khỏi detector luật và adaptive engine: crawl tìm tham số nhập liệu → fuzz 15 payload đại diện cho sáu họ injection → trích 20 đặc trưng từ cặp (payload, response nền, response sau fuzz) → Random Forest phân lớp → chấm điểm rủi ro. Hai mươi đặc trưng bám theo Bảng I của paper và bổ sung độ biến thiên response: mã trạng thái, độ dài và entropy của payload, tỉ lệ ký tự đặc biệt, từ khoá SQL/JS, ký tự shell, dấu traversal, độ dài/entropy/độ giống của response, thời gian phản hồi tuyệt đối và tương đối, chữ ký lỗi cơ sở dữ liệu, phản chiếu nguyên văn hay đã escape, từ khoá script trong response và chuyển hướng ra ngoài.

Mô hình chính là **Random Forest 50 cây**, `max_features = log2`, `max_depth = 30`, tiêu chí Gini, `random_state = 42`, cài thuần Python trong `ml/classifiers.py`. Toàn bộ không dùng numpy, scikit-learn hay matplotlib; môi trường chỉ cần `requests` và `beautifulsoup4`.

Dataset `ml/data/dataset.csv` gồm **432 mẫu** thu trực tiếp từ target, nhãn lấy từ ground truth: benign 378, xss 24, sqli 14, lfi 5, ssti 5, cmdi 3, open_redirect 3. Chia 80/20 thành 344 mẫu huấn luyện và 88 mẫu kiểm tra, đánh giá thêm bằng 5-fold cross-validation.


### 2.3. Chấm điểm rủi ro

Điểm rủi ro áp dụng công thức (1) của paper:

```
Risk_norm = (Risk_i - Risk_min) / (Risk_max - Risk_min)
```

với `Risk_i` là điểm thô = trọng số CWE × độ tin cậy. Trọng số CWE được gán theo mức nghiêm trọng (CWE-78 = 9.5, CWE-89 và CWE-1336 = 9.0, CWE-22 = 8.0, CWE-79 = 7.5, CWE-601 = 5.5, v.v.). Với detector luật vốn chỉ trả chuỗi `high`/`medium`/`low` thay vì xác suất, `ml/risk.py` quy đổi lần lượt sang 0.9 / 0.7 / 0.5 để công thức dùng chung được cho cả ba chế độ. Một chi tiết nhỏ nhưng đáng lưu ý: mức High/Medium/Low được xếp từ **điểm thô** (ngưỡng 6.5 và 4.5), không từ điểm đã chuẩn hoá, vì phép chuẩn hoá luôn đẩy finding nhỏ nhất về đúng 0 và sẽ xếp nó thành Low một cách máy móc.


---

## 3. Thực nghiệm và phân tích kết quả

### 3.1. Kết quả tổng hợp

Bảng dưới đây lấy từ `results/harness_results.csv`, chạy cùng lúc ba cấu hình trên cùng một target:

| Phương pháp | Giới hạn request | Request | Endpoint | Coverage | Detection | Finding | Precision | Recall | F1 | Thời gian (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| baseline | 200 | 96 | 90 | 16/28 | 1/15 | 6 | 0.167 | 0.067 | 0.095 | 1.58 |
| adaptive | 200 | 200 | 19 | 18/28 | 9/15 | 10 | 0.900 | 0.600 | 0.720 | 23.41 |
| ml-rf | 200 | 179 | 31 | 28/28 | 5/15 | 5 | 1.000 | 0.333 | 0.500 | 18.88 |
| baseline | 400 | 96 | 90 | 16/28 | 1/15 | 6 | 0.167 | 0.067 | 0.095 | 1.33 |
| adaptive | 400 | 364 | 31 | 28/28 | 15/15 | 16 | 0.938 | 1.000 | 0.968 | 13.87 |
| ml-rf | 400 | 179 | 31 | 28/28 | 6/15 | 6 | 1.000 | 0.400 | 0.571 | 20.31 |

Hai mức giới hạn cho thấy một điểm đáng chú ý: nâng giới hạn từ 200 lên 400 không làm thay đổi kết quả của baseline và Random Forest, còn adaptive tận dụng thêm request để phủ toàn bộ 28/28 endpoint và đẩy detection từ 9/15 lên 15/15. Baseline cạn wordlist ở 96 request, adaptive đã tiêu hóa xong hàng đợi ở 364 request, còn Random Forest kết thúc ở 179 request sau khi fuzz hết các tham số tìm được. Nghĩa là với target này, nút thắt không nằm ở số request mà nằm ở cách mỗi phương pháp sinh request tiếp theo.

### 3.2. Quét truyền thống: thất bại do soft-404

Baseline duyệt 90 mục trong `config/wordlist.txt`, không đọc response để quyết định bước sau cũng không hiệu chỉnh trang 404 giả. Vì MiniShop trả 200 cho mọi path lạ, 90 mục wordlist gần như đều được ghi nhận là endpoint, cho ra con số 90 "endpoint" so với 28 endpoint thật. Trong 6 finding thì 5 finding nằm trên các path không tồn tại (`/admin`, `/admin/index`, `/admin/login`, `/administrator`, `/internal`), chỉ có `/internal/health` là trùng ground truth. Precision 0.167 ở đây không phản ánh chất lượng của detector, mà phản ánh việc đầu vào đã sai ngay từ pha khám phá. Đây là kết quả mong đợi để làm đối chứng: không thể tách riêng năng lực phát hiện lỗi khỏi năng lực tìm đúng endpoint.

### 3.3. Adaptive Scanning: khám phá đầy đủ nhờ đọc response

Với 364 request, adaptive tìm đúng 28/28 endpoint và 15/15 lỗ hổng, F1 0.968. Con số 16 finding cao hơn 15 lỗ hổng một đơn vị không phải do lỗi chấm điểm: ngoài `/admin/reports`, scanner còn báo thiếu authorization trên `/admin/audit`, một endpoint hợp lệ nhưng không nằm trong danh sách 15 mục của ground truth, nên precision là 0.938 chứ không phải 1.000.

So với baseline, điểm khác biệt nằm ở ba chỗ: hiệu chỉnh soft-404 bằng một request dò duy nhất trước khi đếm endpoint; đọc được các link ẩn trong `<script>`, comment, JSON và form hidden (T1–T4); và submit form GET để lộ `/search/advanced` (T5). Đổi lại, chi phí tăng từ 96 lên 364 request và thời gian chạy từ dưới 1 giây lên khoảng 15–25 giây, chủ yếu do các payload SQLi time-based và thử lặp trên nhiều tham số. Cần lưu ý là kết quả có dao động nhỏ giữa các lần chạy: có lượt command injection trên `/tools/ping` bị trượt do output của lệnh `ping` trên Windows thay đổi theo tải máy, kéo detection xuống 14/15. Đây là giới hạn của việc kiểm chứng bằng marker trong môi trường thật, không phải lỗi logic của detector.

### 3.4. Random Forest: chính xác nhưng phạm vi hẹp

Trên tập kiểm tra 88 mẫu, Random Forest đạt:

| Accuracy | Precision | Recall | F1 | Specificity | ROC-AUC | Macro-F1 | Macro-F1 (5-fold CV) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.955 | 1.000 | 0.667 | 0.800 | 1.000 | 0.876 | 0.639 | 0.587 ± 0.067 |

Accuracy tới 0.955 nhưng recall chỉ 0.667 cần được đọc cùng phân bố lớp: 76/88 mẫu là benign, nên chỉ cần đoán benign cho phần lớn là Accuracy đã rất cao. Xét theo từng lớp, RF đạt F1 = 1.0 trên xss, lfi và ssti, 0.5 trên sqli, và 0 trên cmdi và open_redirect — hai lớp này mỗi lớp chỉ có đúng 1 mẫu trong tập kiểm tra. Với 432 mẫu tổng, trong đó cmdi và open_redirect chỉ có 3 mẫu mỗi lớp, đây là hệ quả trực tiếp của dữ liệu quá mỏng chứ chưa đủ cơ sở để kết luận mô hình yếu ở hai họ này. Trên 5-fold CV, RF đạt ROC-AUC trung bình 0.982 và không báo nhầm mẫu benign thành lỗ hổng (precision 1.000, specificity 1.000), một tính chất quan trọng khi đầu ra dùng để xếp ưu tiên xử lý.

Mười đặc trưng có ảnh hưởng lớn nhất theo mức giảm Gini trung bình:

| Đặc trưng | Importance | Đặc trưng | Importance |
|---|---:|---|---:|
| `response_similarity` | 0.1470 | `response_time_ms` | 0.0883 |
| `response_entropy` | 0.1300 | `response_length_delta` | 0.0802 |
| `response_time_ratio` | 0.0979 | `payload_length` | 0.0678 |
| `response_length` | 0.0943 | `payload_special_ratio` | 0.0599 |
| `payload_entropy` | 0.0522 | `reflection_raw` | 0.0345 |

Đáng chú ý là nhóm đặc trưng mô tả **sự thay đổi của response** chiếm ưu thế, còn các từ khoá SQL/JS trực tiếp chỉ có trọng số rất nhỏ (0.0159 và 0.0176). Điều này phù hợp với cách target được cài lỗi: nhiều payload khác nhau đều làm thay đổi nội dung hoặc cấu trúc trang phản hồi, và mô hình học được tín hiệu đó thay vì học máy móc theo từ khoá. Mặt trái là các đặc trưng thời gian phản hồi bị nhiễu bởi tải hệ thống, khiến xác suất của một số finding dao động quanh ngưỡng 0.5.

Trên scanner, Random Forest chạy 179 request và tìm được 28/28 endpoint có tham số, nhưng chỉ phát hiện 6–7 trên 15 lỗ hổng với precision 1.000. Lần xuất báo cáo riêng (`report_ml_rf.json`) ra 7 finding, còn lần chạy trong harness ra 6 finding; chênh lệch nằm ở open redirect `/go?next=`, có xác suất sát ngưỡng nên chỉ cần nhiễu nhỏ là lật quyết định. Quan trọng hơn cả là phạm vi: mô hình chỉ được huấn luyện cho sáu họ injection trên tham số GET, nên 8 lỗ hổng còn lại (stored XSS trên POST, auth bypass, missing auth, IDOR, ba CSRF, lộ thông tin) hoàn toàn nằm ngoài khả năng của nhánh này dù mô hình có chính xác đến đâu. Giới hạn này đến từ quy mô dataset và phạm vi sáu họ injection trên GET chứ không phản ánh khả năng của cách tiếp cận phân lớp nói chung.

### 3.5. Đối chiếu từng lỗ hổng

| ID | Loại lỗ hổng | CWE | Endpoint | Baseline | Adaptive | Random Forest |
|---|---|---|---|---|---|---|
| `sqli_search` | SQL injection | CWE-89 | `GET /search` | — | ✓ | ✓ |
| `xss_reflected_promo` | XSS reflected | CWE-79 | `GET /promo` | — | ✓ | ✓ |
| `xss_stored_reviews` | XSS stored | CWE-79 | `POST /reviews` | — | ✓ | — |
| `xss_reflected_greet` | XSS reflected | CWE-79 | `GET /greet` | — | ✓ | ✓ |
| `cmdi_ping` | OS command injection | CWE-78 | `GET /tools/ping` | — | ✓ | ✓ |
| `lfi_download` | Path traversal | CWE-22 | `GET /download` | — | ✓ | ✓ |
| `open_redirect_go` | Open redirect | CWE-601 | `GET /go` | — | ✓ | ✓* |
| `ssti_greet` | SSTI | CWE-1336 | `GET /greet` | — | ✓ | ✓ |
| `auth_bypass_login` | Authentication bypass | CWE-287 | `POST /login` | — | ✓ | — |
| `missing_auth_admin` | Missing authorization | CWE-862 | `GET /admin/reports` | — | ✓ | — |
| `info_disclosure_internal` | Information exposure | CWE-200 | `GET /internal/health` | ✓ | ✓ | — |
| `idor_order` | IDOR | CWE-639 | `GET /order/{id}` | — | ✓ | — |
| `csrf_cart_add` | CSRF | CWE-352 | `POST /cart/add` | — | ✓ | — |
| `csrf_reviews` | CSRF | CWE-352 | `POST /reviews` | — | ✓ | — |
| `csrf_account_settings` | CSRF | CWE-352 | `POST /account/settings` | — | ✓ | — |

\* Open redirect chỉ ổn định khi payload `http://example.org/x` nằm trong bộ fuzz; hai biến thể còn lại cho xác suất dưới 0.5.

Baseline chỉ khớp đúng **1/15** mục (`info_disclosure_internal` tại `GET /internal/health`). Năm finding còn lại của baseline đều nằm trên path không tồn tại do soft-404: bốn cảnh báo thiếu authorization trên `/admin`, `/admin/index`, `/admin/login`, `/administrator` và một cảnh báo information exposure trên `/internal` — không trùng `missing_auth_admin` (`GET /admin/reports`) nên không được tính là phát hiện đúng.

Bảng này tóm gọn ý nghĩa của ba phương pháp: baseline bị chặn ngay ở khám phá; adaptive phủ được cả hai nhóm lỗi nhờ kết hợp crawler và detector luật; Random Forest có ưu điểm cho xác suất và điểm rủi ro cụ thể cho từng finding, nhưng chỉ thay thế được một phần nhỏ trong số các detector luật.

### 3.6. Nhận xét ưu điểm của Adaptive Scanning

Đặt kết quả của ba phương pháp cạnh nhau, có thể thấy Adaptive Scanning là phương pháp cân bằng nhất trên target này: nó không chỉ vượt baseline ở khâu khám phá mà còn phủ được nhóm lỗ hổng mà Random Forest bỏ trống, đổi lại bằng chi phí request cao hơn và sự phụ thuộc vào bộ luật thủ công.

**So với quét truyền thống.** Ưu điểm lớn nhất nằm ở việc dùng response làm căn cứ cho request tiếp theo thay vì duyệt một danh sách đoán trước:

- Hiệu chỉnh soft-404 trước khi đếm endpoint loại được 90 "endpoint" giả của baseline, đưa precision từ 0.167 lên 0.938 và coverage từ 16/28 lên 28/28.
- Đọc được các nguồn liên kết ẩn trong `<script>`, comment HTML, hidden field, JSON và form GET (T1–T5), nên tới được những endpoint mà wordlist không bao giờ chạm tới như `/admin/reports`, `/internal/health`, `/search/advanced` hay `/account/settings`.
- Không phụ thuộc vào danh sách đường dẫn cố định: chỉ cần một seed `/`, phần còn lại do response dẫn đường, nên khi ứng dụng thêm màn hình mới scanner vẫn bám theo được mà không phải sửa wordlist.
- Cùng dùng một bộ detector luật với baseline, nên chênh lệch 1/15 so với 15/15 quy được trọn vẹn cho pha khám phá — điều này giúp tách bạch hai yếu tố "tìm thấy chỗ" và "kiểm chứng đúng".
- Có kiểm soát chi phí rõ ràng: giới hạn request toàn cục, tỉ lệ phân bổ 60/40 giữa khám phá và kiểm chứng, hàng đợi ưu tiên theo độ sâu và từ khoá nhạy cảm; nhờ vậy chỉ với 200 request adaptive đã đạt 9/15 lỗ hổng, trong khi baseline dù có thêm request cũng dừng ở 1/15.

**So với Random Forest.** Adaptive có recall và F1 cao hơn hẳn (1.000 so với 0.400; 0.968 so với 0.571), đổi lại precision thấp hơn một chút (0.938 so với 1.000) do báo thêm một endpoint hợp lệ ngoài ground truth. Ba lợi thế mang tính bản chất hơn:

- Không cần dữ liệu huấn luyện: mỗi kết luận dựa trên bằng chứng quan sát được (chữ ký lỗi, marker, phản chiếu nguyên văn, chênh lệch nội dung), nên không bị giới hạn bởi 432 mẫu và không có nguy cơ học thuộc tập kiểm tra.
- Phủ cả nhóm lỗ hổng ngoài injection: stored XSS qua POST, auth bypass, thiếu authorization, IDOR, ba lỗi CSRF và lộ thông tin — những mục mà mô hình phân lớp chưa được huấn luyện để nhận diện.
- Mỗi finding có chuỗi bằng chứng cụ thể kèm request/response trích dẫn, thuận tiện cho việc kiểm chứng thủ công và giải trình trong báo cáo.

**Đánh đổi và giới hạn.** Adaptive tốn request gấp khoảng bốn lần baseline (364 so với 96) và gấp đôi Random Forest (179), chủ yếu do các payload time-based và việc thử lặp trên nhiều tham số. Phương pháp cũng phụ thuộc vào bộ luật do người viết: muốn bắt thêm họ lỗ hổng mới phải bổ sung detector và payload, không tự động tổng quát hoá như mô hình học. Ngoài ra, crawler hiện chỉ đọc HTML tĩnh nên bỏ sót endpoint sinh ra bằng JavaScript phía client, và kết quả còn dao động nhỏ giữa các lần chạy do marker command injection phụ thuộc môi trường.

Tóm lại, Adaptive Scanning là trục chính của hệ thống vì nó vừa khám phá đúng, vừa kiểm chứng được nhiều nhóm lỗ hổng; Random Forest phù hợp hơn ở vai trò bổ sung xác suất và xếp hạng mềm cho các finding injection, còn baseline giữ vai trò đối chứng để cho thấy giới hạn của cách quét không đọc response.

### 3.7. Chấm điểm rủi ro trên báo cáo adaptive

Trong quá trình demo phát hiện một thiếu sót: finding của adaptive trước đây không có `risk_level`, nên cột mức trên báo cáo HTML bị trống. Nguyên nhân là confidence của detector luật là chuỗi chứ không phải số, còn `assign_risk()` trước đó chỉ gọi `float(confidence)`. Sau khi thêm `to_score()` và mở rộng bảng trọng số CWE cho các lỗi kiểm soát truy cập, `main.py` gọi chấm điểm cho chế độ adaptive (baseline vẫn giữ nguyên điểm mặc định để phản ánh đúng hành vi đối chứng). Kết quả là bảng adaptive xếp được theo mức ưu tiên: OS command injection 1.00, SSTI và SQLi 0.90, auth bypass 0.79, path traversal 0.69, trong khi nhóm CSRF và information exposure nằm ở dải 0.00–0.32.

---

## 4. Kết luận

Ba phương pháp được cài đặt và đo trên cùng một target, với cùng giới hạn request và cùng chuẩn đối chiếu, cho thấy sự phụ thuộc rõ rệt giữa khám phá và phát hiện. Quét truyền thống không vượt qua được bẫy soft-404, nên dù detector vẫn chạy bình thường, 5 trong 6 finding vẫn là dương tính giả. Quét thích ứng đọc response để quyết định request tiếp theo, hiệu chỉnh được 404 giả và đi tới các endpoint ẩn, từ đó bắt đủ 15/15 lỗ hổng với F1 0.968; cái giá là số request tăng khoảng gấp bốn lần và có dao động nhỏ giữa các lần chạy. Random Forest đạt precision 1.000 và cung cấp xác suất cùng điểm rủi ro cho từng finding, nhưng với dataset 432 mẫu và chỉ sáu họ injection trên GET thì recall chỉ dừng ở 0.40 trên scanner — chủ yếu do dữ liệu và phạm vi bài toán còn nhỏ.

Về mặt kỹ thuật, đồ án đã dựng được một pipeline hoàn chỉnh từ target có ground truth, ba chế độ quét, thu thập dữ liệu và huấn luyện mô hình thuần Python, đến harness đo lường, biểu đồ SVG và báo cáo HTML/JSON. Bộ test `tests/test_adaptive_flow.py` gồm 30 kiểm tra (28 offline và 2 chạy live khi đặt `TARGET_URL`) đều pass.

Một số hạn chế cần được nhìn nhận thẳng: dataset ML quá mỏng ở các lớp hiếm; nhánh ML chưa xử lý POST và các lỗi kiểm soát truy cập; chưa có cơ chế vượt WAF hay quét ứng dụng render JavaScript phía client; thời gian phản hồi đưa vào đặc trưng dễ bị nhiễu trên máy chạy thật. Hướng mở rộng tự nhiên là tăng số mẫu cho các lớp injection hiếm, đưa thêm nhãn cho nhóm access control vào mô hình, và tách riêng kiểm chứng time-based khỏi pipeline chính để giảm thời gian quét.

---

## Tài liệu tham khảo

[1] N. Kameshwari, M. Manasa, and A. S. Lishma, "Automated Vulnerability Detection and Classification using Adaptive Machine Learning," *International Journal of Scientific Research in Engineering and Management (IJSREM)*, vol. 10, no. 5, May 2026, doi: 10.55041/IJSREM62733.

[2] A. Doupé, M. Cova, and G. Vigna, "Why Johnny Can't Pentest: An Analysis of Black-box Web Vulnerability Scanners," in *Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2010)*, LNCS 6201, Springer, 2010, pp. 111–131, doi: 10.1007/978-3-642-14215-4_7.

[3] A. Doupé, L. Cavedon, C. Kruegel, and G. Vigna, "Enemy of the State: A State-Aware Black-Box Web Vulnerability Scanner," in *Proc. 21st USENIX Security Symposium (USENIX Security '12)*, 2012, pp. 523–538.

[4] B. Eriksson, G. Pellegrino, and A. Sabelfeld, "Black Widow: Blackbox Data-driven Web Scanning," in *Proc. 42nd IEEE Symposium on Security and Privacy (SP 2021)*, 2021, pp. 1125–1142, doi: 10.1109/SP40001.2021.00022.

[5] B. Eriksson, A. Stjerna, R. De Masellis, P. Rümmer, and A. Sabelfeld, "Black Ostrich: Web Application Scanning with String Solvers," in *Proc. 2023 ACM SIGSAC Conference on Computer and Communications Security (CCS '23)*, 2023, pp. 549–563, doi: 10.1145/3576915.3616582.

[6] O. van Rooij, M. A. Charalambous, D. Kaizer, M. Papaevripides, and E. Athanasopoulos, "webFuzz: Grey-Box Fuzzing for Web Applications," in *Computer Security – ESORICS 2021*, LNCS, Springer, 2021, pp. 152–172, doi: 10.1007/978-3-030-88418-5_8.

[7] Z. Lin, Y. Zhang, J. Dai, et al., "Effective Directed Fuzzing with Hierarchical Scheduling for Web Vulnerability Detection," in *Proc. 34th USENIX Security Symposium (USENIX Security '25)*, 2025.

[8] I. Medeiros, N. Neves, and M. Correia, "Detecting and Removing Web Application Vulnerabilities with Static Analysis and Data Mining," *IEEE Transactions on Reliability*, vol. 65, no. 1, pp. 54–69, Mar. 2016, doi: 10.1109/TR.2015.2457411.

[9] B. Zhang, J. Li, J. Ren, and G. Huang, "Efficiency and Effectiveness of Web Application Vulnerability Detection Approaches: A Review," *ACM Computing Surveys*, vol. 54, no. 9, Art. 190, 2022, doi: 10.1145/3474553.

[10] W. Melicher, C. Fung, L. Bauer, and L. Jia, "Towards a Lightweight, Hybrid Approach for Detecting DOM XSS Vulnerabilities with Machine Learning," in *Proc. Web Conference 2021 (WWW '21)*, ACM, 2021, pp. 2684–2695, doi: 10.1145/3442381.3450062.

---

## Phụ lục A. Cấu trúc mã nguồn

```
D:/Đồ Án 2/
  IJSREM62733.pdf                 bài báo tham khảo
  target/
    app.py                        MiniShop v2.0 (Flask + SQLite)
    ground_truth.json             28 endpoint, 15 lỗ hổng, bẫy T1–T6
    files/                        nội dung cho thử path traversal
  adaptive-web-scanner/
    main.py                       điểm khởi chạy của scanner
    config/                       settings.py, wordlist.txt (90 mục), payloads/{sqli,xss,common}.json
    core/                         http_client, crawler, analyzer, adaptive_engine, scanner, ml_scanner
    detectors/                    base, sqli, xss, common, access_control, ml_detector
    ml/                           features (20), dataset (432 mẫu), classifiers, train, risk
    reporting/                    report_generator.py
    tests/                        test_adaptive_flow.py (30 test)
  harness/                        compare.py, plots.py
  results/                        report_*.html/json, harness_report.html, harness_results.csv, biểu đồ SVG
  docs/                           thiet_ke_he_thong.md, diagrams/, img/
  scanner/                        mã nguồn phiên bản đầu, giữ lại để đối chiếu, không tham gia thực nghiệm
```

Target chỉ bind `127.0.0.1`; `/tools/ping` thực thi lệnh shell thật và `/download` đọc được file ngoài thư mục tĩnh, nên không được chạy trên máy công cộng hay bind ra ngoài.
