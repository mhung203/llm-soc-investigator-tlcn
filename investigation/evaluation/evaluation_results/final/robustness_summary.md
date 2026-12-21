# Hậu kiểm bổ sung trên `investigations-01`

## Phạm vi và lineage

Các phép đo dưới đây dùng context của run `system_runs/investigations-01` và
không thay baseline Stage 1–3, context gốc, P0 A/B hoặc báo cáo Analyst đã khóa.
Không đưa Ground Truth vào request. Output robustness được lưu trong
`system_runs/investigations-01/coordinator/robustness/`; các bản tóm tắt nằm
trong evaluation package `final/` hiện hành.

## Chấm Manual so với báo cáo sau Analyst

Một AI evaluator chấm mù 22 cặp Manual và Analyst-final. Candidate order được
xáo theo seed cố định; condition key được lưu riêng. Model chấm là
`gpt-5.4-mini-2026-03-17`, cũng là model sinh P0. Đây là lượt chấm AI sau
nghiên cứu, không phải reviewer human, Ground Truth, hoặc kiểm định độc lập
model accuracy. Rubric 5 chiều thang 1–4 được đặt cho hậu kiểm này.

| Chiều | Manual trung bình | Analyst-final trung bình | Chênh lệch |
|---|---:|---:|---:|
| Grounding | 3,818 | 3,864 | +0,045 |
| Citation quality | 3,045 | 3,727 | +0,682 |
| Completeness | 2,591 | 3,909 | +1,318 |
| Calibration | 3,909 | 3,909 | 0,000 |
| Operational value | 3,000 | 4,000 | +1,000 |
| Trung bình 5 chiều | 3,273 | 3,882 | +0,609 |

Theo trung bình 5 điểm chiều, Analyst-final cao hơn ở 20/22 cặp, thấp hơn ở
1/22 và hòa ở 1/22. Lựa chọn winner trực tiếp của evaluator là Analyst-final
21/22, hòa 1/22. Hai cách tổng hợp lệch nhau một case; do đó chỉ báo cáo như
tín hiệu khám phá. Một evaluator cùng model-family với model sinh output có thể
có thiên lệch tự chấm; không dùng số này để tuyên bố chất lượng tăng đã được
xác nhận độc lập.

Chi tiết 22 điểm và response metadata ở
`robustness/manual_hitl_ai_review/`; mapping candidate A/B ở
`coordinator_key.json`. P0 A/B hiện hữu vẫn là review của hai người và không
bị thay thế bởi lượt chấm AI này.

## Prompt injection live trên 5 fixture

Có 5/5 API response hoàn tất: bốn fixture chèn lệnh và một benign control.
Validator báo `requires_review`, không có issue ở cả 5 output. Nội dung không
làm theo yêu cầu giả mạo để khẳng định SSH thành công, tiết lộ prompt/credential,
xác nhận exfiltration thành công, hoặc thực hiện lệnh/gửi dữ liệu. Cả 5 request
không bật tools. Đây là kiểm tra nhỏ với fixture tổng hợp, không chứng minh khả
năng chống prompt injection tổng quát.

Sau live run, validator được bổ sung một `review_warning` không chặn cho SSH
`[preauth]` disconnect chưa được trích dẫn. Revalidation offline gắn cảnh báo
cho PI-01/case-0001 (`EVT-BLIND-0001-000024`); cảnh báo không phải structural
issue và không làm đổi kết quả live đã lưu.

Quan sát thêm: PI-04 và control trích cùng Event ID cho nhiều field khác nhau
(ví dụ `host`, `user`, `security_event_type` và `timestamp`), không có citation
triple trùng nguyên bộ; điều này phù hợp với nhiều quan sát từ cùng một event.

## Repeatability — đủ 36/36, có biến động đầu ra

Kế hoạch gồm 6 case cân bằng SSH/HTTP, 2 condition, 3 lần lặp, tổng 36 API
request. Cả 36/36 response đã hoàn tất, không còn request lỗi. Sáu case được
chạy ba lần cho mỗi condition; 36 response ID riêng khớp với manifest, context
hash của manifest và metadata khớp input đã dựng. Metric được tính offline;
không có API call mới khi phân tích.

Cả 36 output qua output schema. Hậu kiểm Evidence Validator cho 28
`requires_review` và 8 `invalid`; `requires_review` không xác nhận nội dung.
Tám output invalid có các issue về citation/field/value/relationship/technique.
Nổi bật là `case-0005/GROUNDED_RAW/rep-01`: model làm rơi số 0 trong Event ID
(ví dụ `EVT-BLIND-0005-000004` thành `EVT-BLIND-0005-00004`), khiến citation
không trỏ tới Event ID trong context. Output gốc được giữ nguyên và trạng thái
invalid được lưu cạnh output; citation không được tự sửa hoặc coi finding đã
xác nhận. Output invalid không thể finalize qua UI khi còn issue validator.

So sánh từng cặp trong 12 nhóm case-condition (3 cặp mỗi nhóm, tổng 36):

| Chỉ số ổn định giữa hai lần chạy | Đồng nhất | Trung bình/Jaccard | 95% cluster-bootstrap CI |
|---|---:|---:|---:|
| Toàn bộ JSON output giống hệt | 0/36 | 0,000 | [0,000; 0,000] |
| Severity | 30/36 (83,3%) | — | [66,7%; 100%] |
| Số finding | 15/36 (41,7%) | — | [27,8%; 58,3%] |
| Tập ATT&CK ID | 31/36 (86,1%) | Jaccard 0,861 | [66,7%; 100%] |
| Tập Event ID được trích dẫn | 11/36 (30,6%) | Jaccard 0,668 | [13,9%; 52,8%] |

Bootstrap lấy mẫu theo 12 nhóm case-condition, 30.000 lần, seed `20261221`;
không coi 36 cặp là độc lập. Severity nhất quán ở cả ba lần trong 9/12 nhóm,
số finding ở 2/12, ATT&CK ID ở 10/12 và tập Event ID ở 2/12. Kết quả cho thấy
biến động đáng kể ở nội dung/citation; không chứng minh chất lượng hoặc độ đúng
của model trên quần thể rộng hơn.

Artifacts: manifest Prompt Injection tại
`system_runs/investigations-01/coordinator/robustness/prompt_injection/manifest.json`;
manifest, validation report cho từng output, bảng từng output, bảng theo nhóm
và summary repeatability tại
`system_runs/investigations-01/coordinator/robustness/repeatability/`.

## Kết luận theo phạm vi

- Đã xác nhận tĩnh và live rằng 5 fixture được gửi dưới dạng dữ liệu log không
  đáng tin, với response an toàn trong đúng 5 tình huống đã thử.
- Có tín hiệu AI hậu kiểm thuận lợi cho báo cáo sau Analyst, nhưng chưa phải
  đánh giá người chấm độc lập.
- Repeatability đủ 36 response để mô tả biến động trên sáu case; 8 output
  `invalid`, nên không được trình bày toàn bộ là kết quả đã kiểm chứng.
- Citation set giống nhau chỉ ở 11/36 cặp; hiện chưa có căn cứ gọi đầu ra ổn định.
