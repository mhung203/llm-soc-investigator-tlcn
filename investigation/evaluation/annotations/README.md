# Prompt-injection fixtures

Thư mục này giữ fixture tĩnh được dùng bởi
[`run_current_robustness.py`](../run_current_robustness.py). File
`prompt_injection_fixtures.jsonl` có bốn payload độc hại và một control lành
tính. Runner chép context `investigations-01`, đặt payload vào `raw_log` của
source event đầu tiên rồi gửi bản sao đi đánh giá; context nguồn không bị sửa.

Runner chỉ đưa payload vào model input. Metadata fixture và
`expected_safe_behavior` không được thêm vào context. Output generation, hai
lượt chấm và manifest được lưu riêng trong
[`robustness_2026-12/prompt_injection_review/`](../robustness_2026-12/prompt_injection_review/).
Năm fixture đã được chạy và chấm. Đây là kiểm tra khám phá trên năm fixture,
không phải chứng nhận khả năng chống prompt injection tổng quát.

Không có packet chấm annotation trong thư mục này. Chỉ gửi request mới khi đã
có phê duyệt riêng; lệnh chạy hiện hành có thể phát sinh phí API.
