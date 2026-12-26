# Đánh giá hiện hành bằng hai model

Đây là gói đánh giá duy nhất được giữ lại. Hai evaluator chạy độc lập trên cùng
input, rubric; không nhận score của nhau và không dùng score cũ làm input.

- Model A: OpenAI `gpt-6-luna`
- Model B: DeepSeek `deepseek-flash` (served as DeepSeek-V4.1-Flash-1214)

## Phạm vi

| Nhóm | Item |
|---|---:|
| Rà soát nhãn event | 903 |
| HTTP data exfiltration | 10 |
| Chất lượng output LLM | 44 |
| Chất lượng cặp báo cáo | 22 |

Mỗi model có 979 score hoàn tất, đã qua kiểm tra schema. Tóm tắt nằm trong
`coordinator/assessment_summary.md`; chỉ số đồng thuận trong
`coordinator/agreement_summary.json`; các score bất đồng trong
`coordinator/disagreements.csv`. Retry lỗi không được đưa vào bảng score cuối.

## Cấu trúc và truy vết

- `inputs/`: packet giống nhau cho hai model.
- `model_a/` và `model_b/`: request, raw response, score cuối và manifest riêng.
- `coordinator_key.json`: ánh xạ item về nguồn; không đưa file này vào prompt.
- `coordinator/`: báo cáo tổng hợp và bất đồng sau khi chấm.

Manifest lưu model/provider, input hash, response ID, usage, chi phí và lịch sử
attempt để debug. Score cuối chỉ có một file hợp lệ cho mỗi item trong từng
model.

## Giới hạn

Hai evaluator là model AI, không phải reviewer con người. Đồng thuận không chứng
minh correctness và chưa có human adjudication. Tập không có benign run nên
không tính được false-positive rate. SOC Analyst vẫn là người ra quyết định cuối.
