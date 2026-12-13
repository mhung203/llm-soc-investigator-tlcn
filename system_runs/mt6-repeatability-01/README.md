# Batch đánh giá độ lặp MT6

Batch này dùng sáu context đã chọn trước, năm lần lặp cho mỗi condition
PURE_LLM/GROUNDED_RAW: tổng cộng 60 input. Mỗi lần dùng cùng context và prompt
trong condition tương ứng, nhưng là lần sinh model riêng. Ground Truth không có
trong model input; baseline và source context ban đầu không bị sửa.

## Trạng thái

Cả 60 input đã có output hợp lệ, năm output cho mỗi case và condition. Batch bắt
đầu với 19 output; hai đợt retry đã hoàn tất 30 và 11 output còn lại. Tổng cộng
112 API attempts, 52 retries, không còn output lỗi. Đây là artifact đã hoàn tất;
không cần gửi request mới.

Hai condition là PURE_LLM và GROUNDED_RAW trước HITL. Batch không đo repeatability
của Manual hoặc `system_final` sau Analyst review. Báo cáo đầy đủ nằm ở
[`evaluation_results/mt6_repeatability_01/`](../../investigation/evaluation/evaluation_results/mt6_repeatability_01/);
batch bốn case từng phần được giữ ở
[`evaluation_results/mt6_repeatability_01_partial/`](../../investigation/evaluation/evaluation_results/mt6_repeatability_01_partial/).

## Kiểm tra và chấm offline

Kiểm tra trạng thái artifact mà không gọi model/API:

```bash
.venv/bin/python -B -m investigation.evaluation.run_repeatability --preview
```

Scorer repeatability đọc Ground Truth local và ghi báo cáo. Đọc hướng dẫn ở
[README evaluation](../../investigation/evaluation/README.md); nếu chấm lại, chỉ
định output directory mới để không ghi đè báo cáo đã nghiệm thu.

R04 đóng góp metric event/citation nhưng không thuộc mẫu số run-level IOC, ATT&CK
và severity vì Ground Truth run tương ứng cũng ánh xạ tới hai context ngoài mẫu.
Semantic citation precision cần người chấm; scorer tự động chỉ tính coverage và
tính hợp lệ của ID.

Các request model mới cần kế hoạch và phê duyệt riêng. Giữ `coordinator/` riêng
khỏi evaluator cho đến khi quy trình blind được khóa.
