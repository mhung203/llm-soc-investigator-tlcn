# Đánh giá hiện hành

Đánh giá hiện hành dùng một baseline tương quan tại
`data_processing/normalized/incident_correlation_baseline_v2/` và một run tại
`system_runs/investigations-01/`. Baseline có 903 sự kiện từ 20 source run và 22
incident groups. 22 context scenario-blind được dùng cho 44 request P0; cả 44
response đều qua output schema. `PURE_LLM/case-0003` lỗi schema ở lần đầu rồi
được gọi lại một lần theo duyệt của người dùng; tổng cộng 45 lượt gọi API, không
có retry tự động. Có 22 cặp hoàn chỉnh. Packet A/B mới có 44 item mỗi người,
đã chấm và hash-lock. Analyst đã chốt 114 dòng bất đồng sau khi khóa phiếu;
condition key được mở sau đó. Điểm cũ không được dùng lại. Phép đo thời gian
Manual và LLM + Analyst có 22 cặp riêng trong
`system_runs/investigations-01/coordinator/timing_summary.md`; kết quả thời gian
không thay thế đánh giá chất lượng P0. AI review phụ trợ đã chạy trên 22 cặp
Manual/Analyst-final, nhưng không phải human review độc lập.

## Artifact hiện hành

- [`evaluation_protocol.md`](evaluation_protocol.md): protocol P0 cho lần đánh giá
  duy nhất trên baseline hiện hành.
- [`evaluation_results/final/report.md`](evaluation_results/final/report.md):
  báo cáo hiện hành, gồm hậu kiểm cấu trúc và trạng thái hai packet review.
- [`evaluation_results/final/`](evaluation_results/final/): gói artifact duy
  nhất gồm 22 input mù, alias map điều phối, 44 output model qua schema, manifest
  và summary có lịch sử một request được gọi lại sau lỗi ban đầu.
- [`evaluation_results/final/human_review/README.md`](evaluation_results/final/human_review/README.md):
  hướng dẫn hai packet reviewer A/B; mỗi packet có 44 output qua schema.
- [`correlation_scorer.py`](correlation_scorer.py): scorer offline cho evidence
  inclusion; không gọi API và không đưa event labels vào model input.
- [`../../data_processing/normalized/incident_correlation_evaluation/correlation_metrics.json`](../../data_processing/normalized/incident_correlation_evaluation/correlation_metrics.json):
  kết quả correlation mới trên baseline hiện hành.
- Robustness bổ sung cho `investigations-01` nằm tại
  [`system_runs/investigations-01/coordinator/robustness/`](../../system_runs/investigations-01/coordinator/robustness/):
  36 output lặp (6 case × 2 condition × 3 lần) và 5 fixture prompt injection
  đã hoàn tất. Phân tích lặp offline nằm trong `repeatability/analysis_summary.json`.
- [`evaluation_results/final/robustness/manual_hitl_ai_review/`](evaluation_results/final/robustness/manual_hitl_ai_review/):
  22 lượt chấm bổ sung bằng model cho Manual và Analyst-final. Manifest ghi
  `evaluator_type=AI` và `human_review=false`; đây không phải lượt chấm human hay
  nhãn Ground Truth.

Các artifact P0 cũ đã được loại khỏi gói chuẩn; chỉ batch mới gắn với context
`investigations-01` được dùng. Reviewer A/B đã chấm xong và Analyst đã chốt
adjudication. Rubric citation/omission đã được vận hành hóa hậu nghiệm
trong lượt review trước. Phép đo timing đã hoàn thành riêng; đánh giá chất lượng
Manual và HITL chưa hoàn tất.

## Script Python và trạng thái sử dụng

Các script dưới đây là công cụ đánh giá độc lập; Streamlit và pipeline SOC không
tự gọi chúng. P0 và các robustness batch nêu ở trên đã có output lưu sẵn. Không
chạy lại lệnh có `--live` chỉ để xem kết quả; các request mới có thể tính phí.

### Công cụ gắn với artifact hiện hành

| File | Vai trò và trạng thái | Ghi chú khi chạy |
|---|---|---|
| [`prepare_p0_contexts.py`](prepare_p0_contexts.py) | Tạo 22 context scenario-blind từ `investigations-01`; input P0 đã được tạo. | Offline, không đọc nhãn/GT, không gọi API. Không dựng lại gói `final/` đã khóa. |
| [`run_p0_models.py`](run_p0_models.py) | Tạo preview và chạy hai condition PURE_LLM/GROUNDED_RAW; 44/44 output hiện đã có. | Chỉ `--live` mới gọi API. P0 đã chạy; không gửi lại request nếu chỉ cần đọc kết quả. |
| [`prepare_p0_review_packets.py`](prepare_p0_review_packets.py) | Tạo packet review A/B từ output P0; packet hiện tại đã chấm và khóa. | Offline nhưng ghi vào `evaluation_results/final/human_review/`; không chạy lại trên packet đã khóa. |
| [`correlation_scorer.py`](correlation_scorer.py) | Scorer offline cho event inclusion của baseline correlation hiện hành. | Đọc nhãn tham chiếu sau khi context/model input đã được tạo; output mặc định là `correlation_metrics.json`. Không gọi API. |
| [`run_current_robustness.py`](run_current_robustness.py) | Runner robustness gắn với `investigations-01`: repeatability và prompt-injection fixtures; output hiện có 36 + 5 response. | Cần `--live` để gọi API. Đã chạy; không chạy lại nếu chỉ cần xem artifact. |
| [`analyze_repeatability.py`](analyze_repeatability.py) | Hậu kiểm offline 36 response repeatability hiện hành; output `analysis_summary.json` đã có. | Không gọi API. `--write` ghi validation/metadata và summary vào robustness run. |
| [`run_manual_hitl_ai_review.py`](run_manual_hitl_ai_review.py) | Review bổ sung bằng AI cho 22 cặp Manual/Analyst-final; 22/22 output đã lưu. | Chỉ `--live` gọi API. Manifest xác nhận đây không phải human review. Output đã tồn tại và runner từ chối thư mục đích không rỗng. |
| `__init__.py` | Package marker của `investigation.evaluation`; không chạy đánh giá. |

Luồng P0 là `prepare_p0_contexts.py` → `run_p0_models.py` →
`prepare_p0_review_packets.py`. `run_current_robustness.py` dùng lại
`build_condition_context()` từ `run_p0_models.py`; `analyze_repeatability.py`
đọc output robustness đã lưu. Các lệnh `--live` trong runner phụ trợ có thể gửi
request tính phí; kết quả hiện hành đã có trong các đường dẫn ở trên.

## Quy tắc đánh giá

- Run-level reference file (`dataset/ground_truth.csv`, tên legacy) và event
  labels chỉ dùng ở scorer offline sau khi model output đã được tạo. Không đưa
  nhãn vào prompt, context hay Knowledge Base.
- Không gọi run-level reference fields chưa được rà soát độc lập là external
  ground truth. Event labels hiện đã được người thứ hai rà soát và Hùng adjudicate.
- 903 event labels đã được người chấm độc lập rà soát, Hùng phân xử 16 bất đồng;
  metrics đo mức khớp với nhãn tham chiếu nội bộ đã adjudicate, không phải
  accuracy theo external ground truth.
- Bộ nhãn sau rà soát không còn `uncertain`. Danh sách Event ID của 188 nhãn
  `uncertain` lịch sử không còn để tính sensitivity riêng; chưa có benign run để
  đo incident-level false-positive rate.
- Bộ dữ liệu không có benign source run. Không báo incident-level false-positive
  rate từ các sự kiện noise nằm trong attack run.
- Packet A/B có 44 item mỗi người và đã được chấm; Analyst đã chốt 114 dòng bất
  đồng. Reviewer có thể đã thấy một phần thống kê condition trước
  đó; không mô tả lượt review là hoàn toàn mù. Thang rating output-level chưa
  được định nghĩa trước trong protocol. Timing Manual và LLM + Analyst đã có 22
  cặp; đánh giá chất lượng Manual và HITL chưa hoàn thành. Validator cấu trúc
  không thay thế các đánh giá đó.
- Mọi request LLM có thể tính phí phải được duyệt riêng trước khi gửi.
