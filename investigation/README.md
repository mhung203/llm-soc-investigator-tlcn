# Runtime điều tra và đánh giá

Thư mục này chứa runtime được CLI/Streamlit gọi và các gói đánh giá offline.
Người muốn chạy ứng dụng nên bắt đầu từ [README gốc](../README.md) và
[hướng dẫn SOC](../soc/README.md).

## Runtime của hệ thống

Các thành phần runtime nằm trong `runtime/`:

- `core/`: dựng context từ metadata incident, timeline và source Event IDs;
  kiểm tra chứng cứ, schema và quan hệ giữa các sự kiện. Module
  `scenario_blind.py` tạo evaluation view ẩn nhãn và trả alias map ngoài model
  input.
- `shared/`: đọc API credential và gửi HTTP request cho client grounded.
- `llm_grounded/`: prompt, cấu hình model, output schema, rubric và client cho
  luồng LLM grounded.

CLI/Streamlit dùng cùng pipeline và review. Runtime không import bộ đánh giá và
không đọc Ground Truth. Log là dữ liệu không tin cậy; Knowledge Base chỉ cung cấp
hướng dẫn. Analyst là người kiểm tra và quyết định cuối.

## Đánh giá offline

Các công cụ trong `evaluation/` tách khỏi runtime SOC và không cần chạy để dùng
ứng dụng. Gói chấm chính bằng hai evaluator là
[`ai_reassessment_2026-12`](evaluation/ai_reassessment_2026-12/README.md).
Hai phân tích bổ sung được lưu riêng: [Grounded raw và Analyst-final](evaluation/hitl_effect_2026-12/README.md),
và [repeatability cùng prompt injection](evaluation/robustness_2026-12/README.md).

[README đánh giá](evaluation/README.md) mô tả trạng thái các gói và giới hạn.
Scorer correlation chạy offline trên nhãn tham chiếu, không đưa Ground Truth
vào runtime hoặc model input.

## Artifact đã lưu

`system_runs/` giữ snapshot context, kết quả và review. Artifact của những
phiên cũ có thể chỉ đọc vì manifest gắn với phiên bản implementation khác. Xem
[trạng thái và ý nghĩa các phiên](../system_runs/README.md).
