# Runtime điều tra và đánh giá

Thư mục này chứa runtime được CLI/Streamlit gọi và bộ công cụ đánh giá P0 hiện
hành. Người muốn chạy ứng dụng nên bắt đầu từ [README gốc](../README.md) và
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

## Bộ đánh giá P0

`evaluation/` chứa protocol và công cụ đánh giá riêng, không cần chạy để dùng
SOC Investigation. P0 hiện hành dùng `run_p0_models.py` để so sánh cùng context
scenario-blind với/không có Knowledge Base; kết quả và packet review nằm trong
một gói tại `evaluation/evaluation_results/final/`.

- [Protocol đánh giá](evaluation/evaluation_protocol.md)
- [README công cụ và artifact hiện hành](evaluation/README.md)
- [Báo cáo đánh giá P0](evaluation/evaluation_results/final/report.md)

Scorer tương quan offline chỉ dùng nhãn sau khi model input đã được tạo; không
đưa Ground Truth vào runtime. Báo cáo P0 hiện hành tách rõ kiểm tra cấu trúc
khỏi semantic review của con người.

Chế độ preview của `run_p0_models.py` không gọi API; chế độ `--live` có thể tính
phí và cần phê duyệt riêng. Validator chạy sau khi output đã được lưu, không
đưa phản hồi validator vào model.

## Artifact đã lưu

`system_runs/` giữ snapshot context, kết quả và review. Artifact của những
phiên cũ có thể chỉ đọc vì manifest gắn với phiên bản implementation khác. Xem
[trạng thái và ý nghĩa các phiên](../system_runs/README.md).
