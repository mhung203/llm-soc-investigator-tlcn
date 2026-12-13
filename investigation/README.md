# Runtime điều tra và đánh giá

Thư mục này chứa runtime được CLI/Streamlit gọi và bộ công cụ đánh giá nghiên cứu
MT6. Người muốn chạy ứng dụng nên bắt đầu từ [README gốc](../README.md) và
[hướng dẫn SOC](../soc/README.md).

## Runtime của hệ thống

Các thành phần runtime nằm trong `runtime/`:

- `core/`: dựng context từ metadata incident, timeline và source Event IDs;
  kiểm tra chứng cứ, schema và quan hệ giữa các sự kiện.
- `shared/`: đọc API credential và gửi HTTP request cho client grounded.
- `llm_grounded/`: prompt, cấu hình model, output schema, rubric và client cho
  luồng LLM grounded.

CLI/Streamlit dùng cùng pipeline và review. Runtime không import bộ đánh giá và
không đọc Ground Truth. Log là dữ liệu không tin cậy; Knowledge Base chỉ cung cấp
hướng dẫn. Analyst là người kiểm tra và quyết định cuối.

## Bộ đánh giá MT6

`evaluation/` chứa protocol, case mapping, scorer, phiếu annotation, artifact
đã lưu và baseline LLM thuần. Đây là công cụ nghiên cứu độc lập, không cần chạy
để dùng SOC Investigation.

- [Protocol đánh giá](evaluation/evaluation_protocol.md)
- [README công cụ và artifact MT6](evaluation/README.md)
- [Báo cáo MT6 cuối](evaluation/evaluation_results/mt6_offline_final/report.md)
- [Báo cáo kỹ thuật MT6](evaluation/evaluation_results/mt6_offline_final/technical_report_mt6.md)

Các scorer offline không gọi model. Scorer MT6 chính và scorer repeatability đọc
Ground Truth tại máy local để tính điểm, vì vậy cần được chạy tách khỏi runtime
và không được dùng output của chúng làm input model. Chạy lại scorer có thể ghi
đè báo cáo mặc định; xem README của evaluation để chọn thư mục output khác.

Baseline LLM thuần nằm ở `evaluation/baselines/llm_pure/`. Nó chỉ dùng trong
so sánh thực nghiệm; không có Knowledge Base, evidence validator hoặc Analyst
review. Chế độ preview không gọi API; mọi chế độ `--live` có thể tính phí và
cần phê duyệt riêng.

## Artifact đã lưu

`system_runs/` giữ snapshot context, kết quả và review. Artifact của những
phiên cũ có thể chỉ đọc vì manifest gắn với phiên bản implementation khác. Xem
[trạng thái và ý nghĩa các phiên](../system_runs/README.md).
