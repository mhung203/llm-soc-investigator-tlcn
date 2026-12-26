# Đánh giá hiện hành

Gói đánh giá chính bốn phép là chấm độc lập bằng hai model tại
[`ai_reassessment_2026-12/`](ai_reassessment_2026-12/). Gói dùng cùng input cho
Model A (OpenAI `gpt-6-luna`) và Model B (DeepSeek `deepseek-flash`), tổng cộng
979 item mỗi model trên bốn tập:

| Tập | Item |
|---|---:|
| Rà soát nhãn event | 903 |
| Xác nhận HTTP data exfiltration | 10 |
| Chất lượng output LLM | 44 |
| Chất lượng cặp báo cáo Manual/Analyst-final | 22 |

Cả hai model đã hoàn tất 979 score qua kiểm tra schema. Bản tổng kết nằm tại
[`ai_reassessment_2026-12/coordinator/assessment_summary.md`](ai_reassessment_2026-12/coordinator/assessment_summary.md);
đối chiếu chi tiết nằm trong `coordinator/agreement_summary.json` và
`coordinator/disagreements.csv`. Các score cuối của hai evaluator được lưu riêng
trong `model_a/scores/` và `model_b/scores/`.

Hai model là evaluator AI, không phải reviewer con người. Đồng thuận không chứng
minh correctness. Gói không có benign run nên không tính false-positive rate.
SOC Analyst vẫn là người ra quyết định cuối.

Các gói kết quả đánh giá cũ, phiếu review độc lập và output robustness cũ đã
được xóa theo yêu cầu người dùng. System run `system_runs/investigations-01/`,
baseline, report và dữ liệu timing được giữ nguyên.

Hai phân tích bổ sung có gói và kết quả riêng, không trộn điểm với đánh giá
chính:

- [`hitl_effect_2026-12/`](hitl_effect_2026-12/): chấm mù 22 cặp
  `GROUNDED_RAW`/`Analyst-final`.
- [`robustness_2026-12/`](robustness_2026-12/): repeatability và prompt
  injection trên các context đã lưu.

`correlation_scorer.py` là scorer offline cho event inclusion; nó không phải
runner chấm bốn phép bằng hai model.
