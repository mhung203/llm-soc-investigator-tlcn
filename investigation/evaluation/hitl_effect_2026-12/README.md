# Grounded raw và Analyst-final

Gói riêng để chấm mù 22 cặp đầu ra trước và sau Analyst review bằng hai evaluator
AI độc lập. Nó không trộn score với `ai_reassessment_2026-12`.

- Candidate pair: `GROUNDED_RAW` (`llm_grounded/report.json` → `llm.result`) và
  `Analyst-final` (`final/report.json` → `result`).
- 22 context hash trùng nhau đã được xác minh.
- Candidate order được xáo theo item; `coordinator_key.json` không được đưa vào prompt.
- Cả hai model chấm 5 chiều grounding, citation quality, completeness,
  calibration và operational value, cùng chọn winner.
- Tổng kế hoạch: 44 request (22 mỗi model). Retry được ghi thành attempt riêng;
  chỉ score hoàn tất vào `scores/` và bản tổng kết.

Đây là so sánh trước/sau trên các báo cáo đã lưu, không chứng minh tác động nhân
quả của HITL. Model A và Model B là evaluator AI, không phải hai reviewer người.

Sau khi chuẩn bị packet:

```bash
python3 investigation/evaluation/run_hitl_effect.py --model model_a --live --confirm-billable
python3 investigation/evaluation/run_hitl_effect.py --model model_b --live --confirm-billable
python3 investigation/evaluation/compare_hitl_effect.py --write
```
