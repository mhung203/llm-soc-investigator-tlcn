# Grounded raw và Analyst-final: đánh giá AI độc lập

22 cặp cùng context được chấm mù bởi hai model. Đây là so sánh trước/sau mô tả;
không chứng minh quan hệ nhân quả hay tác động HITL tổng quát.

| Nguồn | Chiều | Model A TB | Model B TB | Đồng thuận | Weighted κ |
|---|---|---:|---:|---:|---:|
| grounded_raw | grounding | 3.000 | 3.318 | 13/22 (59.1%) | 0.182 |
| grounded_raw | citation_quality | 3.227 | 3.091 | 15/22 (68.2%) | 0.306 |
| grounded_raw | completeness | 2.682 | 2.727 | 17/22 (77.3%) | 0.553 |
| grounded_raw | calibration | 3.000 | 3.727 | 6/22 (27.3%) | 0.111 |
| grounded_raw | operational_value | 3.091 | 3.000 | 18/22 (81.8%) | 0.333 |
| analyst_final | grounding | 3.864 | 4.000 | 19/22 (86.4%) | 0.000 |
| analyst_final | citation_quality | 3.455 | 3.727 | 15/22 (68.2%) | 0.353 |
| analyst_final | completeness | 3.818 | 3.909 | 18/22 (81.8%) | 0.241 |
| analyst_final | calibration | 3.773 | 4.000 | 17/22 (77.3%) | 0.000 |
| analyst_final | operational_value | 3.818 | 3.909 | 18/22 (81.8%) | 0.241 |

## Model chọn báo cáo thắng

- Model A: {'grounded_raw': 0, 'analyst_final': 21, 'tie': 1}
- Model B: {'grounded_raw': 0, 'analyst_final': 20, 'tie': 2}
- Đồng thuận winner: 21/22; Cohen’s κ = 0.645.

Các score lỗi không được tổng hợp vào đây. Score chi tiết nằm riêng trong
`model_a/scores/` và `model_b/scores/`. Rationale bất đồng nằm trong
`disagreements.csv`.
