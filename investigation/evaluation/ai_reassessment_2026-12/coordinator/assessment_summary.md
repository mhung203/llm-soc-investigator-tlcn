# Kết quả đánh giá lại bằng hai model

## Phạm vi và cách đọc

Hai evaluator chạy độc lập trên cùng 4 tập, tổng cộng 979 item mỗi model: 903 nhãn event, 10 quyết định HTTP data exfiltration, 44 output LLM và 22 cặp báo cáo Manual/Analyst-final. Bản này tổng hợp các score hoàn tất đã qua kiểm tra schema. Các response lỗi không được tính như kết quả đánh giá.

- Model A: OpenAI `gpt-6-luna`
- Model B: DeepSeek `deepseek-flash` (served as DeepSeek-V4.1-Flash-1214)
- Kết quả này đo mức đồng thuận giữa hai evaluator AI; không chứng minh độ đúng so với Ground Truth và không thay thế phán quyết của SOC Analyst.

## 1. Rà soát nhãn event — 903 Event ID

| Nhãn | Model A | Model B |
|---|---:|---:|
| `attack_evidence` | 48 (5,3%) | 0 (0,0%) |
| `supporting_evidence` | 13 (1,4%) | 95 (10,5%) |
| `noise` | 430 (47,6%) | 675 (74,8%) |
| `insufficient_evidence` | 412 (45,6%) | 133 (14,7%) |

Hai model đồng thuận **549/903 (60,8%)**; Cohen's κ = **0,319**. Đây là độ đồng thuận evaluator, không phải accuracy. Phân bố nhãn khác nhau đáng kể, nhất là `attack_evidence` và `insufficient_evidence`, nên các trường hợp bất đồng cần được reviewer xem xét trước khi dùng nhãn cho quyết định vận hành.

## 2. Xác nhận HTTP data exfiltration — 10 item

Cả hai model chọn `true` cho **10/10 item**, đồng thuận **10/10 (100%)**. Cohen's κ không xác định được vì cả hai model dùng cùng một nhãn cho toàn bộ mẫu. Kết quả này chỉ mô tả phán đoán trên 10 item đã cho; không tính được false-positive rate vì tập đánh giá không có benign run.

## 3. Chất lượng đầu ra LLM — 44 output, thang điểm 1–4

| Chiều đánh giá | Model A: điểm TB | Model B: điểm TB | Đồng thuận chính xác | Quadratic weighted κ |
|---|---:|---:|---:|---:|
| Grounding | 3,159 | 3,886 | 11/44 (25,0%) | 0,042 |
| Citation quality | 3,386 | 3,477 | 24/44 (54,5%) | 0,081 |
| Completeness | 2,750 | 3,045 | 29/44 (65,9%) | 0,062 |
| Calibration | 3,000 | 3,955 | 8/44 (18,2%) | 0,000 |
| Operational value | 3,273 | 3,159 | 27/44 (61,4%) | 0,011 |

Mức đồng thuận theo điểm thấp ở grounding, calibration và operational value dù điểm trung bình của hai model khá cao ở một số chiều. Không nên gộp các điểm thành tuyên bố model nào chính xác hơn.

## 4. Chất lượng cặp báo cáo — 22 cặp

Thứ tự báo cáo được giải mù bằng coordinator key sau khi cả hai lượt chấm hoàn tất.

| Báo cáo | Model A: điểm TB | Model B: điểm TB |
|---|---:|---:|
| Manual — grounding | 3,682 | 3,273 |
| Manual — citation quality | 3,364 | 2,864 |
| Manual — completeness | 2,909 | 2,409 |
| Manual — calibration | 3,909 | 3,773 |
| Manual — operational value | 3,045 | 2,909 |
| Analyst-final — grounding | 3,636 | 3,864 |
| Analyst-final — citation quality | 3,591 | 3,864 |
| Analyst-final — completeness | 3,682 | 3,864 |
| Analyst-final — calibration | 3,545 | 3,909 |
| Analyst-final — operational value | 3,818 | 3,818 |

| Lựa chọn báo cáo | Model A | Model B |
|---|---:|---:|
| Analyst-final được chọn | 16/22 | 21/22 |
| Manual được chọn | 6/22 | 1/22 |
| Hòa | 0/22 | 0/22 |

Hai model đồng thuận về winner ở **17/22 cặp (77,3%)**; Cohen's κ = **0,522**. Điểm theo từng báo cáo vẫn là đánh giá của model, không phải review độc lập của con người.

| Báo cáo | Chiều | Đồng thuận chính xác | Quadratic weighted κ |
|---|---|---:|---:|
| Manual | Grounding | 12/22 (54,5%) | 0,123 |
| Manual | Citation quality | 11/22 (50,0%) | 0,360 |
| Manual | Completeness | 11/22 (50,0%) | 0,129 |
| Manual | Calibration | 17/22 (77,3%) | 0,179 |
| Manual | Operational value | 19/22 (86,4%) | 0,057 |
| Analyst-final | Grounding | 15/22 (68,2%) | 0,206 |
| Analyst-final | Citation quality | 14/22 (63,6%) | 0,307 |
| Analyst-final | Completeness | 16/22 (72,7%) | 0,405 |
| Analyst-final | Calibration | 15/22 (68,2%) | 0,382 |
| Analyst-final | Operational value | 18/22 (81,8%) | 0,389 |

## Giới hạn

- Đây là đánh giá bằng hai model AI, không phải hai reviewer con người.
- Đồng thuận không đồng nghĩa với correctness; bất đồng chưa được adjudicate bởi con người.
- Nhãn cũ và điểm cũ không được dùng làm đầu vào hay làm chuẩn so sánh.
- Không có benign run nên không thể tính false-positive rate.
- SOC Analyst vẫn là người ra quyết định cuối cùng.

## Artefact đối chiếu

- `agreement_summary.json`: chỉ số đồng thuận và Cohen's/weighted kappa.
- `disagreements.csv`: các trường có score khác nhau kèm rationale của hai model.
- Score cuối của từng model nằm riêng trong `model_a/scores/` và `model_b/scores/`.
