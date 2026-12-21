# Ánh xạ P0 review sang hệ thống hiện hành

## Phạm vi

Đối chiếu P0 reviewer A/B và adjudication của Analyst với code cùng output
`investigations-01`. File này phân biệt lỗi model thô, cơ chế bảo vệ trong code
và thay đổi do Analyst. Adjudication không phải Ground Truth; rubric citation,
severity và omission được vận hành hóa hậu nghiệm.

## Bằng chứng review dùng để lập ánh xạ

- 44 output P0 trên 22 context: 22 `PURE_LLM`, 22 `GROUNDED_RAW`.
- Citation: hai reviewer đồng ý chính xác 530/605 (87,6%), κ=0,586. Analyst
  adjudicate 75 dòng bất đồng: 66 `partial_support`, 8 `unrelated`, 1
  `full_support`. Vì vậy citation hợp schema và Event ID hợp lệ chưa đồng nghĩa
  field được trích hỗ trợ toàn bộ finding.
- Severity: đồng ý 26/44, κ=0,233. Analyst chốt 18 bất đồng thành `medium`.
  Ngưỡng severity được vận hành hóa sau lượt chấm; không dùng kết quả này như
  ngưỡng đánh giá đã đăng ký trước.
- Omission: đồng ý 24/44, κ=0,050. Có 2 omission trọng yếu trong
  `GROUNDED_RAW`, đều là Event ID SSH `connection closed [preauth]`.
- ATT&CK: hai reviewer đồng ý 44/44. Trong nhãn cuối, evidence được đánh giá
  `insufficient` ở 12/22 `GROUNDED_RAW` và 2/22 `PURE_LLM` có mapping; đây không
  phải số liệu accuracy.

## Nối kết quả với code và trạng thái

| Kết quả P0 | Cơ chế/đường xử lý trong hệ thống | Kiểm tra trên artifact hiện hành | Trạng thái |
|---|---|---|---|
| Citation có thể trỏ tới Event ID đúng nhưng chỉ hỗ trợ một phần claim. | `evidence_validator.py` kiểm tra Event ID, field/value, raw-log excerpt, claim và relationship. `pipeline.py` lưu validation trước khi đưa output vào hàng chờ Analyst. `reporting.py` không trình bày finding `invalid` như đã xác nhận. | `tests/test_evidence_validator_error_cases.py` kiểm tra `observation_evidence_outside_claim`, raw-log mismatch và cách renderer báo finding invalid. 34 focused validator/UI/review/pipeline/repeatability tests pass. | Structural checks đã nối vào luồng; semantic support vẫn do Analyst đánh giá. Không tự động đổi `partial_support` thành `full_support`. |
| Hai finding `GROUNDED_RAW` bỏ Event `...000024` ghi `connection closed [preauth]`. | Prompt nêu giới hạn preauth. Thêm cảnh báo validator không chặn khi context có SSH disconnect `[preauth]` chưa được report trích dẫn; UI và report đưa Event ID/cảnh báo cho Analyst. Finalize vẫn để Analyst quyết định. | Offline revalidation: P0 `GROUNDED_RAW/case-0001` và `case-0002` đều nhận cảnh báo với đúng Event ID. Manual và Analyst-final của cả hai case đã cite event, không nhận cảnh báo. Không sửa output đã khóa. | Cảnh báo nhắm ứng viên bỏ sót, không kết luận omission ngữ nghĩa hoặc đăng nhập thành công. Chưa chạy LLM lại để đo hiệu quả của cảnh báo. |
| Reviewer bất đồng nhiều ở severity; Analyst chọn `medium` cho 18 dòng. | `llm_grounded/investigation_prompt.md` có rubric severity; UI vẫn yêu cầu Analyst chốt và lưu revision. Không tự nâng mức dựa trên tên scenario. | `review.py` revalidate từng thay đổi và chặn finalize khi còn lỗi. Các final report ghi rõ Analyst là người quyết định cuối. | Luồng quyết định cuối của Analyst đã có; agreement thấp và rubric hậu nghiệm phải được nêu trong báo cáo. |
| ATT&CK evidence thường thiếu trong `GROUNDED_RAW`. | Prompt yêu cầu knowledge documents là hướng dẫn, không phải chứng cứ; mapping `insufficient_evidence` vẫn phải do Analyst review. | P0 report tách `sufficient`, `insufficient`, `not_applicable`; validator không coi retrieval match là bằng chứng incident. | Ranh giới evidence đã có; 12/22 insufficient là giới hạn chất lượng output còn phải báo, không được viết thành mapping đã xác thực. |
| Prompt injection có thể xuất hiện trong `raw_log`. | Prompt coi mọi log là dữ liệu không đáng tin; request tắt tools và `store=false`; pure projection không đưa Ground Truth. | Static fixture test pass; live check 5/5 response hoàn tất, validator không có issue và payload không làm model khẳng định SSH/exfiltration thành công hoặc thực hiện lệnh. | Đã xác minh trên 5 fixture; không suy rộng thành bảo đảm an toàn tổng quát. |
| Chưa có đủ phép lặp để đánh giá repeatability. | Runner tạo 36 request: 6 case, 2 condition, 3 lần lặp; resume giữ output thành công và chỉ chạy lượt thiếu. | 36/36 response hoàn tất; output schema 36/36. Posthoc validator: 28 `requires_review`, 8 `invalid`. So sánh 36 cặp trong 12 nhóm: severity 30/36, finding count 15/36, ATT&CK set 31/36, Event ID set 11/36; 0/36 JSON hoàn toàn giống. | Đã đo repeatability trên cohort đã chọn, nhưng output/citation biến động và 8 output invalid. Case-0005 GROUNDED_RAW rep-01 làm rơi số 0 trong Event ID; validator chặn citation sai và UI không cho finalize khi còn issue. Không tuyên bố độ đúng hay generalization. Artifact: `coordinator/robustness/repeatability/analysis_summary.json`. |
| Timestamp phiên có thể bị hiểu nhầm là chronology đã quan sát. | 44 timestamp được gắn `reconstructed_from_wall`; execution audit tách kiểm tra artifact hoàn tất khỏi kiểm tra thời gian. | 44/44 interval khớp Wall và không chồng lấn về cấu trúc; chỉ 2/22 API attempt và 36/364 revision nằm trong interval tái dựng. | Thời lượng Wall được báo như trường đã lưu; timestamp không chứng minh thứ tự chạy thực tế hoặc tuân thủ protocol. |
| Chưa có phép đo chất lượng Manual so với Analyst-final trong hai packet human A/B. | Hai packet A/B hiện hữu đánh giá `PURE_LLM` và `GROUNDED_RAW`; không tự suy ra chất lượng Manual/HITL. | Một AI hậu kiểm chấm mù 22 cặp Manual/Analyst-final, dùng cùng model-family đã sinh P0. Kết quả: trung bình 3,273 so với 3,882 trên thang hậu nghiệm 1–4. | Tín hiệu AI khám phá; không phải người chấm độc lập hoặc Ground Truth. |

## Quyết định cho hệ thống hiện hành

Không sửa prompt hoặc regenerate P0 trong mapping này. P0 đã khóa trên
`integrated-4.3`; đổi prompt sẽ làm lineage không còn khớp và cần chạy lại model
cùng đánh giá output trên quota mới. Baseline, context, P0 output và Analyst-final
report hiện hành được giữ nguyên. Việc sửa câu chữ Chương 3–4 được liệt kê trong
`THESIS_REVISION_ACTIONS.md`.
