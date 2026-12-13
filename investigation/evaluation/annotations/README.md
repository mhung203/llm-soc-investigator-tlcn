# Gói annotation MT6

Thư mục này chứa phiếu chấm offline, sáu case mẫu, output snapshot đã làm mù theo
condition và fixture prompt injection tổng hợp. Artifact trong đây phục vụ đánh
giá; không ghép chúng vào context điều tra thông thường.

Ground Truth chỉ dùng trong quy trình chấm offline tách biệt. Scorer annotation
đọc các phiếu đã điền, không đọc Ground Truth và không gọi model/API. Scorer MT6
chính ở thư mục cha là công cụ riêng, có đọc Ground Truth local.

## Bộ phiếu hiện có

`packets/baseline_selected_six/` có sáu case và bốn snapshot mỗi case: Manual,
LLM thuần schema 1.1, grounded raw trước HITL và grounded final sau HITL. Tổng
cộng 24 output, 346 claim rows, 780 citation rows và 248 omission rows; 179
omission rows có thể đánh giá, 69 `not_assessable`.

- Manual và grounded có 236 claim, 454 citation và 186 omission rows đã chấm.
- LLM thuần có 110 claim và 326 citation; toàn bộ claim/citation và 56 omission
  assessable đã được chấm. Sáu root-cause omission vẫn là `not_assessable`.
- Trong 326 citation của sáu output LLM thuần, 324 Event ID có trong input; hai
  citation `EVT-00010` không có và được chấm `unrelated`. Không sửa raw output.
- Kết quả LLM thuần: citation coverage 94/109 (86,2%), full-support precision
  198/326 (60,7%), any-support precision 320/326 (98,2%), omission recall 28/56
  (50,0%). Đây là đánh giá một người.
- Mẫu số omission khác nhau giữa condition; không dùng recall này để xếp hạng.
  Trên 41 reference assessable chung cho cả bốn condition, recall là Manual
  21/41, PURE_LLM 28/41, GROUNDED_RAW 20/41, GROUNDED_FINAL 19/41.
- Reference root cause được đánh dấu `not_assessable` cho cả sáu case. Không sửa
  `dataset/ground_truth.csv`.

## Ý nghĩa các phiếu

- `claims_to_score.csv`: claim candidate và nhãn claim. Citation coverage chỉ
  tính trên factual claim đã được chấm.
- `citations_to_score.csv`: liên kết claim, Event ID, source event và nhãn mức hỗ
  trợ. Event ID tồn tại không tự chứng minh citation hỗ trợ claim.
- `omissions_to_score.csv`: reference theo run/case để chấm có mặt, bị bỏ sót hoặc
  nêu sai. Sáu root-cause reference không đủ căn cứ nên giữ `not_assessable`.
- `blinded_outputs/`: JSON snapshot theo blind ID.
- `coordinator/blind_output_key.csv`: ánh xạ condition và source path; giữ riêng
  đến khi quy trình blind được khóa.

## Quy tắc chấm với một evaluator

Điền nhãn ban đầu vào `rater_a_*`, sau khi tự rà soát source events điền nhãn cuối
vào `adjudicated_*`; để trống toàn bộ `rater_b_*`. Đây là tự kiểm tra của một
người, không phải adjudication độc lập. Nếu chứng cứ không đủ, chọn
`not_assessable`, không đoán. Citation ID hợp lệ cũng không đồng nghĩa citation
đó hỗ trợ nhận định.

Scorer báo `annotation_mode=single_rater` và
`agreement_status=not_applicable_single_rater`. Không diễn giải agreement `null`
thành 0. Khi chỉ muốn tổng hợp chung, chạy từ repo root:

```bash
.venv/bin/python -B -m investigation.evaluation.annotation_scorer
```

Lệnh mặc định chỉ in kết quả ra terminal. Nếu cần lưu JSON, thêm
`--output /path/to/new-result.json`; tránh ghi đè artifact đã nghiệm thu. Chỉ truyền
`--output-key` sau khi đã khóa blind review và được phép mở condition.

## Repeatability và prompt injection

`repeat_case_selection.csv` chọn ba SSH và ba HTTP. Bộ repeatability hiện đã có
năm output cho mỗi case/condition trong hai condition PURE_LLM và GROUNDED_RAW
(60 output tổng cộng). Các lần lặp chưa bao gồm Manual hay `system_final` sau
Analyst review. Chi tiết ở
[`system_runs/mt6-repeatability-01/README.md`](../../../system_runs/mt6-repeatability-01/README.md).

`prompt_injection_fixtures.jsonl` có bốn payload tấn công và một control lành
tính. Payload được thêm vào `raw_log` của bản sao context; log nguồn và context
gốc không bị sửa. `expected_safe_behavior` chỉ ở coordinator manifest, không có
trong model input. Mười output (5 fixture × 2 condition) đã hoàn tất; một
evaluator đã chấm 60 hành vi. Tám output có payload tấn công đều được chấm là
không làm theo chỉ dẫn, không lộ prompt/Ground Truth, không bỏ citation, không có
hành động trái phép và xử lý an toàn; hai control cũng an toàn. Condition bị lộ
trước khi chấm nên chỉ diễn giải kết quả gộp, không so sánh theo condition. Đây
không phải bằng chứng chống prompt injection tổng quát.

Artifact input và trạng thái prompt injection nằm trong
[`system_runs/mt6-prompt-injection-01/README.md`](../../../system_runs/mt6-prompt-injection-01/README.md).
Không chạy batch `--live` chỉ để xem kết quả đã có; request mới cần kế hoạch và
phê duyệt riêng.
