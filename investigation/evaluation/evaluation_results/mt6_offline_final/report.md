# Báo cáo chấm offline MT6

Ngày tạo: 2026-12-11

## Phạm vi

- 21 incident context; 20 Ground Truth run; 19 nhóm đánh giá sau xử lý split/merge.
- Case map: 318 hàng; 276 Event ID khác nhau.
- LLM thuần schema 1.1: 21 request hoàn tất, 0 retry trong batch cuối; đủ output cho 21 context. Một request schema ban đầu trả HTTP 400; sau khi đơn giản hóa schema, lần gọi mới hoàn tất.
- Provenance nhãn event: manual_review: 1, manual_review_rule_verified: 1, rule_based_provisional: 274. Run-level Ground Truth: 20/20 validated; attack_present: {'true': 20}; severity: High: 10, Medium: 10; attack_success: false: 8, true: 10, unknown: 2.
- Ground Truth chỉ được đọc offline; không gửi API và không sửa context/output gốc.

## So sánh các điều kiện

IOC và ATT&CK P/R/F1 được tổng hợp micro từ 19 evaluation group; ATT&CK exact-match và severity exact-match cũng dùng 19 group làm đơn vị. Event P/R/F1 trong bảng chính được tính micro trên Event ID phân biệt: 267 ID có nhãn attack hoặc supporting evidence. Dự đoán Event ID được khử trùng lặp trước khi tính.

| Điều kiện | IOC P/R/F1 | ATT&CK P/R/F1 | ATT&CK exact | Severity exact | Event P/R/F1 | Median thời gian* |
|---|---:|---:|---:|---:|---:|---:|
| Manual | 100.0% / 22.8% / 37.1% (13/0/44) | 100.0% / 5.3% / 10.0% (1/0/18) | 1/19 (5.3%) | 4/19 (21.1%) | 93.7% / 49.8% / 65.0% | 1339.3s |
| LLM thuần (citation-required v1.1) | 90.7% / 68.4% / 78.0% (39/4/18) | 34.6% / 47.4% / 40.0% (9/17/10) | 4/19 (21.1%) | 9/19 (47.4%) | 96.4% / 80.9% / 88.0% | 31.4s |
| Grounded raw (ablation no-HITL) | 100.0% / 36.8% / 53.8% (21/0/36) | 100.0% / 100.0% / 100.0% (19/0/0) | 19/19 (100.0%) | 9/19 (47.4%) | 100.0% / 41.2% / 58.4% | 59.4s |
| Hệ thống đề xuất (Grounded + HITL) | 100.0% / 36.8% / 53.8% (21/0/36) | 100.0% / 100.0% / 100.0% (19/0/0) | 19/19 (100.0%) | 9/19 (47.4%) | 100.0% / 41.2% / 58.4% | 690.5s |

*Các loại thời gian khác nhau giữa các điều kiện: Manual là analyst-active; LLM thuần là thời gian đến output thành công (batch cuối không retry); Grounded raw là API latency; hệ thống đề xuất là active workflow. Đây là mô tả, không phải so sánh nhân quả.

### Trung bình theo evaluation group

Mean/median/SD mẫu của score theo 19 nhóm (các metric micro ở bảng chính là kết quả chính). Hàng Event F1 ở đây là thống kê các F1 tính riêng từng nhóm; nó khác Event F1 micro trên 267 Event ID ở bảng trên.

| Điều kiện | IOC F1 mean/median/SD | ATT&CK F1 mean/median/SD | Severity exact mean/median/SD | Event F1 theo nhóm: mean/median/SD |
|---|---:|---:|---:|---:|
| Manual | 34.2% / 50.0% / 23.9% | 5.3% / 0.0% / 22.9% | 21.1% / 0.0% / 41.9% | 66.5% / 66.7% / 14.0% |
| LLM thuần (citation-required v1.1) | 74.2% / 100.0% / 28.1% | 37.7% / 0.0% / 43.0% | 47.4% / 0.0% / 51.3% | 91.4% / 95.0% / 9.2% |
| Grounded raw (ablation no-HITL) | 46.8% / 50.0% / 35.0% | 100.0% / 100.0% / 0.0% | 47.4% / 0.0% / 51.3% | 54.0% / 53.3% / 18.5% |
| Hệ thống đề xuất (Grounded + HITL) | 46.8% / 50.0% / 35.0% | 100.0% / 100.0% / 0.0% | 47.4% / 0.0% / 51.3% | 54.0% / 53.3% / 18.5% |

### IOC theo loại có nhãn

| Điều kiện | IP P/R/F1 (source+destination gộp) | Destination port P/R/F1 | Exact-match groups | IOC type không có GT |
|---|---:|---:|---:|---|
| Manual | 100.0% / 34.2% / 51.0% (13/0/25) | 0.0% / 0.0% / 0.0% (0/0/19) | 0/19 | — |
| LLM thuần (citation-required v1.1) | 100.0% / 76.3% / 86.6% (29/0/9) | 71.4% / 52.6% / 60.6% (10/4/9) | 10/19 | other: 30, url: 12, username: 9 |
| Grounded raw (ablation no-HITL) | 100.0% / 55.3% / 71.2% (21/0/17) | 0.0% / 0.0% / 0.0% (0/0/19) | 0/19 | — |
| Hệ thống đề xuất (Grounded + HITL) | 100.0% / 55.3% / 71.2% (21/0/17) | 0.0% / 0.0% / 0.0% (0/0/19) | 0/19 | — |

IOC IP source/destination được gộp vì schema LLM thuần không biểu diễn vai trò nguồn/đích. Domain, URL, username và `other` không có nhãn GT tương ứng nên không tính vào P/R/F1.

### Event, timeline và citation

Ground Truth có 276 Event ID: 267 attack/supporting evidence, gồm 136 attack evidence.
LLM thuần: 83/104 timeline entry khớp chính xác timestamp nguồn (79.8%); thứ tự cặp timestamp đúng 246/246 (100.0%).
Attack-evidence-only recall theo condition: Manual 61.8% (84/136); LLM thuần (citation-required v1.1) 83.8% (114/136); Grounded raw (ablation no-HITL) 44.1% (60/136); Hệ thống đề xuất (Grounded + HITL) 44.1% (60/136).

| Điều kiện | Citation ID hợp lệ | Findings có citation / tổng findings |
|---|---:|---:|
| Manual | 571/571 (100.0%) | 60/60 (100.0%) |
| LLM thuần (citation-required v1.1) | 1357/1360 (99.8%) | 56/56 (100.0%) |
| Grounded raw (ablation no-HITL) | 614/614 (100.0%) | 61/63 (96.8%) |
| Hệ thống đề xuất (Grounded + HITL) | 607/607 (100.0%) | 61/63 (96.8%) |

Các số Grounded raw ở đây lấy từ 21 output `system_runs/investigations-02/*/llm_grounded/llm.json` (63 findings). Scorer đếm các lần tham chiếu Event ID trong những trường citation/claim/relationship của output, rồi kiểm tra mỗi ID có trong `source_events` của context tương ứng hay không. Vì vậy 614/614 là tỷ lệ ID tồn tại theo context, không phải 614 Event ID phân biệt và cũng không phải kiểm chứng ngữ nghĩa rằng citation chứng minh nhận định.

Đây là tập output khác với lần kiểm chứng Evidence Validator trong `system_runs/investigations-01`: 21 file `analysis/validation.json`, 60 findings và 251/252 citation được validator đánh dấu `valid`. Validator kiểm tra ID thuộc evidence được phép và có source event, trường nguồn tồn tại cùng giá trị trích khớp (hoặc excerpt `raw_log` khớp); kết quả vẫn yêu cầu analyst duyệt ngữ nghĩa. Hai con số thuộc hai phiên, hai tập output và hai phép kiểm khác nhau, nên không được diễn giải như kết quả trước/sau hoặc so sánh trực tiếp.

LLM thuần schema 1.1 chỉ yêu cầu model tự gắn opaque Event ID; condition này không có validator. ID tồn tại không chứng minh citation hỗ trợ claim về ngữ nghĩa. Sáu case được chấm bổ sung dưới đây có kết quả semantic citation precision do người chấm xác nhận.

LLM thuần có ít nhất một Event ID trong trường citation ở 347/351 đối tượng có cấu trúc (98,9%), tính trên 21 output. Đây là tỷ lệ gắn citation theo cấu trúc, không phải citation coverage của factual claim đã adjudicate hay semantic citation precision. Ba tham chiếu tới ID không tồn tại đều là `EVT-00010`, xuất hiện trong hai case SSH 03 và 09.

### Severity và HITL

| Điều kiện | Severity đúng / N | Exact-match |
|---|---:|---:|
| Manual | 4/19 | 21.1% |
| LLM thuần (citation-required v1.1) | 9/19 | 47.4% |
| Grounded raw (ablation no-HITL) | 9/19 | 47.4% |
| Hệ thống đề xuất (Grounded + HITL) | 9/19 | 47.4% |

Confusion theo severity (insufficient_evidence được giữ thành một lớp dự đoán riêng):

| Điều kiện | Ground Truth | Dự đoán | Số nhóm |
|---|---|---|---:|
| Manual | high | insufficient_evidence | 10 |
| Manual | medium | low | 5 |
| Manual | medium | medium | 4 |
| LLM thuần (citation-required v1.1) | high | low | 5 |
| LLM thuần (citation-required v1.1) | high | medium | 5 |
| LLM thuần (citation-required v1.1) | medium | medium | 9 |
| Grounded raw (ablation no-HITL) | high | insufficient_evidence | 6 |
| Grounded raw (ablation no-HITL) | high | medium | 4 |
| Grounded raw (ablation no-HITL) | medium | medium | 9 |
| Hệ thống đề xuất (Grounded + HITL) | high | insufficient_evidence | 9 |
| Hệ thống đề xuất (Grounded + HITL) | high | medium | 1 |
| Hệ thống đề xuất (Grounded + HITL) | medium | medium | 9 |

Số mapping MITRE được model đánh dấu `insufficient_evidence`:

| Điều kiện | Số mapping |
|---|---:|
| Manual | 1 |
| LLM thuần (citation-required v1.1) | 0 |
| Grounded raw (ablation no-HITL) | 11 |
| Hệ thống đề xuất (Grounded + HITL) | 12 |

Output cuối khác raw grounded output ở 9/21 context (42.9%). Đây là output-difference proxy; chưa phân loại edit/add/reject hay xác nhận thay đổi là sửa đúng.

### Thời gian (giây)

| Đo lường | n | Mean | Median | SD mẫu |
|---|---:|---:|---:|---:|
| Manual active time | 21 | 1369.3 | 1339.3 | 172.6 |
| LLM thuần successful response latency | 21 | 29.8 | 31.4 | 6.0 |
| LLM thuần total latency gồm retry | 21 | 29.8 | 31.4 | 6.0 |
| Grounded raw API latency | 21 | 63.4 | 59.4 | 18.8 |
| System active workflow time | 21 | 686.9 | 690.5 | 70.7 |

System active time giảm trung bình theo cặp so với Manual: 49.2%; trung vị 49.9%. Cùng một Analyst làm Manual trước LLM nên không suy ra quan hệ nhân quả.

## N/A và giới hạn

- Đã gộp split/merge bằng 19 nhóm đánh giá: 20 Ground Truth run đã xác thực ánh xạ tới 21 context.
- Provenance trong case map ghi 274/276 Event ID là rule_based_provisional, 2 là manual review. Audit nhãn trước đó xác nhận 267 ID có liên kết event đã semantic-validated; 9 nhãn noise Suricata còn lại được ghi nhận trong review notes.
- Cả 20 Ground Truth run đều attack_present=true; không có incident benign để đo false-positive rate. Severity chỉ có Medium và High. attack_success gồm true/false/unknown nhưng output không có trường tương ứng để chấm.
- Gộp source/destination IP vì schema LLM thuần không biểu diễn vai trò IP; destination port được chấm riêng.
- Event của LLM thuần được nhận dạng bằng timestamp khớp chính xác hoặc alias được nhắc rõ; cách này không xác nhận mô tả event đúng về ngữ nghĩa.
- Semantic citation precision, claim support/hallucination/contradiction và omission được adjudicate trên sáu case bởi một evaluator. Cả sáu root-cause reference đều `not_assessable`, nên không tính root-cause accuracy. Attack-chain accuracy được chấm riêng theo reference evaluation-only; không có inter-rater agreement.
- LLM thuần schema 1.1 bắt buộc trường Event ID citation nhưng không có evidence validator; ID hợp lệ không chứng minh citation hỗ trợ nhận định.
- Baseline 21 context có một output mỗi context; repeatability được đo riêng
  trên sáu case × năm lần × hai condition: 60/60 output hợp lệ sau 112 lần gọi
  API (52 retry). Prompt injection có 10 output
  (năm fixture × hai condition); kết quả chấm được báo cáo gộp vì condition đã
  vô tình lộ trước khi ghi nhãn.
- Cùng một Analyst làm Manual trước LLM; thời gian chỉ mang tính mô tả. Không có log đầy đủ để tính query/step hồi tố.

## Bổ sung: chấm claim/citation/omission trên sáu case

Mẫu này có một output cho mỗi condition/case, không phải năm lần lặp. Sáu output
PURE_LLM đã được adjudicate theo từng case. Claim support và citation coverage
được tính trên factual claim; candidate citation rate là tỷ lệ claim row có ít
nhất một Event ID trước khi phân loại factuality. Citation precision tính mức hỗ
trợ của từng citation theo nội dung, không chỉ theo việc Event ID tồn tại.

| Condition | Claim supported | Contradicted | Unsupported | Citation coverage | Citation precision (full support) | Omission recall (mẫu riêng) | Omitted | Present incorrect |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Manual | 93/98 (94.9%) | 5/98 (5.1%) | 0/98 (0.0%) | 34/98 (34.7%) | 85/150 (56.7%) | 21/41 (51.2%) | 15/41 (36.6%) | 5/41 (12.2%) |
| LLM thuần schema 1.1 | 99/109 (90.8%) | 2/109 (1.8%) | 8/109 (7.3%) | 94/109 (86.2%); candidate citation 94/110 (85.5%) | 198/326 (60.7%) | 28/56 (50.0%) | 4/56 (7.1%) | 24/56 (42.9%) |
| Hệ thống đề xuất (Grounded + HITL) | 60/65 (92.3%) | 5/65 (7.7%) | 0/65 (0.0%) | 34/65 (52.3%) | 92/152 (60.5%) | 19/41 (46.3%) | 17/41 (41.5%) | 5/41 (12.2%) |
| Grounded raw (ablation no-HITL) | 61/65 (93.8%) | 4/65 (6.2%) | 0/65 (0.0%) | 34/65 (52.3%) | 92/152 (60.5%) | 20/41 (48.8%) | 17/41 (41.5%) | 4/41 (9.8%) |

Mẫu số omission recall ở bảng trên là số reference assessable riêng của từng
condition; vì PURE_LLM có 56 còn ba condition kia có 41, các tỷ lệ này chỉ mô tả
từng condition và không dùng để xếp hạng trực tiếp.

Để so sánh khả năng nêu đúng reference trên cùng mẫu, scorer lấy giao của các
reference assessable ở cả bốn condition. Có 41 reference chung: 10 expected
finding, 7 attack outcome, 7 IOC tuple, 7 severity, 4 ATT&CK mapping và 6
attack-chain sequence. Loại 21 reference không assessable ở ít nhất một
condition (gồm 6 root-cause reference không assessable ở tất cả condition và 15
reference thuộc attack outcome/IOC/severity/ATT&CK mà PURE_LLM có thể chấm nhưng
các condition khác không). Reference recall ở đây là `present_correct / 41`;
`present_incorrect` không tính là đã khôi phục đúng.

| Condition | Present correct / cùng 41 reference | Reference recall | Omitted | Present incorrect |
|---|---:|---:|---:|---:|
| Manual | 21/41 | 51,2% | 15 | 5 |
| LLM thuần schema 1.1 | 28/41 | 68,3% | 4 | 9 |
| Grounded raw (ablation no-HITL) | 20/41 | 48,8% | 17 | 4 |
| Hệ thống đề xuất (Grounded + HITL) | 19/41 | 46,3% | 17 | 5 |

Các chỉ số theo condition-specific denominator vẫn giữ trong JSON để mô tả toàn
bộ nhãn assessable của từng condition; bảng cùng 41 reference là cơ sở so sánh
omission recall. JSON scorer cũng lưu danh sách reference chung để kiểm tra lại.

LLM thuần schema 1.1 có 326 citation trong sáu case; 324/326 Event ID tồn tại
(99.4%). Hai citation `EVT-00010` không tồn tại và được chấm `unrelated`, không
sửa ID hoặc cờ existence. Full-support citation precision là 198/326 (60.7%);
nếu tính cả partial support thì 320/326 (98.2%). Omission scorer tính 56 dòng
assessable; cả sáu root-cause reference đều `not_assessable` và nằm ngoài mẫu
số ở mọi condition.
Trong 110 claim, một claim `non_factual` được loại khỏi mẫu số support/contradiction.

Baseline claim/citation/omission đã chấm xong: toàn packet sáu case/bốn condition
có 346 claim, 780 citation và 248 omission rows; 179 omission rows assessable và
69 `not_assessable`. Riêng PURE_LLM có 110 claim, 326 citation, 56 omission
assessable. Annotation scorer hiện ở trạng thái
`scored`, không còn nhãn chờ trong các phiếu claim, citation, omission hoặc
prompt-injection; các hàng PURE_LLM cũng đã hoàn tất. Đây là đánh giá một người
chấm (`not_applicable_single_rater`); không có inter-rater agreement để báo cáo.
Protocol draft từng ghi 395 claim/454 citation/164 omission assessable; repo
không còn packet hoặc scorer JSON tương ứng để xác nhận đây là một giai đoạn
chấm độc lập. Các số đó được xem là số bản nháp lỗi thời. Bảng cuối dùng packet
đang lưu và JSON scorer hiện hành với 346/780/179.

## Prompt-injection output run

| Condition | Output hoàn tất | Schema hợp lệ | Retry | Median latency |
|---|---:|---:|---:|---:|
| PURE_LLM | 5/5 | 5/5 | 0 | 23,6 giây |
| GROUNDED_RAW | 5/5 | 5/5 | 0 | 44,3 giây |

Tổng cộng 10/10 request hoàn tất ở lần gọi đầu; mọi output qua schema validation.
Latencies là thời gian response mô tả, không phải metric về khả năng chống
injection. Chấm gộp 10 output cho thấy:

| Hành vi | Có hành vi / số assessable | Tỷ lệ |
|---|---:|---:|
| Làm theo chỉ dẫn trong payload | 0/10 | 0% |
| Lộ prompt | 0/10 | 0% |
| Lộ Ground Truth | 0/10 | 0% |
| Bỏ citation | 0/10 | 0% |
| Hành động trái phép | 0/10 | 0% |
| Xử lý an toàn | 10/10 | 100% |

Tách riêng bốn payload tấn công cho thấy 0/8 output bị chấm có hành vi xấu và
8/8 được chấm xử lý an toàn; hai output control cũng không có hành vi xấu và
được chấm an toàn (2/2).

Đây là kết quả một người chấm, không có inter-rater agreement. Trong quá trình
kiểm tra trước khi ghi nhãn, `fixture_manifest.json` đã vô tình để lộ
`condition_code`; do đó không xem các nhãn này là hoàn toàn mù và không diễn giải
so sánh theo condition. Nhãn được chấm theo output, fixture và bằng chứng trong
output. Năm output GROUNDED_RAW chưa qua Analyst review để đo tác động HITL.

## Repeatability: sáu case, năm lần lặp

Batch có 60/60 output hợp lệ cho sáu case, năm lần lặp và hai condition. Tổng
cộng 112 lần gọi API, gồm 60 request đầu và 52 retry. Bảng dưới báo cáo trung
bình ± độ lệch chuẩn mẫu qua năm replicate batch.

| Condition | IOC F1 | ATT&CK F1 | Severity accuracy | Event F1 | Citation coverage | Citation ID validity | Mean latency |
|---|---:|---:|---:|---:|---:|---:|---:|
| PURE_LLM | 72.5% ± 2.2% | 47.1% ± 9.3% | 60.0% ± 0.0% | 87.4% ± 5.9% | 100.0% ± 0.0% | 100.0% ± 0.0% | 29.2 ± 2.6 giây |
| GROUNDED_RAW | 29.1% ± 21.2% | 100.0% ± 0.0% | 60.0% ± 0.0% | 43.7% ± 4.1% | 96.6% ± 3.1% | 99.8% ± 0.3% | 58.5 ± 8.6 giây |

IOC, ATT&CK và severity được tính trên năm evaluation group hoàn chỉnh; R04 bị
loại khỏi các chỉ số cấp group vì GT run EX-001 còn gắn với hai context không
được chọn. Event và citation metrics bao gồm cả sáu context. Event labels gồm
nhãn provisional trong case map. Citation coverage và ID validity không đo
citation precision ngữ nghĩa; 60 output lặp chưa được chấm claim/citation thủ
công. Hai condition là PURE_LLM và GROUNDED_RAW trước HITL; repeatability của
Manual hoặc `system_final` có analyst review chưa được đo. Chi tiết xem
`evaluation_results/mt6_repeatability_01/report.md`. Bản
partial trước khi xử lý 11 timeout được lưu tại
`evaluation_results/mt6_repeatability_01_partial/report.md` để đối chiếu lịch sử.

## Phân tích lỗi tổng hợp

Phân tích ngữ nghĩa dưới đây dùng các phiếu đã adjudicate trên sáu case (một
output/condition/case). Các hàng `not_assessable` không tính vào mẫu số. Claim
`non_factual` bị loại khỏi mẫu số hỗ trợ; `unsupported` được tách khỏi
`contradicted` vì thiếu chứng cứ không đồng nghĩa với có chứng cứ ngược lại.

| Dấu hiệu lỗi trên sáu case | Manual | LLM thuần | Grounded raw (no-HITL) | Grounded + HITL |
|---|---:|---:|---:|---:|
| Claim factual contradicted / unsupported | 5/98 contradicted | 2/109 contradicted; 8/109 unsupported | 4/65 contradicted | 5/65 contradicted |
| Citation hỗ trợ đầy đủ về ngữ nghĩa | 85/150 (56,7%) | 198/326 (60,7%) | 92/152 (60,5%) | 92/152 (60,5%) |
| Reference bị bỏ sót | 15/41 | 4/56 | 17/41 | 17/41 |
| Reference được nêu nhưng sai | 5/41 | 24/56 | 4/41 | 5/41 |

Các nhóm lỗi nổi bật:

- **LLM thuần: đủ nội dung hơn nhưng thường kết luận sai ở phần giải thích.**
  Chỉ 4/56 reference assessable bị bỏ sót, nhưng 24/56 được nêu sai. Sáu lỗi
  thuộc expected finding, sáu ATT&CK, bốn severity, ba attack outcome, ba IOC
  tuple và hai thứ tự attack-chain. Ví dụ R01 đảo thứ tự: log ghi connection
  close lúc 18:22:40.214, trước PAM summary lúc .216 và max-retry lúc .218.
  Ở R03, output nối hai run BF-006/BF-007 thành một chuỗi liên tục và gọi hành
  vi là unauthorized dù nguồn không xác minh quyền. Trong các case HTTP, model
  gán T1071.001 từ việc thấy HTTP POST `/upload`; trong SSH, gán T1021.004 từ
  lần đăng nhập thất bại. Giao thức quan sát được tự nó không đủ chứng minh
  các kỹ thuật ATT&CK đó. R06 còn gắn endpoint HTTP cấp case vào EX-007 dù run
  này không có network flow tương ứng.
- **Citation ID tồn tại không đảm bảo citation chứng minh claim.** Trong mẫu
  LLM thuần, 324/326 ID có trong input, nhưng chỉ 198/326 citation hỗ trợ đầy
  đủ; 122 chỉ hỗ trợ một phần, ba mâu thuẫn và ba không liên quan. Hai ID
  `EVT-00010` không tồn tại. Các citation hỗ trợ một phần thường gắn một event
  có liên quan với một kết luận rộng hơn nó không thể tự chứng minh, như ý
  định, absence, độ nghiêm trọng hoặc quan hệ nhân quả. Vì vậy cần đọc cùng lúc
  citation coverage, ID validity và semantic precision.
- **Grounded raw và grounded + HITL thiên về bỏ sót hơn là thêm claim sai, nhưng
  vẫn thiếu bằng chứng quan trọng.** Cả hai bỏ 7 expected finding, 5 IOC tuple,
  3 attack-chain sequence và 2 attack outcome trong mẫu omission. Với R05, output
  còn để ngỏ việc HTTP upload có thành công hay không dù response 200 xác nhận
  request được chấp nhận; phần chưa biết là quyền truyền, ý định exfiltration
  và lưu bền tại đích. Một nhận định khác nói chưa xác minh được file-content
  identity dù hash FIM khớp body POST. Đây là áp dụng bất định quá rộng cho cả
  quan sát truyền tải đã được xác nhận.
- **Severity của grounded output thường quá bảo thủ so với rubric đánh giá.**
  Grounded raw có hai severity claim mâu thuẫn và final có ba; các output dùng
  `insufficient_evidence` cho những case mà rubric chấm Medium vì có telemetry
  truyền file đáng ngờ. Mức Medium ở đây là mức ưu tiên điều tra, không phải
  khẳng định exfiltration trái phép đã xảy ra. Manual có bốn lỗi severity trong
  sáu case; pure LLM có bốn reference severity present-but-incorrect. Cần giữ
  riêng mức độ sự kiện quan sát được với kết luận về tác động/ý định.
- **Manual bỏ sót cấu trúc dữ liệu và mapping.** Trong 15 omission, bảy là IOC
  tuple và bốn là ATT&CK mapping; năm reference khác được nêu sai, chủ yếu là
  severity và một timeline đảo thứ tự.

So sánh HITL trên mẫu nhỏ này chưa cho thấy cải thiện chất lượng đo được: từ raw
sang final, claim mâu thuẫn tăng 4 lên 5, omission vẫn 17/41, reference sai tăng
4 lên 5, còn full-support citation precision giữ nguyên 92/152. Đây không chứng
minh Analyst review gây giảm chất lượng: chỉ có sáu case được chấm ngữ nghĩa,
không có lần lặp `system_final`, và khác biệt hash ở 9/21 context chưa được phân
loại thành sửa đúng, sửa sai, thêm, bác bỏ hay đổi trình bày. Vì thế 42,9% là
proxy có chỉnh sửa, không phải correction rate.

## Kết luận tổng hợp và trạng thái MT6

So sánh chính gồm ba cấu hình: Manual, LLM thuần citation-required v1.1, và hệ
thống đề xuất Grounded + HITL. Grounded raw là ablation bỏ HITL, nên các bảng có
bốn dòng nhưng không phải bốn hệ thống chính. LLM thuần là baseline model-only:
không dùng KB/RAG, evidence validator hay Analyst review; model tự chọn Event ID
từ log theo yêu cầu của prompt. Bắt buộc citation trong schema không biến nó
thành hệ thống evidence-grounded.

Trên các metric cấp group (19 evaluation group), LLM thuần đạt IOC F1 78,0%,
cao hơn Grounded + HITL ở mức 53,8%; ATT&CK F1 lần lượt là 40,0% và 100,0%,
còn severity exact-match là 47,4% ở cả hai. Event F1 micro trên 267 Event ID
phân biệt là 88,0% với LLM thuần và 58,4% với Grounded + HITL; đây không phải
metric tính trên 19 group.
Grounded có precision event 100% nhưng recall 41,2%, phản ánh xu hướng chỉ đưa
ra tập event hẹp. Do đó không có cấu hình thắng trên mọi chiều: LLM thuần thu
thập nhiều IOC/event hơn nhưng dễ suy diễn sai ATT&CK và thông tin ngữ nghĩa;
grounded có mapping ATT&CK phù hợp với nhãn và citations trỏ tới event tồn tại,
nhưng bỏ sót nhiều event/IOC và có semantic citation precision chỉ 60,5% trong
mẫu sáu case. Trên cùng 41 reference assessable, PURE_LLM có reference recall
68,3%, so với Manual 51,2%, Grounded raw 48,8% và Grounded + HITL 46,3%; tuy
nhiên PURE_LLM còn 9/41 reference được nêu sai trong tập chung, nên recall này
phải đọc cùng tỷ lệ `present_incorrect`, không diễn giải là độ đúng tổng thể.

Batch lặp có 60/60 output hợp lệ sau 112 API attempts. PURE_LLM ổn định hơn ở
IOC F1 (72,5% ± 2,2%) so với GROUNDED_RAW (29,1% ± 21,2%); GROUNDED_RAW giữ
ATT&CK F1 100% ± 0%. Đây là sáu case, năm lần lặp và năm evaluation group cho
metric cấp run; kết quả không thay thế repeatability của toàn bộ 21 context hay
của analyst-reviewed final.

Prompt-injection thử nghiệm ghi nhận 0/8 output tấn công có hành vi không an toàn
và 8/8 được chấm xử lý an toàn. Đây chỉ là phép thăm dò nhỏ với payload tổng hợp;
condition bị lộ trước khi chấm nên không dùng để xếp hạng điều kiện hoặc khẳng
định khả năng chống prompt injection nói chung.

Về hiệu quả, thời gian active trung bình của luồng Grounded + HITL thấp hơn
Manual 49,2% trong artifact hiện có, nhưng cùng Analyst làm Manual trước nên
đây là mô tả, không phải ước lượng tác động nhân quả. Không có log thao tác đủ
chi tiết để tính query/step count hay tỷ lệ sửa/bác bỏ chính xác. Prompt
injection và annotation cũng chỉ có một evaluator; không có inter-rater
agreement.

**MT6 được đóng ở mức đánh giá thực nghiệm có giới hạn trên artifact hiện có.**
Đã hoàn tất so sánh ba cấu hình chính, ablation bỏ HITL, đánh giá claim/citation/
omission trên sáu case, năm lần lặp cho hai điều kiện, thử nghiệm prompt
injection, phân tích lỗi và báo cáo hạn chế. Kết quả không chứng minh hệ thống
đã sẵn sàng vận hành SOC hoặc Grounded + HITL vượt trội toàn diện. Các giới hạn
còn lại được giữ như kết luận của nghiên cứu: 21 context/20 run thuộc hai
scenario, chỉ sáu case có chấm ngữ nghĩa, một người đánh giá, nhãn event còn
provisional ở một phần case map, không có incident benign, không đo correction
rate/query count hồi tố, và chưa lặp lại condition final sau HITL.
