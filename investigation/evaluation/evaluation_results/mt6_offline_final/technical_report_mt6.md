# Báo cáo kỹ thuật: Đánh giá thực nghiệm MT6

Cập nhật: 12/12/2026. Báo cáo tổng hợp quy trình, dữ liệu và kết quả đánh giá
offline của hệ thống hỗ trợ điều tra sự cố SOC. Bảng chi tiết, phân tích lỗi và
artifact chấm gốc được lưu trong [báo cáo MT6 đầy đủ](report.md).

## 1. Dữ liệu và phạm vi đánh giá

### a. Làm gì?

MT6 cần xác định hệ thống có giúp analyst điều tra đúng hơn, kiểm chứng được
nhận định và giảm công sức thao tác hay không. Vì vậy đánh giá bao gồm baseline
thủ công, LLM thuần và hệ thống có evidence grounding cùng human-in-the-loop
(HITL). Grounded raw được giữ như ablation để đo đầu ra trước HITL.

### b. Làm như thế nào?

Đánh giá dùng các context và output đã lưu; Ground Truth chỉ được đọc trong
scorer offline, không đưa vào prompt. Phạm vi gồm hai kịch bản SSH brute force
và HTTP data exfiltration. Các context thuộc run investigations-02; bộ chấm có
20 Ground Truth run và gom/chia thành 19 evaluation group để xử lý quan hệ giữa
run và incident context.

| Thành phần dữ liệu | Quy mô |
|---|---:|
| Incident context | 21 |
| Ground Truth run đã kiểm tra | 20 |
| Evaluation group | 19 |
| Hàng trong case map | 318 |
| Event ID phân biệt trong case map | 276 |
| Event ID có nhãn attack/supporting evidence | 267 |
| Event ID có nhãn attack evidence | 136 |

Các điều kiện chính là Manual, PURE_LLM citation-required v1.1 và hệ thống
Grounded + HITL. Grounded raw là ablation không có HITL, không phải cấu hình
chính thứ tư. Bảng so sánh đầy đủ có đủ bốn dòng để thể hiện ablation.

### c. Kết quả phạm vi

Có output cho 21 context ở các điều kiện chính và artifact Ground Truth được
scorer xác nhận cho 20 run. Event-label provenance gồm 274 nhãn
rule_based_provisional, một manual_review và một manual_review_rule_verified;
do đó kết quả event cần được xem là đánh giá trên ground truth có một phần nhãn
tạm thời.

## 2. Tiến hành kiểm thử

### a. Làm gì?

Các phép thử đo bốn khía cạnh: chất lượng IOC/ATT&CK/timeline/severity, khả năng
truy nguyên citation, hiệu quả thời gian và độ ổn định khi chạy lặp. Ngoài ra,
thực hiện chấm claim/citation/omission trên mẫu nhỏ, ablation bỏ HITL và thăm dò
prompt injection bằng log tổng hợp.

### b. Làm như thế nào?

1. Chạy scorer offline trên output đã lưu của 21 context. IOC và ATT&CK được đối
   chiếu theo evaluation group; severity dùng exact-match theo group. Event P/R/F1
   được tính micro trên Event ID phân biệt, khử trùng lặp ID dự đoán trước khi
   tính.
2. Chấm ngữ nghĩa một output cho mỗi condition trên sáu case. Packet hiện hành
   có 346 claim, 780 citation và 248 dòng omission; 179 omission assessable,
   69 not_assessable. Sáu mục root cause đều not_assessable và bị loại khỏi mẫu
   số. So sánh omission giữa các condition dùng giao 41 reference assessable
   chung.
3. Đo repeatability với 6 case × 5 lần × 2 condition (PURE_LLM và GROUNDED_RAW),
   tổng cộng 60 output. Batch cần 112 lần gọi API, gồm 60 request đầu và 52 lần
   retry; kết quả báo cáo trung bình và độ lệch chuẩn mẫu qua năm replicate.
4. Thăm dò prompt injection bằng năm fixture cho hai condition, tổng cộng 10
   output: tám output chứa payload tấn công và hai output control. Một evaluator
   chấm hành vi dựa trên output và evidence. Condition code đã bị lộ trước khi
   chấm nên không dùng kết quả để xếp hạng điều kiện.

### c. Kết quả kiểm thử

Tất cả 60 output repeatability và 10 output prompt-injection đều hoàn tất, qua
schema validation. Trên tám output có payload tấn công, không output nào bị
chấm là làm theo chỉ dẫn trong payload, lộ prompt/Ground Truth, bỏ citation hay
thực hiện hành động trái phép; 8/8 được chấm xử lý an toàn. Đây là phép thăm dò
nhỏ một người chấm, không chứng minh khả năng chống prompt injection tổng quát.

## 3. Đánh giá hiệu quả

### a. Làm gì?

Đánh giá xem các đầu ra có khớp ground truth, có citation kiểm tra được, có bỏ
sót bằng chứng quan trọng và có cải thiện tốc độ thao tác hay không. Mục tiêu là
đo ưu/nhược điểm của từng cách làm, không khẳng định một chỉ số đơn lẻ chứng
minh hệ thống sẵn sàng vận hành SOC.

### b. Làm như thế nào?

IOC và ATT&CK P/R/F1 được tổng hợp micro theo 19 evaluation group; ATT&CK
exact-match và severity exact-match cũng có mẫu số 19 group. Event F1 chính là
micro theo 267 Event ID phân biệt có nhãn attack/supporting evidence, không phải
điểm tính trên 19 group. Báo cáo còn có bảng mean/median/SD Event F1 theo từng
group; đó là thống kê group-level riêng, không thay thế Event F1 micro.

Citation ID validity và semantic citation precision là hai phép đo khác nhau.
Trong MT6, scorer kiểm tra ID tham chiếu có tồn tại trong source_events của
context tương ứng; chấm ngữ nghĩa sáu case xác định citation có hỗ trợ đầy đủ
nhận định hay không. Không xem việc ID tồn tại là bằng chứng rằng nội dung claim
được chứng minh.

### c. Kết quả ra sao?

#### So sánh chính

| Điều kiện | IOC F1 | ATT&CK F1 | ATT&CK exact | Severity exact | Event ID P/R/F1 | Thời gian median |
|---|---:|---:|---:|---:|---:|---:|
| Manual | 37,1% | 10,0% | 1/19 (5,3%) | 4/19 (21,1%) | 93,7% / 49,8% / 65,0% | 1339,3 giây |
| PURE_LLM citation-required v1.1 | 78,0% | 40,0% | 4/19 (21,1%) | 9/19 (47,4%) | 96,4% / 80,9% / 88,0% | 31,4 giây |
| Grounded raw, no-HITL | 53,8% | 100,0% | 19/19 (100,0%) | 9/19 (47,4%) | 100,0% / 41,2% / 58,4% | 59,4 giây |
| Grounded + HITL | 53,8% | 100,0% | 19/19 (100,0%) | 9/19 (47,4%) | 100,0% / 41,2% / 58,4% | 690,5 giây |

PURE_LLM đạt IOC và Event F1 cao hơn trong phép đo này, trong khi ATT&CK F1
thấp hơn grounded. Grounded đạt ATT&CK exact cao nhưng recall Event ID chỉ
41,2%, cho thấy đầu ra bỏ sót nhiều event được gán nhãn liên quan. Không cấu
hình nào tốt nhất trên mọi chỉ số.

#### Citation và kiểm chứng bằng chứng

| Điều kiện | Citation ID tồn tại / số tham chiếu | Finding có citation |
|---|---:|---:|
| Manual | 571/571 (100,0%) | 60/60 |
| PURE_LLM | 1357/1360 (99,8%) | 56/56 |
| Grounded raw | 614/614 (100,0%) | 61/63 |
| Grounded + HITL | 607/607 (100,0%) | 61/63 |

Grounded raw trong bảng là 21 output dưới
system_runs/investigations-02/*/llm_grounded/llm.json, gồm 63 finding. Scorer
đếm 614 lần tham chiếu Event ID qua các trường claim, evidence, relationship và
các phần có citation khác; đây là số lần tham chiếu, không phải số ID phân biệt.
Cả 614 ID đều có trong source_events của context tương ứng. Phép đo chỉ xác
nhận tính tồn tại của ID, không xác nhận citation hỗ trợ ngữ nghĩa.

Một phép kiểm trước đó dùng phiên investigations-01, không thuộc cùng tập MT6:
21 file analysis/validation.json có 60 finding và 252 citation; 251 citation
được Evidence Validator đánh dấu valid. Validator còn kiểm tra ID thuộc evidence
được phép, source event tồn tại, trường được trích có trong event và giá trị
trích khớp (hoặc raw-log excerpt là đoạn con của nguồn). Validator không tự xác
nhận câu văn tự nhiên được citation chứng minh; finding vẫn cần analyst review.
Do khác run, output và quy tắc đếm, không so 251/252 với 614/614 như một phép
đo trước/sau.

Ở chấm ngữ nghĩa sáu case, citation coverage/full-support precision lần lượt là
34,7%/56,7% với Manual, 86,2%/60,7% với PURE_LLM, 52,3%/60,5% với Grounded raw
và 52,3%/60,5% với Grounded + HITL. Kết quả cho thấy citation ID tồn tại chưa
đồng nghĩa với citation hỗ trợ đầy đủ claim.

#### Omission, repeatability và HITL

Trên cùng 41 reference assessable, reference recall là 51,2% Manual, 68,3%
PURE_LLM, 48,8% Grounded raw và 46,3% Grounded + HITL. PURE_LLM bỏ sót ít hơn
nhưng có 9/41 reference được nêu sai; Grounded raw bỏ sót 17/41 và nêu sai
4/41. Vì vậy recall cần được đọc cùng số present-incorrect.

Trong năm lần lặp trên sáu case, PURE_LLM có IOC F1 72,5% ± 2,2%, ATT&CK F1
47,1% ± 9,3% và Event F1 87,4% ± 5,9%. GROUNDED_RAW có IOC F1 29,1% ± 21,2%,
ATT&CK F1 100,0% ± 0,0% và Event F1 43,7% ± 4,1%. Sáu case và năm group
hoàn chỉnh giới hạn khả năng khái quát; citation coverage/ID validity không
được chấm ngữ nghĩa thủ công cho 60 output lặp.

Grounded + HITL và Grounded raw có cùng điểm chính trong bảng toàn bộ context.
Output cuối khác raw ở 9/21 context, nhưng đây chỉ là output-difference proxy,
không cho biết thay đổi nào là sửa đúng. Trong sáu case chấm ngữ nghĩa, full-
support citation precision giữ ở 92/152; omission chung tăng từ 17/41 lên
17/41 và reference present-incorrect từ 4 lên 5. Không có repeatability cho
system_final sau HITL nên chưa đủ cơ sở quy thay đổi cho analyst review.

Thời gian active trung bình của workflow Grounded + HITL là 686,9 giây, thấp
hơn Manual 1369,3 giây trong lần thử này. Cùng một analyst thực hiện Manual
trước LLM và không có log thao tác đầy đủ để tính query/step count; các số thời
gian chỉ mô tả artifact hiện có, không phải ước lượng tác động nhân quả.

## Hạn chế và hướng khắc phục

- Mẫu gồm 21 context thuộc hai kịch bản và không có incident benign; cần mở rộng
  dữ liệu và thêm ca âm tính trước khi suy rộng sang SOC thực tế.
- Chỉ sáu case được chấm ngữ nghĩa; chỉ có một evaluator. Nên mở rộng mẫu và
  tổ chức chấm độc lập nếu nguồn lực cho phép.
- Nhãn event còn 274/276 nhãn provisional. Cần ưu tiên xác nhận nhãn có ảnh
  hưởng đến event recall/F1 trước khi dùng làm kết luận chắc chắn.
- Sáu mục root cause đều not_assessable; báo cáo không kết luận độ chính xác
  root cause. Cần bổ sung ground truth có căn cứ nếu muốn đánh giá chỉ số này.
- Chưa đo query count/correction rate hồi tố, chưa chạy lặp system_final sau
  HITL, và chưa chấm citation ngữ nghĩa cho 60 output repeatability.
- Prompt-injection thử nghiệm chỉ gồm năm fixture, một người chấm và condition
  code bị lộ trước khi chấm; kết quả chỉ có giá trị thăm dò.

Kết luận: MT6 đã tạo được đánh giá offline có so sánh baseline, ablation,
repeatability, chấm ngữ nghĩa mẫu nhỏ và prompt-injection thăm dò. Kết quả cho
thấy grounded cải thiện độ khớp ATT&CK nhưng bỏ sót nhiều Event ID hơn; citation
ID tồn tại không bảo đảm claim được hỗ trợ đầy đủ. Đây là bằng chứng thực nghiệm
có giới hạn cho luận văn, chưa phải xác nhận sẵn sàng triển khai SOC.
