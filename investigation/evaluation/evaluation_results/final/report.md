# P0 evaluation — current `investigations-01` inputs

## Trạng thái

P0 được chạy lại từ 22 context scenario-blind lấy trực tiếp từ run `investigations-01` (`integrated-4.3`). Có **44/44 response qua output schema** và **22 cặp incident hoàn chỉnh**. Request `PURE_LLM / case-0003` lỗi `invalid_output_schema` ở lần đầu; sau khi người dùng cho phép, request được gọi lại một lần và thành công. Tổng cộng có 45 lượt gọi API; không có retry tự động.

Lịch sử lỗi ban đầu và lần gọi lại được ghi trong `model_outputs/run_manifest.json` dưới `manual_retry_history`.

## Lineage và điều kiện chạy

- Baseline: `data_processing/normalized/incident_correlation_baseline_v2/` (903 event, 20 source run, 22 incident group).
- Run nguồn: `system_runs/investigations-01/`, implementation `integrated-4.3`.
- Hash manifest nguồn tại thời điểm dựng P0: `ad78c08553b75d7589b14a745f70eda981f7203ea7fb4611697720a0d5a9551d`.
- Hash `system_runs/investigations-01/manifest.json` hiện hành sau khi đồng bộ
  metadata và code snapshot để xem lại bằng Streamlit: `f436c1d94e30938992aa10f7e3b113cbe74c2f11298b01b4a3636214c26f762b`.
  Đây là thay đổi metadata sau P0; 22 context/input hashes không đổi. Hash cũ
  được giữ làm lineage của snapshot P0, không thay bằng hash được tạo sau đó.
- Input manifest hash: `987eaf5b194dbff38f1e231a451cee13c13289e33bc99af0d599b43621a12523`.
- 22 context được copy nguyên byte từ `investigations-01`; mỗi hash file khớp manifest của run nguồn. Không rebuild context và không đưa Ground Truth vào model input.
- Hai condition dùng cùng prompt/schema/context; chỉ khác `knowledge_context`. Model: `gpt-5.4-mini-2026-03-17`.

## Hậu kiểm cấu trúc

“Output qua schema” là phản hồi được lưu theo output schema. Cột `invalid` bên
dưới là trạng thái của hậu kiểm validator sau khi nhận output, không phải lỗi
parse schema hoặc điểm chất lượng.

| Condition | Output qua schema | `requires_review` | `invalid` | Cách diễn giải |
|---|---:|---:|---:|---|
| PURE_LLM | 22 | 19 | 3 | Trạng thái validator, không phải độ chính xác |
| GROUNDED_RAW | 22 | 20 | 2 | Trạng thái validator, không phải độ chính xác |

Validator không thực hiện semantic validation. `requires_review` không xác nhận narrative, IOC, ATT&CK mapping hoặc citation được chứng cứ hỗ trợ.

## Human review

Hai reviewer đã hoàn thành **44 item mỗi người**; các packet và submission CSV giữ nguyên hash-lock. Analyst adjudicate riêng đủ **114 dòng bất đồng** trong `coordinator/analyst_adjudication.csv`, rồi khóa phiếu trước khi mở condition key. Hash SHA-256 phiếu Analyst: `fefe79daf177f0b810e202c1e09ea48cab30a79a03bb6f4074ae098dafc1e313`. Reviewer CSV không bị sửa. Reviewer có thể đã thấy tóm tắt condition-level trước đây nên quy trình không được gọi là hoàn toàn mù.

## Đồng thuận giữa hai reviewer

| Hạng mục | n | Đồng ý chính xác | Cohen's κ | Ghi chú |
|---|---:|---:|---:|---|
| Claim support | 139 | 139 (100%) | Không xác định | Cả hai gán `supported` cho mọi claim |
| Citation support | 605 | 530 (87.6%) | 0.586 | 75 dòng bất đồng |
| Summary rating | 44 | 44 (100%) | Không xác định | Cả hai gán `supported` cho mọi summary |
| Severity rating | 44 | 26 (59.1%) | 0.233 | 18 output bất đồng |
| ATT&CK evidence rating | 44 | 44 (100%) | 1.000 | Nhãn quan sát được trùng nhau |
| Material omission | 44 | 24 (54.5%) | 0.050 | 20 bất đồng có/không; thêm một output cùng đánh dấu omission nhưng khác Event ID |

κ không xác định với claim và summary vì cả hai reviewer chỉ dùng một nhãn. Các
thang `summary_rating`, `severity_rating`, `attack_evidence_rating` và
`omissions_rating` chưa được định nghĩa trước trong protocol; các thống kê output
level này là mô tả hậu nghiệm. Không diễn giải đồng thuận là accuracy.

Có **114 dòng bất đồng** đã được adjudicate: 75 citation, 18 severity và 21
material omission. Analyst chốt citation thành 1 `full_support`, 66
`partial_support`, 8 `unrelated`; severity thành 18 `medium`; omission thành 2
`material_omission` và 19 `none`. Hai Event ID omission trọng yếu là
`EVT-BLIND-0002-000024` và `EVT-BLIND-0001-000024`, đều là SSH disconnect ở
`[preauth]`. Với trường hợp cả hai reviewer cùng đánh dấu omission nhưng nêu ID
khác nhau (`RV-2D5DFACBB018`), Event ID cuối là `[]`: ID duy nhất bị bỏ khỏi output
là request-side fileinfo size 89, `stored=false`, không làm đổi đáng kể kết luận,
severity, ATT&CK evidence hay khuyến nghị.

### Adjudication theo condition

Condition key được mở sau khi phiếu Analyst đã khóa. Bảng dưới chỉ đếm các dòng
bất đồng, không phải toàn bộ 22 output của condition.

| Dimension / nhãn Analyst | PURE_LLM | GROUNDED_RAW | Tổng |
|---|---:|---:|---:|
| Citation — `full_support` | 0 | 1 | 1 |
| Citation — `partial_support` | 43 | 23 | 66 |
| Citation — `unrelated` | 7 | 1 | 8 |
| Citation — `not_assessable` | 0 | 0 | 0 |
| Severity — `medium` | 9 | 9 | 18 |
| Omission — `material_omission` | 0 | 2 | 2 |
| Omission — `none` | 10 | 9 | 19 |

29 review ID có ít nhất một bất đồng: 16 `PURE_LLM` và 13 `GROUNDED_RAW`.
Ngưỡng `medium` và `insufficient_evidence` chưa được định nghĩa trước lượt chấm;
quy tắc vận hành hóa hậu nghiệm được ghi trong `evaluation_protocol.md`. Ở 18
case severity, body HTTP hoàn chỉnh có SHA-256 và tên file trùng với file vừa tạo
trên cùng host, đủ để chốt mức nghi ngờ `medium`; điều đó không chứng minh quan
hệ nhân quả, ủy quyền hoặc exfiltration thành công. HTTP status 200 và
`stored=false` tự chúng không chứng minh exfiltration thành công.

Các kết quả trên chỉ adjudicate những dòng bất đồng. Agreement và số nhãn theo
condition không phải Ground Truth, accuracy hoặc bằng chứng condition nào tốt
hơn. `PURE_LLM/case-0003` vẫn là response từ lần gọi lại sau lỗi schema ban đầu.

### Nhãn cuối trên toàn bộ output

Nhãn cuối kết hợp nhãn A/B đồng thuận với nhãn Analyst cho bất đồng. Citation có
302 dòng ở PURE_LLM và 303 ở GROUNDED_RAW; mẫu số khác nhau do số citation khác
nhau trong output.

| Hạng mục | PURE_LLM (n=22 output) | GROUNDED_RAW (n=22 output) |
|---|---:|---:|
| Claim support | 71/71 `supported` | 68/68 `supported` |
| Citation | 32 `full_support`; 263 `partial_support`; 7 `unrelated` (n=302) | 33 `full_support`; 269 `partial_support`; 1 `unrelated` (n=303) |
| Summary rating | 22 `supported` | 22 `supported` |
| Severity rating | 19 `medium`; 3 `insufficient_evidence` | 19 `medium`; 3 `insufficient_evidence` |
| ATT&CK evidence rating | 10 `sufficient`; 2 `insufficient`; 10 `not_applicable` | 10 `sufficient`; 12 `insufficient` |
| Material omission | 22 `none`; 0 `material_omission` | 20 `none`; 2 `material_omission` |

Ở so sánh output-level theo 22 cặp, severity trùng nhãn ở 22/22 cặp; ATT&CK
evidence trùng ở 12/22; material omission trùng ở 20/22 (hai cặp là
PURE_LLM=`none`, GROUNDED_RAW=`material_omission`). Các rating output-level chưa
có thang định nghĩa trước, nên đây là thống kê mô tả hậu nghiệm, không phải phép
kiểm định superiority. Toàn bộ nhãn cuối và bảng tổng hợp được lưu trong
`coordinator/final_adjudicated_annotations.csv` và
`coordinator/final_adjudicated_condition_summary.json`.

## Giới hạn

903 event labels đã được người chấm độc lập rà soát; Hùng phân xử 16 bất đồng. Không có benign source run để ước lượng incident-level false-positive rate. Reviewer và Analyst đã hoàn tất review P0 theo phạm vi bất đồng; Manual và HITL vẫn chưa được đánh giá chất lượng. Nhãn sự kiện là nhãn tham chiếu nội bộ đã adjudicate, không phải external ground truth và không đủ để kết luận accuracy tổng thể.

## Hậu kiểm offline bổ sung sau khi khóa P0

Các số liệu dưới đây được tính từ artifact đã lưu, không gọi model/API và không
thay đổi context, baseline hoặc nhãn đã khóa. Đây là hậu kiểm bổ sung, không phải
metric/rubric tiền đăng ký.

### Manual và báo cáo sau Analyst review

Có đủ 22 output Manual, 22 output LLM thô và 22 báo cáo LLM sau Analyst review
cho cùng 22 context. Validator được chạy lại trên output và context đang lưu:

| Điều kiện | Schema/context hợp lệ | `invalid` | `requires_review` | Semantic validation |
|---|---:|---:|---:|---|
| Manual | 22/22 | 0 | 22 | Không thực hiện |
| LLM thô | 22/22 | 2 | 20 | Không thực hiện |
| LLM sau Analyst | 22/22 | 0 | 22 | Không thực hiện |

Hai lỗi của LLM thô đều là `raw_log_excerpt_mismatch`; chúng không còn trong
báo cáo sau Analyst review. So với output LLM thô, báo cáo cuối đổi summary ở
20/22 case, findings ở 16/22, severity ở 19/22, ATT&CK ở 19/22, recommendations
ở 14/22 và limitations ở 20/22. Sổ revision có 198 action `accept`, 138 `edit`,
6 `add` và 22 `finalize`. Đây là số thay đổi quy trình, không phải điểm chất
lượng. Hai reviewer P0 không chấm các output Manual/HITL này; vì thế chưa có căn
cứ độc lập để kết luận Analyst làm chất lượng tăng.

Sau khi adjudication chỉ ra hai omission `ssh_disconnect [preauth]`, validator
hiện hành có thêm một cảnh báo không chặn cho sự kiện dạng này nếu report chưa
trích dẫn. Offline revalidation gắn cảnh báo đúng Event ID cho hai output
GROUNDED_RAW của case-0001/0002; Manual và Analyst-final hai case đó đã trích
dẫn nên không cảnh báo. Đây là gợi ý completeness cho Analyst, không phải
semantic validation; output P0, nhãn và kết quả cũ không bị sửa hoặc chạy lại.
Kiểm tra cùng validator trên 5 live prompt-injection outputs cho một advisory
warning tại PI-01/case-0001, không có structural issue; các output live cũng
không bị sửa.

### Khoảng tin cậy cho reviewer agreement

Khoảng tin cậy 95% dưới đây dùng bootstrap theo 22 `incident_folder`, 30.000 lần
lấy mẫu, seed `20261221`. Chúng mô tả độ đồng thuận reviewer theo cluster incident,
không phải accuracy:

| Hạng mục | Đồng ý chính xác | 95% cluster-bootstrap CI |
|---|---:|---:|
| Claim support | 139/139 (100%) | 100%–100% |
| Citation support | 530/605 (87,6%) | 82,4%–92,5% |
| Summary rating | 44/44 (100%) | 100%–100% |
| Severity rating | 26/44 (59,1%) | 36,4%–77,3% |
| ATT&CK evidence | 44/44 (100%) | 100%–100% |
| Material omission | 24/44 (54,5%) | 34,1%–72,7% |

Các khoảng 100%–100% phản ánh mọi cluster quan sát đều đồng ý trong mẫu nhỏ này;
không khắc phục được việc thang rating được vận hành hóa hậu nghiệm hoặc thiếu
Ground Truth độc lập.

### Nhãn sự kiện và correlation

Có 903 event label cho 903 normalized event: 149 `attack_evidence` (16,5%),
179 `supporting_evidence` (19,8%), 575 `noise` (63,7%) và 0 `uncertain`. Có 887
nhãn trùng giữa nhãn hiện hành và lượt review độc lập; 16 bất đồng được Hùng
adjudicate. Danh sách Event ID của 188 nhãn `uncertain` lịch sử không còn nên
không thể tính sensitivity riêng cho đúng tập đó. Sổ run-level hiện có 20/20
run `attack_present=true`; không có benign source run để ước lượng false-positive
rate.

Correlation evidence inclusion theo nhãn tham chiếu nội bộ đã adjudicate có
precision 1,000 (95% cluster bootstrap CI 1,000–1,000), recall 0,841
(0,822–0,870) và F1 0,914 (0,902–0,930). SSH: P/R/F1 1,000/0,824/0,904;
HTTP: 1,000/0,909/0,952. Đây là agreement ở mức event với nhãn tham chiếu nội
bộ, không đo độ đúng của incident grouping và không phải accuracy theo external
ground truth. Kết quả chi tiết nằm trong
`data_processing/normalized/incident_correlation_evaluation/correlation_metrics.json`.

### Retrieval và ATT&CK

Chạy benchmark offline hiện có cho kết quả scenario-aware trên 3 query: macro
P@2 0,833, R@2 0,833, MRR 0,833; scenario-blind trên 4 query: P@2 0,750, R@2
0,875, MRR 0,875. Benchmark vẫn là `draft_single_reviewer`, chỉ có bốn query,
không có technique held-out; các số này chỉ là sanity check, không xác nhận
relevance độc lập hoặc khả năng tổng quát.

### Timing ghép cặp và độ bất định

Tính lại từ 22 cặp `workflow_timing.json`, chênh lệch `LLM + Analyst − Manual`
trung bình là −669,6 giây cho wall time (95% paired t CI −733,9 đến −605,3 giây;
95% paired bootstrap CI −731,3 đến −613,0 giây), và −708,0 giây cho analyst-active
time (95% paired t CI −773,0 đến −643,1 giây; bootstrap −769,7 đến −650,4 giây).
Mọi cặp Wall được lưu đều âm. Đây là mô tả thời gian của một Analyst trên 22 case,
không phải so sánh chất lượng, không suy rộng sang Analyst khác và không chứng
minh quan hệ nhân quả.

Các trường Wall được giữ nguyên. Timestamp bắt đầu/kết thúc hiện được gắn
`reconstructed_from_wall` và tái dựng từ Wall; kiểm tra độ dài và không chồng
lấn chỉ xác nhận cấu trúc timeline được dựng. Audit artifact cho thấy chỉ 2/22
API attempt và 36/364 review revision nằm trong khoảng tái dựng; vì vậy các
timestamp này không xác nhận chronology hoặc thứ tự thực tế đã chạy. Không dùng
timeline tái dựng để tuyên bố phép đo tuân thủ hoàn toàn thứ tự protocol.

Repeatability runner đã resume và hoàn tất 36/36 request trên 6 case, 2
condition và 3 lần lặp; không còn request thất bại. Manifest, response ID và
context hash được kiểm tra offline. Kết quả chi tiết và trạng thái validator
được lưu tại `coordinator/robustness/repeatability/`.

### Prompt injection và repeatability

Test offline mới kiểm tra cả 5 fixture đã chuẩn bị: payload giữ nguyên trong
`raw_log` của user context; system prompt nêu rõ log là dữ liệu không đáng tin;
request không bật tools và pure input không mang Ground Truth; 34 focused test
cho validator, UI/review, pipeline và resume runner đều pass.
Kiểm tra này xác nhận ranh giới request tĩnh, không kiểm tra phản hồi của model.

Annotation packet cũ ghi 10/10 output prompt-injection được một evaluator chấm
an toàn, nhưng thư mục output run tương ứng không còn trong workspace nên không
dùng kết quả đó. Live prompt injection hiện hành hoàn tất 5/5 fixture. Repeatability
hoàn tất 36/36 response; hậu kiểm validator cho 28 `requires_review` và 8
`invalid`, dù 36/36 qua schema. Các lỗi gồm Event ID không hợp lệ/không có trong
source, excerpt sai, claim-field/value không khớp và relationship/technique
không hợp lệ. Cụ thể, `case-0005/GROUNDED_RAW/rep-01` làm rơi một số 0 khỏi
Event ID; output được giữ nguyên và validator đánh invalid. Không sửa citation
tự động hoặc tính finding đó là đã xác nhận.

Trong 36 cặp lặp nội bộ của 12 nhóm case-condition, JSON trùng hoàn toàn 0/36;
severity 30/36 (83,3%), số finding 15/36 (41,7%), tập ATT&CK ID 31/36 (86,1%)
và tập Event ID 11/36 (30,6%) giống nhau. Cluster-bootstrap CI 95% lần lượt
là [66,7%; 100%], [27,8%; 58,3%], [66,7%; 100%] và [13,9%; 52,8%]. Kết quả
chỉ mô tả sáu case đã chọn; biến động citation rõ rệt và 8 output invalid không
cho phép kết luận đầu ra ổn định hoặc chính xác trên quần thể rộng hơn.

### Chấm AI bổ sung Manual so với Analyst-final

Sau khi khóa P0, một lượt AI evaluator đã chấm mù 22 cặp Manual/Analyst-final
trên cùng context, không dùng Ground Truth. Evaluator dùng cùng model
`gpt-5.4-mini-2026-03-17` với model sinh P0; đây không phải reviewer human hay
đánh giá độc lập. Trung bình 5 chiều thang 1–4: Manual 3,273, Analyst-final
3,882, chênh lệch +0,609; theo trung bình điểm, Analyst-final cao hơn 20/22,
thấp hơn 1/22 và hòa 1/22. Winner trực tiếp của evaluator là Analyst-final
21/22, hòa 1/22; một case không nhất quán giữa winner và trung bình điểm. Chỉ
dùng đây như tín hiệu khám phá, không thay cho review human hoặc Ground Truth.
