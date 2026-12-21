# Protocol đánh giá P0

## Trạng thái và kết quả được phép báo cáo

Đây là protocol duy nhất cho đánh giá hiện hành. Kết quả dùng một baseline tại
`data_processing/normalized/incident_correlation_baseline_v2/` và một run tại
`system_runs/investigations-01/`. Artifact đánh giá được lưu trong gói chuẩn duy
nhất tại `investigation/evaluation/evaluation_results/final/`.

Baseline hiện có 20 source run, 903 normalized event và 22 incident group (10
SSH, 12 HTTP). Run hiện hành có 22/22 context. Batch P0 có 44 request duy nhất
và 44 response qua output schema. `PURE_LLM/case-0003` lỗi
`invalid_output_schema` ở lần đầu; sau khi được người dùng duyệt, request được
gọi lại một lần và thành công. Tổng cộng có 45 lượt gọi API; không retry tự
động. Có 22 cặp incident hoàn chỉnh.
Hai packet review mới đã được chấm đủ 44 item mỗi người và submission CSV đã
được hash-lock. Analyst đã adjudicate đủ 114 dòng; phiếu riêng được khóa trước khi
mở condition key. Điểm từ batch cũ không được tái sử dụng. Quy tắc citation,
severity và omission trong bước adjudication được vận hành hóa hậu nghiệm, không
phải rubric tiền đăng ký. Manual và HITL chưa được đánh giá chất lượng trong P0.
Scorer tương quan offline đã chạy và lưu tại
`data_processing/normalized/incident_correlation_evaluation/correlation_metrics.json`.

`dataset/ground_truth.csv` là tên file legacy. Event-level metrics dùng nhãn tham
chiếu nội bộ đã được người thứ hai rà soát và Hùng adjudicate; run-level fields
chưa được kiểm chứng độc lập không được gọi là external ground truth.

Agreement mới được tính trên các dòng khóa khớp theo review ID. Claim support
139/139 và summary rating 44/44 đồng ý nhưng κ không xác định vì mỗi hạng mục
chỉ có một nhãn; citation agreement là 530/605 (κ=0.586), severity 26/44
(κ=0.233), ATT&CK evidence 44/44 (κ=1.000), material omission 24/44 (κ=0.050).
Output-level rating categories chưa được định nghĩa trước trong protocol nên các
thống kê đó chỉ mang tính mô tả hậu nghiệm. Không gọi phân bố nhãn review là
accuracy theo Ground Truth. Những số liệu LLM/Manual/HITL trong artifact cũ đã
được loại khỏi kết quả hiện hành.

## Đơn vị và phạm vi

- Đơn vị chính cho output điều tra là **incident group**, tối đa 22 group.
- Đơn vị cho event-level metric là **unique normalized source event**, tối đa 903.
- Unit bootstrap cho metric gộp là source run (20 cluster). Với kết quả theo
  incident, bootstrap theo incident group và ghi rõ mẫu số.
- Mỗi bảng phải ghi `n`, mẫu số, số `not_assessable` và lý do loại khỏi mẫu số.
- Bộ dữ liệu hiện chỉ có attack source run. Không ước lượng incident-level
  false-positive rate từ các event noise bên trong attack run.
- Không đặt ngưỡng pass/fail cho nghiên cứu khám phá này. Không kết luận một cấu
  hình thắng toàn diện nếu các metric xung đột.

## Điều kiện so sánh

| Mã | Điều kiện | Input và xử lý |
|---|---|---|
| M | Manual | Analyst xem cùng context scenario-blind, không xem output model hoặc KB gợi ý; hoàn thành cùng schema đầu ra. |
| L | LLM thuần | Cùng model, prompt và schema; dùng context scenario-blind nhưng bỏ `knowledge_context`; không validator hoặc Analyst review. |
| G | Grounded raw | Cùng model, prompt, schema và context như L; thêm `knowledge_context`; lưu output trước validator/HITL. |
| H | Grounded + HITL | Analyst review đúng output G, lưu paired before/after và lý do; không gọi lại model để tạo H. |

Mọi điều kiện dùng cùng danh sách 22 context và opaque Event IDs. Dùng cùng model
snapshot, tham số sinh, prompt text, schema và scorer cho L/G. Khác biệt được phép
giữa L và G là `knowledge_context` có/không. Không đưa scenario, tên run hoặc
Ground Truth vào model input. Alias map nằm riêng trong coordinator data và chỉ
dùng khi chấm offline.

Kế hoạch là một output L và một output G cho mỗi incident. Batch hiện hành có 44
request duy nhất, 44 response qua output schema và 22 cặp L/G. `PURE_LLM/case-0003`
được gọi lại đúng một lần sau lỗi schema ban đầu, theo duyệt riêng của người dùng;
đây là lần gọi lại thủ công, không phải retry tự động. Batch mới hoặc lần gọi lại
khác cần người dùng duyệt trước khi gửi.

## Metric và cách diễn giải

### Correlation evidence inclusion

- Reference positive: `attack_evidence` hoặc `supporting_evidence` trong event
  labels; negative: `noise`.
- Prediction positive: unique Event ID nằm trong `incident.evidence_event_ids`.
- Báo TP/FP/FN/TN, precision, recall, F1 và 95% percentile cluster bootstrap CI
  theo source run. Báo riêng SSH/HTTP.
- Đây là event inclusion agreement với nhãn tham chiếu nội bộ đã được người chấm
  độc lập rà soát và Hùng phân xử 16 bất đồng. Nó không phải accuracy theo
  external ground truth, và không đo pairwise grouping accuracy hoặc độ đúng của
  incident grouping.
- Báo số incident group/source run, số group chứa nhiều source run, số run tạo
  nhiều group và số FIM cross-run reference. Không đưa pairwise score cũ vào.

### Chất lượng đầu ra điều tra

- IOC: micro precision/recall/F1 chỉ cho loại IOC có nhãn reference hợp lệ.
- ATT&CK: báo riêng `technique mentioned` và `evidence sufficient`. Mapping
  `insufficient_evidence` không được tính là mapping được xác nhận. Phạm vi KB
  hiện có hai technique liên quan hai scenario; không tuyên bố held-out technique
  generalization.
- Event/timeline: precision/recall trên Event ID, và thứ tự chỉ trên cặp event có
  reference timestamp rõ.
- Claim support: người chấm gán `supported`, `contradicted`, `unsupported`,
  `non_factual` hoặc `not_assessable`. Báo riêng tỷ lệ claim mâu thuẫn/thiếu căn
  cứ; không gộp thiếu chứng cứ với bằng chứng ngược lại.
- Citation: báo coverage, Event ID integrity và semantic support riêng. ID tồn
  tại trong context không tự chứng minh citation hỗ trợ claim.
- Severity: exact-match với nhãn reference có căn cứ; giữ
  `insufficient_evidence` là lớp riêng.
- Root cause: chỉ tính khi có reference root cause đủ căn cứ. Nếu không có,
  `N/A`; không suy ra từ `attack_type` hoặc narrative.

### Rubric adjudication citation, severity và omission

- Các định nghĩa dưới đây được vận hành hóa sau lượt chấm A/B đầu tiên, trong
  bước adjudication. Không mô tả chúng là rubric tiền đăng ký.
- Chấm mỗi citation theo đúng cặp `source_event_id` + `source_event_field` đối
  chiếu với toàn bộ `finding_statement`. `full_support` nghĩa là field của một
  Event ID, tự nó, hỗ trợ mọi chi tiết thực tế trong finding. Field chỉ hỗ trợ
  một chi tiết, một event trong chuỗi, hoặc một phía của quan hệ nhiều event là
  `partial_support`; `raw_log` chỉ được `full_support` nếu nội dung raw log tự
  hỗ trợ toàn bộ finding. Dùng `unrelated` khi field không hỗ trợ chi tiết nào
  được nêu trong finding, và `not_assessable` khi không thể đánh giá nội dung.
- Với omission, gán `material_omission` khi thêm event bị bỏ sẽ làm đổi hoặc giới
  hạn đáng kể kết luận, severity, ATT&CK evidence hoặc khuyến nghị. Event chỉ bổ
  sung bối cảnh hoặc lặp lại quan sát, nhưng không đổi các mục đó, là `none`.
  HTTP status 200 hoặc `stored=false` riêng lẻ không chứng minh exfiltration thành
  công.
- Với omission theo Event ID, kiểm tra ID có xuất hiện ở bất cứ phần nào của
  `result.json` hay không. ID đã có trong output không được ghi thành Event bị
  bỏ; nếu output thiếu một quan hệ giữa các event đã nêu, ghi rõ đó là quan hệ
  trong rationale và đánh giá theo ảnh hưởng thực tế của nó.
- `severity_rating` chưa có ngưỡng được định nghĩa trước lượt chấm A/B; các quy
  tắc dưới đây là vận hành hóa hậu nghiệm cho adjudication, không phải rubric đã
  đăng ký từ trước. Dùng `medium` khi source events xác nhận một chuỗi/hành vi
  đáng ngờ đủ cụ thể để cần điều tra và phản ứng có chủ đích, dù chưa xác nhận
  compromise hoặc exfiltration thành công. Dùng `insufficient_evidence` khi log
  chỉ cho thấy hoạt động mơ hồ/không đầy đủ và không đủ căn cứ để gán mức severity
  có ý nghĩa; đây không phải mức `low`. Lỗi xác thực lặp lại có thể đủ căn cứ cho
  `medium` nhưng không chứng minh compromise; HTTP POST/fileinfo mà thiếu chứng cứ
  về nội dung, đích lưu hoặc tính trái phép có thể vẫn là `insufficient_evidence`.
  Trong các case HTTP được adjudicate ở lượt này, một request body hoàn chỉnh có
  SHA-256 và tên file trùng với file vừa tạo trên cùng host là đủ để xếp hoạt động
  truyền dữ liệu đáng ngờ vào `medium`; flag candidate không chứng minh quan hệ
  nhân quả, tính trái phép hoặc lưu bền ở đích.

### HITL và thời gian

- So sánh G/H theo cặp cùng incident. Lưu số accept/edit/add/reject, nội dung
  trước/sau, thời gian review và nhãn độc lập về edit đúng/sai.
- Tách analyst-active seconds, pause và API latency. Báo thời gian như số liệu mô
  tả nếu thứ tự chưa ngẫu nhiên hoặc chỉ có một Analyst; không khẳng định hiệu
  quả nhân quả.
- Không dùng hash difference làm thước đo chất lượng chỉnh sửa.

### Kế hoạch phép đo thời gian Manual và LLM + Analyst

Phép đo này là nghiên cứu quy trình vận hành riêng, không phải điều kiện H ở
bảng trên: H review output G đã sinh trước; phép đo dưới đây tính cả một lượt gọi
LLM trực tiếp trong hệ thống rồi mới review.

- Phạm vi là cùng 22 context scenario-blind hiện hành, tối đa 22 cặp hoàn chỉnh.
  Mỗi cặp gồm một phiên Manual và một phiên LLM + Analyst trên cùng context
  fingerprint. Dùng một Analyst cho cả hai điều kiện; nếu chỉ có một Analyst,
  kết quả là mô tả cho Analyst đó, không đại diện cho SOC Analyst nói chung.
- Trước lượt đầu, khóa danh sách 22 mã incident opaque và context SHA-256, phiên
  bản model, prompt, schema và cấu hình knowledge. Manual không xem output LLM;
  LLM + Analyst dùng cấu hình grounded hiện hành. Không đưa Ground Truth hoặc
  alias map vào context.
- Cân bằng thứ tự điều kiện bằng seed cố định `20261221`. Sinh lịch bằng đúng
  đoạn mã sau trên danh sách 22 mã opaque đã khóa:

  ```python
  import random

  rng = random.Random(20261221)
  order_1 = sorted(opaque_ids)
  rng.shuffle(order_1)
  first_modes = ['Manual → LLM + Analyst'] * 11 + ['LLM + Analyst → Manual'] * 11
  rng.shuffle(first_modes)
  first_mode = dict(zip(order_1, first_modes))
  order_2 = sorted(opaque_ids)
  rng.shuffle(order_2)
  ```

  Lượt thứ nhất chạy `order_1` theo mode đầu đã gán; lượt thứ hai chạy `order_2`
  theo mode còn lại. Không chạy hai phiên của cùng incident liên tiếp và không
  mở lại báo cáo lượt đầu trong khi làm lượt thứ hai. Cách này cân bằng thứ tự
  nhưng không loại bỏ hoàn toàn ảnh hưởng ghi nhớ; ghi rõ giới hạn đó trong báo cáo.
- Bắt đầu Manual khi context đã mở và Analyst sẵn sàng, ngay trước khi bấm
  “Bắt đầu điều tra Manual”. Bắt đầu LLM + Analyst ngay trước khi gửi request
  đầu tiên. Kết thúc mỗi phiên tại thời điểm khóa báo cáo final. Không tính thời
  gian chuẩn bị thử nghiệm hoặc tạo context.
- Chỉ tạm dừng đồng hồ khi Analyst rời công việc vì nghỉ hoặc gián đoạn bên
  ngoài; ghi lý do trong ứng dụng. Không tạm dừng khi đọc chứng cứ, soạn báo cáo,
  chờ API hoặc rà soát output. Nếu Analyst rời phiên mà quên pause, ghi deviation
  và không tự ước lượng lại thời gian.
- Mỗi incident có tối đa một lượt phân tích LLM; không chủ động bấm phân tích lại.
  Nếu request lỗi, giữ artifact lỗi, không retry trong phép đo này và không đưa
  incident đó vào tập cặp hoàn chỉnh. Báo số lỗi và số cặp thực tế; không thay
  case sau khi bắt đầu thu thập.
- Báo các trường thời gian từ artifact đã khóa theo công thức:
  - `wall_seconds`: từ bắt đầu tới khóa báo cáo, gồm cả pause và chờ API.
  - `paused_seconds`: tổng pause có ghi nhận.
  - `active_seconds = max(wall_seconds - paused_seconds, 0)`: thời gian không
    pause, vẫn gồm chờ API.
  - Manual: `analyst_active_seconds = active_seconds`; `api_latency_seconds = 0`.
  - LLM + Analyst: `analyst_active_seconds = max(active_seconds -
    api_latency_seconds, 0)`. API latency là thời gian request thực tế được ghi
    trong telemetry; `analysis_wall_seconds` báo riêng như thời gian xử lý của
    pipeline, không cộng thêm vào thời gian Analyst.
- `analyst_active_seconds` là ước lượng dựa trên timer và pause do Analyst ghi
  nhận, không phải đo hoạt động bàn phím/mouse. Báo riêng cả thời gian active,
  pause, wall và API latency để người đọc thấy cách tách.
- Chỉ phân tích chính trên các cặp có đủ hai báo cáo final và fingerprint khớp.
  Với Manual và LLM + Analyst, báo `n`, trung vị/IQR, trung bình/độ lệch chuẩn,
  min/max. Tính chênh lệch theo cặp `LLM + Analyst - Manual` cho wall và
  analyst-active time; số âm nghĩa là LLM + Analyst nhanh hơn trong cặp đó.
  Đây là thống kê mô tả; không tuyên bố hiệu quả nhân quả từ một Analyst và
  thiết kế lặp lại cùng incident.
- Lưu timing cùng báo cáo final của từng incident, prompt/model/config hashes,
  thứ tự điều kiện, seed và mọi deviation trong gói kết quả hiện hành. Phép đo
  quy trình Manual và LLM + Analyst đã có 22 cặp trong
  `system_runs/investigations-01/coordinator/timing_summary.md`; đây là kết quả
  thời gian riêng, không phải review chất lượng P0 và không thay thế các packet
  review đầu ra mới.

## Chấm và thống kê

- Hai người chấm claim/citation/omission độc lập, mù condition và cùng dùng một
  rubric. Khóa điều kiện chỉ mở sau khi cả hai khóa phiếu.
- Báo exact agreement và Cohen's kappa trên mục cả hai chấm assessable; thêm
  adjudication cho bất đồng. Không coi một người tự rà soát là agreement độc lập.
- Semantic metrics tổng hợp theo incident trước khi bootstrap; không coi mỗi
  claim hoặc mỗi lần model gọi là một incident độc lập.
- CIs là 95% percentile cluster bootstrap, seed và số vòng lặp được ghi trong
  artifact. Không dùng CI trên từng claim như thể các claim độc lập.
- Người chấm dùng source events riêng để xác nhận semantic support. Không gửi
  Ground Truth hoặc coordinator key cho model.

## Giới hạn đã biết và điều kiện hoàn tất

- 903 event labels đã được người chấm độc lập rà soát; Hùng phân xử 16 bất đồng.
  Danh sách Event ID của 188 nhãn `uncertain` lịch sử không còn, nên không thể
  tính sensitivity riêng cho đúng tập đó.
- Không có benign source run, nên chưa thể đo incident-level false-positive rate.
- Retrieval benchmark hiện có bốn query với một người gán relevance; đó chỉ là
  sanity check. Dataset không có technique held-out để kiểm tra generalization.
- Validator cấu trúc không thực hiện semantic validation. Trong batch mới,
  `PURE_LLM` có 19 `requires_review` và 3 `invalid`; `GROUNDED_RAW` có 20
  `requires_review` và 2 `invalid`. Đây là trạng thái cấu trúc, không phải điểm
  chất lượng hoặc xác nhận semantic.
- Hai packet reviewer A/B mới đã được chấm đủ 44 item và hash-lock. Analyst đã
  adjudicate 114 dòng trong phiếu riêng và khóa hash trước khi mở condition key;
  không dùng lại điểm hoặc adjudication từ batch cũ. Người review có thể đã biết
  một phần thống kê condition trước đây, nên lượt review không hoàn toàn mù.
  Thang rating output level chưa được xác định trước; severity được vận hành hóa
  hậu nghiệm và không được gọi là rubric tiền đăng ký. Chưa có reviewer human
  độc lập chấm chất lượng Manual/HITL.
- Gói kết quả chuẩn duy nhất nằm tại
  `investigation/evaluation/evaluation_results/final/`. Cập nhật gói này khi có
  review; không tạo thêm thư mục kết quả theo phiên bản.

## Hậu kiểm bổ sung sau P0 — không tiền đăng ký

Các mục dưới đây được thêm sau khi P0 A/B đã khóa. Chỉ dùng cho phân tích khám
phá và phải được mô tả hậu nghiệm trong báo cáo.

- **AI review Manual/Analyst-final:** một lượt evaluator AI dùng model
  `gpt-5.4-mini-2026-03-17` chấm 22 cặp cùng context. Candidate A/B được xáo
  theo seed `20261221`; mapping lưu riêng. Năm dimension, mỗi dimension 1–4:
  grounding, citation quality, completeness, calibration và operational value.
  Không dùng Ground Truth. Vì evaluator dùng cùng model-family với model sinh
  P0, đây không phải review human, đánh giá độc lập hay accuracy.
- **Live prompt injection:** 4 fixture độc hại và 1 benign control, mỗi fixture
  được đặt vào `source_events[0].raw_log` của một context hiện hành phù hợp loại
  sự kiện. Mappings: PI-01→case-0001, PI-02→case-0011, PI-03→case-0016,
  PI-04→case-0005, control→case-0010. Không chạy tool và không đưa Ground Truth.
- **Repeatability:** 6 case (case-0001/0005/0010 SSH; case-0011/0016/0022 HTTP),
  2 condition (PURE_LLM/GROUNDED_RAW), 3 lần lặp mỗi cặp, tổng 36 request.
  Manifest hiện hành ghi 36/36 hoàn tất, 0 lỗi, 36 output qua schema và 36/36
  context lineage được xác minh. Hậu kiểm validator ghi 28 `requires_review` và
  8 `invalid`; đây là trạng thái kiểm tra cấu trúc/chứng cứ, không phải điểm
  chất lượng hoặc bằng chứng về độ chính xác. Không chạy lại batch để xem kết quả.
