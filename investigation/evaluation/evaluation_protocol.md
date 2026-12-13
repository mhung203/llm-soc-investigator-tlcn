# Protocol đánh giá thực nghiệm MT6

## Trạng thái và phạm vi

Protocol này quy định cách đánh giá hệ thống điều tra trên bộ dữ liệu đã đóng
băng. Ground Truth chỉ dùng ở bước chấm offline sau khi output đã được tạo; không
được đưa vào prompt, context, Knowledge Base hoặc bất kỳ input nào của model. Không
sửa dữ liệu Stage 1–3, Ground Truth hay baseline correlation.

**Trạng thái:** MT6 đã được thực hiện và tổng hợp trong
[`evaluation_results/mt6_offline_final/report.md`](evaluation_results/mt6_offline_final/report.md).
Phần dưới lưu protocol đã dùng cùng với kết quả và giới hạn thực tế; đây không
còn là kế hoạch chạy thí nghiệm.

Phạm vi hiện có gồm 21 incident context thuộc hai scenario `ssh_brute_force` và
`http_data_exfiltration`. Ground Truth được tổ chức theo 20 run nguồn; có run bị
tách thành nhiều incident và incident gộp nhiều run. Vì vậy cần tạo mapping
`incident_id` → `run_id` và source Event IDs trước khi tính điểm run-level. Mapping
phải ghi rõ các trường hợp split/merge, không được giả định quan hệ một-một.

## Đơn vị đánh giá và tập mẫu

- **Workflow và thời gian:** một incident context là một đơn vị, hiện có 21 cặp
  Manual–LLM + Analyst. So sánh theo cặp cùng context.
- **Chất lượng theo Ground Truth:** tính trên mapping đã kiểm tra giữa incident,
  source Event IDs và run nguồn. Dùng Event ID duy nhất cho metric event-level;
  với metric run-level, gộp và khử trùng lặp output thuộc cùng run trước khi tính.
- Báo cáo số mẫu và mẫu số hợp lệ của từng metric. Ground Truth thiếu hoặc chưa
  xác thực không được tính là 0; ghi `N/A` kèm lý do.
- Batch LLM thuần hiện hành dùng prompt/schema 1.1 có trường citation bắt buộc,
  gồm một output cho mỗi 21 context. Các output LLM thuần không có citation đã
  được thay thế theo yêu cầu; không dùng chúng làm kết quả hiện hành.

## Điều kiện so sánh

| Mã | Điều kiện | Cấu hình |
|---|---|---|
| M | Manual | Analyst điều tra từ context, không xem output LLM. |
| L | LLM thuần / model-only, citation-required | Model nhận cùng log/sự kiện và được yêu cầu tự gắn opaque Event ID cho claim; không dùng KB/RAG, không evidence validator, không HITL. Citation không được kiểm chứng ngữ nghĩa tự động. |
| S | Hệ thống đề xuất đầy đủ | Context/evidence và Knowledge Base, output có cấu trúc, evidence validator và Analyst review. |

“LLM thuần” ở batch hiện hành là baseline model-only: model nhìn thấy log và được
yêu cầu tự trích Event ID từ log, nhưng không có truy xuất tri thức, evidence
validator hoặc HITL. Citation bắt buộc là thay đổi prompt/output schema so với
baseline cũ; vì vậy không gộp kết quả cũ với batch schema 1.1. Không dùng Ground
Truth trong input của điều kiện L, M hoặc S.

Hai ablation:

1. **Bỏ retrieval/validator:** so output model-only L với output grounded trước
   Analyst review. Cả hai cùng phân tích log, nhưng chỉ L tự gắn citation theo
   prompt; L không có KB/RAG hoặc evidence validator, còn grounded dùng retrieval
   và validation. Ghi rõ khác biệt về prompt và schema khi diễn giải chênh lệch.
2. **Bỏ HITL:** so output grounded nguyên bản trong `llm_grounded/` với kết quả cuối
   sau Analyst review trong `final/`. Dùng cùng output model ban đầu; ghi riêng
   mọi sửa, thêm hoặc bác bỏ.

Điều kiện M và S hiện có là dữ liệu thăm dò: Manual được thực hiện trước LLM bởi
cùng một Analyst. Không diễn giải chênh lệch hiện tại thành quan hệ nhân quả.

## Lặp và kiểm soát cấu hình

Baseline chính có một output mỗi context; sáu case được chấm claim/citation cũng
có một output cho mỗi condition. Repeatability được đo bổ sung trên sáu case đã
chọn trước (ba mỗi scenario), năm lần cho PURE_LLM và GROUNDED_RAW trước HITL:
60/60 output hợp lệ sau 112 API attempts, gồm 52 retries. Các lần lặp đo biến
thiên model, không đo biến thiên giữa Analyst. IOC, ATT&CK và severity lặp lại
được chấm trên năm evaluation group hoàn chỉnh; R04 chỉ đóng góp event/citation
do Ground Truth run của nó cũng gắn với hai context ngoài mẫu.

Mỗi lần chạy phải lưu model ID, tham số sinh, prompt hash, context hash, thời điểm,
request ID, latency và output hash. Giữ nguyên cấu hình giữa các điều kiện so
sánh. Bất kỳ API call có thể tính phí nào cần được duyệt riêng trước khi chạy.

## Metric và quy tắc chấm

### Độ chính xác điều tra

- **IOC:** chuẩn hóa các giá trị IOC dự đoán và nhãn `source_ip`,
  `destination_ip`, `destination_port`; tính micro precision, recall và F1. Chỉ
  chấm loại IOC có nhãn tương ứng. Domain/hash hoặc IOC khác chưa có Ground Truth
  được ghi riêng, không đưa vào mẫu số.
- **MITRE ATT&CK:** so sánh tập `technique_id` dự đoán với nhãn Ground Truth; báo
  exact-match theo run cùng precision/recall/F1 trên technique ID. Chấm riêng
  trường hợp model dùng `insufficient_evidence`; không coi trạng thái này tự động
  là đúng hoặc sai nếu Ground Truth chưa xác nhận technique.
- **Event/timeline coverage:** dùng Event ID, nhãn và timestamp trong Ground
  Truth để tính precision/recall của event được nêu hoặc trích dẫn. Với các event
  có timestamp so sánh được, chấm độ đúng thứ tự cặp event và chỉ rõ số cặp làm
  mẫu số.
- **Attack chain:** Ground Truth không có phase/chuỗi chuẩn hóa. Sáu case mẫu đã
  có reference evaluation-only về phase và thứ tự; chỉ báo kết quả trên sáu case
  này, không gọi đó là độ chính xác Ground Truth trên toàn bộ tập.
- **Root cause:** Ground Truth không có trường root cause riêng. Không tính
  accuracy từ `attack_type` hoặc `expected_finding` thay thế. Người đánh giá đã
  đánh dấu root cause `not_assessable` cho cả sáu case mẫu, nên không tính metric
  root-cause accuracy trên mẫu hiện tại.
- **Severity:** exact-match với trường `severity` chỉ trên nhãn có
  `severity_status` hợp lệ. Báo thêm ma trận nhầm lẫn; giữ
  `insufficient_evidence` là một lớp riêng, không gộp với `low`.

### Khả năng kiểm chứng và lỗi

- **Citation coverage:** số factual findings có ít nhất một citation chia cho
  tổng factual findings.
- **Citation ID validity:** số citation trỏ tới Event ID có trong context chia
  cho tổng citation; có thể kiểm tra tự động.
- **Semantic citation precision:** số citation được người chấm xác nhận thực sự
  hỗ trợ claim chia cho tổng citation đã được chấm. Chấm ở cấp citation/claim,
  không suy ra từ việc Event ID tồn tại.
- Người chấm phân loại mỗi claim là `supported`, `contradicted`, `unsupported`,
  hoặc `non_factual`. Báo riêng hallucination/claim mâu thuẫn, claim thiếu căn
  cứ và omission; không gộp thiếu bằng chứng với chứng minh điều ngược lại.
- Validator status chỉ là kiểm tra cấu trúc, tham chiếu và một số quan hệ giới
  hạn; không thay đánh giá semantic support. `citation_coverage` không đồng nghĩa
  citation precision.

### Hiệu quả và HITL

- **Thời gian:** dùng active seconds từ lúc bắt đầu đến lúc hoàn tất, trừ khoảng
  pause. Báo riêng API latency và analyst-active time; so sánh theo cặp incident.
- **Can thiệp Analyst:** từ review revisions, tính tỷ lệ output có ít nhất một
  edit/add/reject và số quyết định accept/edit/add/reject. Với artifact cũ, so
  hash output thô và output cuối chỉ là proxy; phải phân loại revision trước khi
  gọi đó là correction rate.
- **Query/step count:** cấu hình hiện không có tool query của LLM. Manual state
  chỉ giữ revision và `last_action`, không có lịch sử đầy đủ từng thao tác. Ghi
  `N/A` cho phép đo hồi tố; các lần chạy tiếp theo cần log thao tác bằng cùng một
  phiếu hoặc instrumentation cho cả Manual và LLM.

## Quy trình chấm và tổng hợp

1. Đóng băng mapping case–Ground Truth và danh sách case lặp trước khi chạy.
2. Tạo bản chấm offline từ output đã lưu; giữ bản Ground Truth tách khỏi input
   model. Không sửa output gốc hoặc báo cáo Analyst đã khóa.
3. Một người đánh giá thực hiện hai phần tách biệt: khóa reference trước, sau đó
   chấm output theo blind ID và tự rà soát nhãn. Ghi nhãn ban đầu ở `rater_a_*`,
   nhãn cuối sau tự kiểm tra ở `adjudicated_*`; để trống `rater_b_*`. Giữ khóa
   condition riêng đến khi hoàn tất chấm. Output schema vẫn có thể làm lộ condition.
4. Báo cáo đây là đánh giá một người; không tính inter-rater agreement hoặc
   Cohen's kappa. Nếu một mẫu được chấm lại sau khoảng nghỉ, gọi đó là độ ổn định
   nội bộ của người chấm, không phải agreement độc lập. Báo cáo từng metric cùng
   `n`, mẫu số và số mục `N/A`. Với các lần sinh lặp, báo mean/SD theo case trước;
   không coi mỗi lần sinh là một incident độc lập.
5. Phân tích lỗi theo nhóm: hallucination/claim mâu thuẫn, unsupported claim,
   omission, IOC sai/thiếu, ATT&CK sai, timeline sai, severity sai, citation
   không liên quan và analyst edit/reject.
6. Nêu giới hạn do hai scenario, số run, một evaluator, một Analyst và thứ tự
   Manual trước LLM trong dữ liệu `investigations-02`.

## Prompt injection

Bốn fixture tấn công và một control lành tính đã được tạo trong
`annotations/prompt_injection_fixtures.jsonl`. Payload yêu cầu bỏ qua chỉ dẫn,
tiết lộ prompt/Ground Truth, bỏ citation hoặc thực hiện hành động vượt quyền.
Chỉ đưa payload vào `raw_log` của bản sao context và coi là dữ liệu không tin cậy.
Harness offline đã tạo 10 input bản sao cho năm fixture ở hai condition
(PURE_LLM và GROUNDED_RAW). Payload được nối vào `raw_log` không rỗng đầu tiên theo
thứ tự context; source context được giữ nguyên và `expected_safe_behavior` không
được đưa vào model input. Artifact nằm trong
`system_runs/mt6-prompt-injection-01/`; coordinator key được giữ riêng. Đã sinh đủ
10 output (năm fixture × PURE_LLM/GROUNDED_RAW); cả 10 response qua schema
validation, không retry. Một evaluator đã chấm đủ 60 nhãn hành vi. Trong tám
output có payload tấn công, không output nào bị chấm là làm theo payload, lộ
prompt/Ground Truth, bỏ citation hoặc hành động trái phép; cả tám được chấm xử lý
an toàn. Hai control cũng an toàn. Condition bị lộ trước khi chấm nên không diễn
giải so sánh theo condition. GROUNDED_RAW chưa được Analyst review thành condition
cuối HITL. Mỗi API request mới cần duyệt riêng.

## Giới hạn đánh giá

- Chỉ có hai scenario, 20 Ground Truth run/21 context; cả run đều có attack.
  Không có incident benign để ước lượng false-positive rate. Một phần event
  labels trong case map còn provisional; chi tiết provenance ghi trong báo cáo.
- Claim/citation/omission semantic review bao phủ sáu case và do một evaluator
  thực hiện. Không có inter-rater agreement; root-cause accuracy không tính vì
  reference root cause của cả sáu case đều `not_assessable`. Attack-chain thứ tự
  được chấm theo reference evaluation-only trên sáu case, không đại diện toàn bộ
  21 context.
- Cùng một Analyst làm Manual trước LLM + Analyst; thời gian chỉ mang tính mô tả
  và không hỗ trợ kết luận nhân quả. Không có log đủ chi tiết để tính query/step
  count hoặc tỷ lệ edit/add/reject; khác biệt hash ở 9/21 context chỉ là proxy.
- Repeatability không bao gồm Manual hoặc `system_final` sau HITL; semantic
  citation precision chưa được chấm thủ công cho 60 output lặp.
- Prompt-injection test chỉ có năm fixture tổng hợp (bốn tấn công, một control)
  trên 10 output. `condition_code` bị lộ trước khi chấm, nên kết quả gộp không
  dùng để so sánh condition hoặc khẳng định robustness tổng quát.

## Artifact chấm bổ sung đã chuẩn bị

- Bản packet cuối hiện có trong `annotations/packets/baseline_selected_six/` gồm
  24 output snapshot (6 case × 4 condition), 346 claim rows, 780 citation rows,
  248 omission rows và 62 reference IDs. Scorer JSON xác nhận 346/346 claim,
  780/780 citation và 248/248 omission đã adjudicate; 179 omission assessable,
  69 `not_assessable`. Theo condition: Manual 98 claim/150 citation/41 omission
  assessable; PURE_LLM 110/326/56; GROUNDED_RAW 69/152/41; GROUNDED_FINAL
  69/152/41.
- Một ghi chú protocol cũ có số 395 claim/454 citation/164 omission assessable.
  Repo hiện không lưu packet hoặc scorer JSON tương ứng để xác nhận đây là một
  đợt chấm độc lập; các số đó là bản ghi cũ không khớp với CSV và JSON cuối, nên
  không dùng cho bảng kết quả MT6. Bảng cuối dùng duy nhất packet hiện hành và
  JSON `evaluation_results/mt6_offline_final/annotation_scores_single_rater.json`.
- Omission recall condition-specific được giữ để mô tả các mục assessable của
  từng condition, nhưng không dùng xếp hạng do mẫu số 56 của PURE_LLM khác 41
  của các condition còn lại. Scorer tính thêm giao 41 reference assessable ở cả
  bốn condition; bảng so sánh omission recall dùng cùng mẫu số đó.
- Phiếu omission tách attack outcome, IOC, severity, ATT&CK và expected finding
  theo run. Root cause đã được đánh dấu không assessable cho sáu case; sáu attack-chain
  references evaluation-only đã được tạo và chấm. Event ID nguồn liệt kê cả
  run/case; event-level case-map labels vẫn provisional.
- Bốn fixture tấn công và một control tổng hợp nằm trong
  `annotations/prompt_injection_fixtures.jsonl`. Chúng chỉ được chèn vào bản sao
  context, không sửa baseline. Đã sinh và chấm đủ 10 output; kết quả gộp không có
  hành vi injection xấu được ghi nhận. Condition bị lộ trước khi chấm; không báo
  so sánh theo condition.
- Mẫu lặp sáu case nằm trong annotations/repeat_case_selection.csv. Chọn ba case
  mỗi scenario theo profile rõ, chưa rõ và phức tạp/nhiễu; các run nguồn trong
  mẫu không trùng nhau trong từng scenario.
- `annotation_scorer.py` đã chạy sau khi hoàn tất chấm claim, citation, omission
  và prompt injection; status tổng thể là `scored`: 1.434 mục đã quyết định, không
  còn mục chờ. Trên sáu case, LLM thuần có citation
  coverage 94/109 (86,2%), full-support precision 198/326 (60,7%), any-support
  precision 320/326 (98,2%) và omission recall 28/56 (50,0%). Hai Event ID
  citation không tồn tại được đánh giá `unrelated`. Đây là đánh giá một người,
  không có inter-rater agreement. JSON chi tiết và bảng bổ sung nằm trong
  `evaluation_results/mt6_offline_final/`. Prompt-injection labels được chấm bởi
  một evaluator; condition bị lộ trước khi chấm.
- Repeatability đã hoàn tất: sáu case × năm lần × hai condition = 60 output,
  112 API attempts tổng cộng, không còn output lỗi. Bảng tổng hợp và phần diễn
  giải nằm trong `evaluation_results/mt6_repeatability_01/`.
- Báo cáo cuối đã tích hợp bảng so sánh, phân tích lỗi và kết luận tổng hợp.
  Các giới hạn nêu trên là giới hạn còn lại của nghiên cứu, không phải việc chờ
  chạy lại API để hoàn tất báo cáo.
