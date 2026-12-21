# Hướng dẫn chạy SOC Investigation

Tài liệu này dành cho người đã cài môi trường theo [README gốc](../README.md).
Chạy các lệnh tại thư mục gốc repo. CLI và Streamlit dùng chung pipeline trong
`soc/pipeline.py`, review trong `soc/review.py` và báo cáo trong `soc/reporting.py`.

## Các cách sử dụng

- **Streamlit:** giao diện Analyst, xem hàng đợi, timeline, Event ID, source event,
  quy trình Manual và LLM + Analyst.
- **CLI:** chuẩn bị phiên, điều tra một incident, xem kết quả, ghi quyết định và
  khóa báo cáo cuối.
- **Đánh giá offline:** công cụ nghiên cứu tách khỏi runtime SOC; trạng thái
  script và artifact hiện hành nằm trong
  [`investigation/evaluation/README.md`](../investigation/evaluation/README.md).

Chạy giao diện local:

```bash
.venv/bin/python run_streamlit.py
```

Ứng dụng nhận thư mục `system_runs/` trong repo hiện tại làm nơi lưu phiên. Nếu
chạy trên máy chủ, đường dẫn log nhập vào phải tồn tại trên chính máy chủ đó. UI
không nhận tệp trực tiếp từ trình duyệt.

## Chọn nguồn incident

### Snapshot baseline được cấp riêng

```bash
.venv/bin/python -B -m soc incidents
.venv/bin/python -B -m soc prepare --top-k 2
```

Luồng hiện hành đọc `data_processing/normalized/incident_correlation_baseline_v2/`,
gồm `incidents.json`, 20 tập `classified_events.jsonl` và các source log tương
ứng. Baseline v2 được dựng lại từ log nguồn bằng lệnh:

```bash
.venv/bin/python -B -m scripts.rebuild_versioned_baseline
```

Baseline đang dùng là bản 22 incident duy nhất tại thư mục trên. Lệnh chỉ đọc
`alerts.json`, `archives.json` và `suricata_eve.json`; không đọc event labels
hoặc Ground Truth. Nó từ chối ghi đè baseline đã tồn tại.

Mỗi lần `prepare` tạo đúng một context ẩn nhãn cho mỗi incident, đặt trong
`case-0001`, `case-0002`, ... . Luồng Manual, LLM và gói input đánh giá đọc cùng
context này; không dựng lại context lần hai từ baseline. Alias map nằm riêng
dưới `coordinator/scenario_blind_aliases/` để phục vụ đối chiếu ngoại tuyến.

### Nhập log mới vào phiên riêng

CLI yêu cầu thư mục log, scenario và mã nguồn do operator chọn:

```bash
.venv/bin/python -B -m soc prepare \
  --input-dir /duong/dan/toi/logs \
  --scenario http_data_exfiltration \
  --run-id DEMO-EX-001 \
  --objective "Xác minh nội dung tệp, kết quả truyền và chứng cứ trái chiều"
```

Tên tệp được nhận diện chính xác. Mỗi dòng phải là một JSON object riêng (JSONL):

- SSH: `alerts.json` hoặc `archives.json` từ Wazuh; có thể có cả hai.
- HTTP: bắt buộc `suricata_eve.json` từ Suricata; có thể kèm log Wazuh.
- PCAP tùy chọn: `traffic.pcap` hoặc `ex001.pcap` trong cùng thư mục. Nếu có cả
  hai, enrichment đánh dấu capture mơ hồ và không tự chọn một tệp.

Wazuh record cần các trường nguồn mà parser dùng, gồm `full_log`, `timestamp`,
`agent`, `rule` và `data` khi có. Suricata dùng các JSON record trong EVE JSONL.
Nếu có dòng không parse được, pipeline dừng và lưu `data_quality.json` trong phiên
lỗi để operator rà soát. Không coi thiếu nguồn là không có hoạt động.

Có thể nhập log mới từ sidebar **Tạo phiên điều tra → Nhập log mới**. Chọn đúng
scenario, nhập đường dẫn trên máy chạy app và mã run; xác nhận trước khi xử lý.
Log được sao chép vào `system_runs/` và không ghi đè baseline. Hãy bảo vệ thư mục
phiên như dữ liệu log gốc vì artifact có thể chứa raw log.

Cả hai cách chuẩn bị đều tạo context và báo cáo ban đầu, **không gọi model**. CLI in
đường dẫn phiên, ví dụ `system_runs/http-log-import-demo-ex-001-01`. Dùng đúng đường
dẫn đó cho các bước sau:

```bash
.venv/bin/python -B -m soc show "$RUN_DIR" --incident "$INCIDENT_ID"
.venv/bin/python -B -m soc show "$RUN_DIR" --incident "$INCIDENT_ID" --event-id "$EVENT_ID"
```

Tên hiển thị incident, ID incident và Event ID có thể xem trong giao diện hoặc
các `context.json` của phiên. Liệt kê incident của baseline bằng `soc incidents`
chỉ khi snapshot baseline đã cài.

## Cấu hình API key và gọi LLM

Luồng grounded đọc `OPENAI_API_KEY` từ biến môi trường hoặc file riêng của tài
khoản Linux. Thiết lập file riêng bằng lệnh sau; key được nhập ẩn và không in ra:

```bash
.venv/bin/python scripts/configure_api_key.py
```

File được lưu tại `~/.config/llm-soc/openai_api_key`, thư mục quyền `0700`, file
quyền `0600`. Đây là file văn bản thường được bảo vệ bằng quyền hệ điều hành,
không phải kho mã hóa. Không commit hoặc chia sẻ file này.

Chỉ chạy phân tích khi đã có key, đã rà soát context và được phép gửi log tới
OpenAI. Mỗi lần gọi CLI dưới đây gửi **một request có thể tính phí** cho đúng một
incident, không tự retry; giới hạn output là 25.000 token:

```bash
.venv/bin/python -B -m soc investigate "$RUN_DIR" \
  --incident "$INCIDENT_ID" --live
```

Trong UI, thao tác này nằm ở quy trình **LLM + Analyst** và cần xác nhận trước khi
gửi. Chỉ xem/tìm source event, chuyển tab hoặc chuẩn bị context không gọi API.
Có thể nhập kết quả đã lưu qua `--result-file FILE.json` mà không gọi API, nhưng
file phải đúng schema và thuộc context hiện tại; kết quả cũ không được tự coi là
suy luận cho context mới.

## Analyst review và báo cáo cuối

CLI xem trạng thái mà không gọi API:

```bash
.venv/bin/python -B -m soc review "$RUN_DIR" --incident "$INCIDENT_ID"
```

Chấp nhận một finding sau khi Analyst đã kiểm tra chứng cứ:

```bash
.venv/bin/python -B -m soc review "$RUN_DIR" \
  --incident "$INCIDENT_ID" --action accept --finding F001 \
  --analyst "TEN_ANALYST" --reason "Đã đối chiếu source Event ID"
```

Các action gồm `accept`, `edit`, `reject`, `add`; `edit` và `add` nhận JSON qua
`--file FILE.json`. Có thể chọn finding bằng `--finding` hoặc section bằng
`--section`. UI cung cấp biểu mẫu Manual/LLM + Analyst và phù hợp hơn khi tạo
báo cáo thủ công.

Khóa báo cáo cuối sau khi xử lý các lỗi validation:

```bash
.venv/bin/python -B -m soc finalize "$RUN_DIR" \
  --incident "$INCIDENT_ID" --analyst "TEN_ANALYST" \
  --reason "Đã hoàn tất rà soát chứng cứ"
```

Đọc báo cáo đã khóa bằng `soc show ... --final`. Finalize chặn lỗi trạng thái,
schema, citation và quan hệ chứng cứ; Analyst vẫn phải đánh giá ngữ nghĩa. Báo
cáo cuối là quyết định đã ghi nhận của Analyst, không phải Ground Truth.

## Artifact, phiên cũ và giới hạn

Mỗi phiên giữ manifest, context, source events, kiểm tra chất lượng, báo cáo và
các quyết định Analyst trong `system_runs/<run>/`. Phân tích LLM còn lưu response,
attempt, validation và telemetry. Không commit thư mục phiên nếu chưa rà soát
quyền chia sẻ và dữ liệu bên trong.

Mã hiện tại chỉ cho phân tích/review tiếp các phiên `integrated-4.3` có snapshot
khớp. Phiên `integrated-4.2`, `integrated-4.1`, `integrated-4.0` và `integrated-3.0` được giữ để
đọc; hãy tạo phiên mới nếu cần
chạy lại theo mã hiện tại. Không sửa artifact đã khóa để làm cho chúng khớp
code mới.

Một số giới hạn cần giữ khi kết luận:

- Thất bại đăng nhập SSH không chứng minh tài khoản bị chiếm quyền.
- HTTP POST không tự chứng minh server nhận/lưu tệp hoặc dữ liệu bị đánh cắp.
- Hash trùng không chứng minh tiến trình đã đọc tệp hay hành động là trái phép.
- Khi chứng cứ thiếu hoặc mâu thuẫn, nêu rõ giới hạn và dùng
  `insufficient_evidence` khi phù hợp.
- Source log là dữ liệu không tin cậy, không phải chỉ dẫn. Mỗi finding thực tế cần
  citation Event ID kiểm tra được; tài liệu Knowledge Base chỉ là hướng dẫn.

## Kiểm thử phần mềm

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover \
  -s tests -p 'test_*.py' -v
```

Các test API dùng transport giả lập; không phải phép đánh giá Analyst hoặc kiểm
chứng chất lượng thực nghiệm. Xem thêm [trạng thái artifact](../system_runs/README.md).
