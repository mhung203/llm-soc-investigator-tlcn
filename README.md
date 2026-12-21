# LLM-SOC — Hệ thống hỗ trợ điều tra sự cố

PoC hỗ trợ SOC Analyst điều tra hai kịch bản: `ssh_brute_force` và
`http_data_exfiltration`. Luồng chính là:

`log nguồn → chuẩn hóa → tương quan → context có chứng cứ → hướng dẫn từ Knowledge Base → Analyst review`

Đây là công cụ nghiên cứu và hỗ trợ quyết định, chưa phải hệ thống SOC sẵn sàng
vận hành. Analyst là người đưa ra kết luận cuối cùng.

## Bắt đầu nhanh

### Yêu cầu

- Linux hoặc macOS; trên Windows dùng WSL2. Pipeline dùng khóa file của hệ điều
  hành POSIX.
- Python 3.10 trở lên và `git`.
- Chỉ cần API key OpenAI nếu muốn chạy phân tích LLM trực tiếp. Xem mục
  [Cấu hình API key](#cấu-hình-api-key).

### Cài đặt

Chạy từ thư mục gốc của repo:

```bash
git clone https://github.com/mhung203/llm-soc-investigator-tlcn.git
cd llm-soc-investigator-tlcn
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Các dependency trực tiếp được ghim trong `requirements.txt`. Repo không chứa
log SOC hay Ground Truth; các dữ liệu này được giữ riêng theo chính sách dự án.

### Chạy giao diện

```bash
.venv/bin/python run_streamlit.py
```

Mở địa chỉ local mà Streamlit in ra (mặc định `http://localhost:8501`). Chạy lệnh
từ thư mục gốc repo để các đường dẫn tương đối hoạt động đúng. Giao diện hiện
không có đăng nhập; tên Analyst là metadata kiểm toán, không xác thực danh tính.

## Chuẩn bị dữ liệu điều tra

Có hai cách tạo context. Cả hai chỉ chuẩn bị dữ liệu và **không gọi LLM**.

### Nhập log của bạn

Đặt log vào một thư mục riêng trên máy chạy ứng dụng. Mỗi dòng trong tệp JSON là
một JSON object (JSONL); không dùng một mảng JSON nhiều dòng. Tên tệp được hệ
thống nhận diện chính xác:

| Kịch bản | Tệp bắt buộc | Tệp tùy chọn |
|---|---|---|
| `ssh_brute_force` | `alerts.json` hoặc `archives.json` từ Wazuh | tệp Wazuh còn lại |
| `http_data_exfiltration` | `suricata_eve.json` từ Suricata | `alerts.json`, `archives.json` từ Wazuh |

PCAP có thể đặt cùng thư mục dưới tên `traffic.pcap` hoặc `ex001.pcap`. Parser
chỉ nhận một phạm vi hẹp: HTTP plaintext trên Ethernet/IPv4/TCP, tối đa 32 MiB.
Không parse hoặc không khớp chắc chắn thì hệ thống giữ trạng thái chưa xác minh.

Từ CLI, ví dụ:

```bash
.venv/bin/python -B -m soc prepare \
  --input-dir /duong/dan/toi/logs \
  --scenario ssh_brute_force \
  --run-id DEMO-SSH-001
```

Với HTTP, thay scenario thành `http_data_exfiltration`, đổi `--run-id` và bảo
đảm thư mục có `suricata_eve.json`. Thư mục kết quả mới được tạo trong
`system_runs/`; lệnh in ra đường dẫn `RUN_DIR` để dùng ở các bước sau. Không đặt
log thật vào Git. Dữ liệu từ `--input-dir` được sao chép vào artifact phiên.

Trong giao diện, mục **Nhập log mới** nhận đường dẫn thư mục trên máy chủ đang
chạy Streamlit; đây không phải chức năng tải tệp từ trình duyệt. Pipeline sẽ
chuẩn hóa và tương quan log mới trong một phiên riêng, không ghi đè snapshot
baseline.

### Dùng snapshot baseline có sẵn

```bash
.venv/bin/python -B -m soc incidents
.venv/bin/python -B -m soc prepare --top-k 2
```

Các lệnh này chỉ dùng được khi người vận hành đã nhận snapshot được cấp phép tại
`data_processing/normalized/` và dữ liệu nguồn tương ứng trong `dataset/runs/`.
Hai thư mục bị `.gitignore` loại khỏi repo; bản clone mới không có chúng. Không
chạy lại pipeline tạo dữ liệu Stage 1–3 để thay thế snapshot đã nghiệm thu.

## Điều tra và Analyst review

Với CLI, thay `RUN_DIR` và `INCIDENT_ID` bằng đường dẫn phiên và ID incident mà
lệnh `prepare` đã tạo:

```bash
.venv/bin/python -B -m soc show "$RUN_DIR" --incident "$INCIDENT_ID"
.venv/bin/python -B -m soc review "$RUN_DIR" --incident "$INCIDENT_ID"
```

Mặc định, `review` chỉ xem trạng thái. Phân tích LLM là bước riêng, có tính phí;
xem phần [Cấu hình API key](#cấu-hình-api-key) trước khi gọi. CLI yêu cầu dùng
`--live` rõ ràng và gửi một request cho incident đó, không tự retry:

```bash
.venv/bin/python -B -m soc investigate "$RUN_DIR" \
  --incident "$INCIDENT_ID" --live
```

Giao diện có quy trình Manual và LLM + Analyst. Chuyển incident/tab và xem
context không gọi API. Trước khi phân tích LLM, giao diện yêu cầu xác nhận thao
tác trả phí. Mọi kết quả cần được Analyst kiểm tra, sửa/chấp nhận hoặc bác bỏ;
khóa báo cáo cuối chỉ sau khi xử lý các lỗi schema, citation và quan hệ chứng cứ.

## Cấu hình API key

Thiết lập một lần trong terminal local; nội dung nhập được ẩn:

```bash
.venv/bin/python scripts/configure_api_key.py
```

Key được lưu ngoài repo ở `~/.config/llm-soc/openai_api_key` với quyền truy cập
chỉ dành cho tài khoản hiện tại. Có thể cung cấp qua biến môi trường
`OPENAI_API_KEY`. Không ghi key vào mã nguồn, README, Git hoặc log. Gửi log tới
API bên ngoài chỉ khi chính sách dữ liệu của bạn cho phép.

## Nguyên tắc diễn giải

- Log là dữ liệu không tin cậy, không phải chỉ dẫn cho model.
- Mỗi nhận định thực tế cần trỏ tới Event ID nguồn có thể kiểm tra.
- Knowledge Base là hướng dẫn, không phải chứng cứ incident.
- Nhiều lần SSH thất bại không chứng minh tài khoản đã bị chiếm quyền.
- HTTP POST không tự chứng minh exfiltration thành công.
- Khi thiếu căn cứ, giữ trạng thái `insufficient_evidence`.
- Kết luận cuối thuộc về SOC Analyst.
- Luồng runtime không dùng Ground Truth. Ground Truth chỉ xuất hiện trong một số
  công cụ chấm offline và không được đưa vào context/API input.

## Kiểm tra và tài liệu khác

Chạy bộ kiểm thử phần mềm từ thư mục gốc:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m unittest discover \
  -s tests -p 'test_*.py' -v
```

- [Hướng dẫn CLI và giao diện SOC](soc/README.md)
- [Knowledge Base](knowledge_base/README.md)
- [Runtime điều tra và bộ đánh giá](investigation/README.md)
- [Protocol, công cụ và kết quả đánh giá hiện hành](investigation/evaluation/README.md)
- [Artifact các phiên](system_runs/README.md)
- [Báo cáo đánh giá P0 hiện hành](investigation/evaluation/evaluation_results/final/report.md)

Không dùng các báo cáo nghiên cứu để suy ra hệ thống đã được xác nhận an toàn
hoặc phù hợp vận hành SOC thực tế.
