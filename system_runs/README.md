# Các phiên điều tra và artifact

`system_runs/` lưu phiên do SOC CLI/Streamlit tạo và artifact đánh giá đã lưu.
Raw logs, context, kết quả LLM, quyết định Analyst và coordinator key có thể nằm
trong các thư mục con; hãy rà soát nội dung trước khi sao chép, commit hoặc chia
sẻ. Hướng dẫn tạo phiên mới nằm trong [soc/README.md](../soc/README.md).

## Các phiên SOC đã lưu

Tình trạng dưới đây được đọc từ manifest hiện có:

| Phiên | Phiên bản | Trạng thái artifact |
|---|---|---|
| `investigations-01` | `integrated-4.3` | 22/22 cặp hoàn tất; 44/44 completion artifact verified; timeline tái dựng, audit riêng |
| `http-log-import-demo-http-001-01` | `integrated-4.0` | 1 incident; log demo nhập riêng |
| `ssh-log-import-demo-ssh-001-01` | `integrated-4.0` | 1 incident; log demo nhập riêng |

`investigations-01` là run cohort hiện hành, lấy 22 incident từ baseline hiện tại.
Mỗi incident có một context ẩn nhãn trong thư mục `case-NNNN`; Manual và LLM dùng
cùng context đó. Alias map chỉ nằm trong `coordinator/scenario_blind_aliases/`
của run và không đi vào context. Lịch đo dùng seed `20261221`, cân bằng 11/11,
được lưu tại `coordinator/timing_schedule.json`. Có 22/22 cặp hoàn tất và 44/44 completion artifact được kiểm chứng; ranh giới phiên mang `timestamp_source=reconstructed_from_wall`. Wall và telemetry được giữ nguyên; chi tiết xác minh nằm trong [bảng tổng kết timing](investigations-01/coordinator/timing_summary.md) và [execution audit log](investigations-01/coordinator/execution_audit.json).

Gói P0 hiện hành tại `investigation/evaluation/evaluation_results/final/` được
tạo từ 22 context của run này (`integrated-4.3`). Có 44 output qua schema cho 44
request và đủ 22 cặp; `PURE_LLM/case-0003` được gọi lại một lần sau lỗi schema
ban đầu theo duyệt của người dùng. Hai packet review mới có 44 item mỗi người
và đã chấm xong; Analyst đã chốt 114 dòng bất đồng sau khi khóa phiếu. Không
dùng lại rating của batch cũ.

## Cấu trúc một phiên

Một phiên SOC thường gồm:

- `manifest.json`, `execution_manifest.json`: phiên bản mã, input hash, trạng
  thái và metadata do operator cung cấp.
- `enriched_events.json`, `observation_groups.json`: event có provenance và
  nhóm quan sát nội bộ; context trong `case-NNNN/` mới là input dùng chung cho
  Analyst, LLM và phép đo.
- `enrichment_quality.json`, `data_quality.json`: tình trạng đọc/giải mã nguồn.
- Mỗi thư mục `case-NNNN/` có `context.json` và `report.md`; report ban đầu được
  dựng từ context, chưa phải kết quả model.
- `llm_grounded/`: kết quả LLM, response, validation, attempt và telemetry.
- `review/`, `final/`: quyết định/revision Analyst và báo cáo đã khóa.
- `manual/`: bản nháp, timing và báo cáo quy trình Manual.
- `coordinator/timing_schedule.json`: thứ tự hai lượt, opaque case IDs, context
  hashes và hash cấu hình đã khóa; artifact này không chứa alias map.
- Phiên nhập log có thể thêm `raw/`, `normalized/` và artifact tương quan.

Context chỉ lấy trường được phép từ incident và source events. Knowledge Base
được giữ riêng như hướng dẫn. Runtime không đưa Ground Truth vào context. Mỗi
nhận định thực tế cần Event ID nguồn; trạng thái validator không thay cho đánh
giá ngữ nghĩa của Analyst.

## Giữ an toàn và bền vững

- Không commit raw log, key, coordinator key, context hoặc báo cáo nhạy cảm nếu
  chưa có quyền chia sẻ.
- `system_runs/` không tự động bị Git bỏ qua. Kiểm tra `git status` trước khi
  thêm file vào commit.
- Bản sao lưu phiên cần được quản lý theo chính sách dữ liệu SOC của tổ chức.
- Tạo phiên mới thay vì ghi đè baseline hoặc chỉnh artifact đã khóa.
