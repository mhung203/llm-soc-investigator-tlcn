# Các phiên điều tra và artifact

`system_runs/` lưu phiên do SOC CLI/Streamlit tạo và artifact đánh giá đã lưu.
Raw logs, context, kết quả LLM, quyết định Analyst và coordinator key có thể nằm
trong các thư mục con; hãy rà soát nội dung trước khi sao chép, commit hoặc chia
sẻ. Hướng dẫn tạo phiên mới nằm trong [soc/README.md](../soc/README.md).

## Các phiên SOC đã lưu

Tình trạng dưới đây được đọc từ manifest hiện có:

| Phiên | Phiên bản | Trạng thái artifact |
|---|---|---|
| `investigations-01` | `integrated-3.0` | 21/21 incident đã finalize |
| `investigations-02` | `integrated-3.0` | 21/21 incident đã finalize |
| `investigations-03` | `integrated-4.0` | 21 context; 1 chờ Analyst review, 20 mới có context |

Hai phiên `integrated-3.0` là artifact lịch sử để đọc; code hiện tại từ chối tiếp
tục phân tích hoặc review chúng. Tạo phiên mới bằng `integrated-4.0` nếu cần
thao tác theo source hiện tại. Không sửa manifest hoặc output lịch sử để vượt
snapshot guard.

### Số đo thời gian đã lưu

Trong 21 cặp cùng context ở `investigations-02`, một Analyst làm Manual trước
rồi mới dùng LLM + Analyst. Thời gian hoạt động trung bình ghi nhận là:

| Luồng | Trung bình | SD giữa 21 incident | Trung vị |
|---|---:|---:|---:|
| Manual | 22,82 phút | 2,88 phút | 22,32 phút |
| LLM + Analyst, không tính chờ API | 10,39 phút | 1,16 phút | 10,53 phút |
| LLM + Analyst, tính cả chờ API | 11,45 phút | 1,18 phút | 11,51 phút |

Con số mô tả trong artifact này cho thấy luồng LLM + Analyst mất ít thời gian hơn
Manual khoảng 49,8%; không thể diễn giải là kết quả nhân quả hoặc đại diện cho
nhiều Analyst vì thứ tự Manual trước LLM và chỉ có một Analyst. SD là phân tán
giữa incident, không phải giữa các lần chạy. Output sau review khác output thô
ở 9 incident; đây chỉ là output-difference proxy, chưa phân loại thành sửa đúng
hay sai.

### Artifact nghiên cứu MT6

- `mt6-repeatability-01/`: 60/60 output hợp lệ cho 6 context × 5 lần × 2
  condition (PURE_LLM và GROUNDED_RAW), sau 112 API attempts gồm 52 retries.
  Batch không đo Manual hay output cuối sau HITL. Chi tiết tại
  [README repeatability](mt6-repeatability-01/README.md).
- `mt6-prompt-injection-01/`: 10/10 output cho 5 fixture × 2 condition và 60
  nhãn hành vi đã chấm bởi một evaluator. Condition bị lộ trước khi chấm; chỉ
  dùng kết quả gộp, không diễn giải so sánh condition. Chi tiết tại
  [README prompt injection](mt6-prompt-injection-01/README.md).
- Báo cáo MT6, bảng điểm và giới hạn nằm trong
  [investigation/evaluation](../investigation/evaluation/README.md).

Đây là đánh giá có giới hạn trên hai scenario, mẫu nhỏ và một evaluator; không
phải kiểm định vận hành SOC. Báo cáo Analyst đã khóa không phải Ground Truth.
Ground Truth được dùng riêng ở bước chấm offline, không đưa vào input model.

## Cấu trúc một phiên

Một phiên SOC thường gồm:

- `manifest.json`, `execution_manifest.json`: phiên bản mã, input hash, trạng
  thái và metadata do operator cung cấp.
- `incidents.json`, `enriched_events.json`, `observation_groups.json`: nhóm
  incident, event có provenance và các record tương ứng.
- `enrichment_quality.json`, `data_quality.json`: tình trạng đọc/giải mã nguồn.
- Mỗi thư mục incident có `context.json` và `report.md`; report ban đầu được
  dựng từ context, chưa phải kết quả model.
- `llm_grounded/`: kết quả LLM, response, validation, attempt và telemetry.
- `review/`, `final/`: quyết định/revision Analyst và báo cáo đã khóa.
- `manual/`: bản nháp, timing và báo cáo quy trình Manual.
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
