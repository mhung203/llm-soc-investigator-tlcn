# Knowledge Base điều tra

Knowledge Base cung cấp tài liệu hướng dẫn cho hai scenario của PoC:
`ssh_brute_force` và `http_data_exfiltration`. Nó không tạo kết luận về
incident.

## Cấu trúc

- `retriever.py`: kiểm tra nguồn tài liệu, lọc theo scenario và xếp hạng theo
  loại sự kiện cùng mục tiêu điều tra.
- `context_builder.py`: tạo phần guidance riêng trong investigation context.
- `retrieval_evaluation.py` và `retrieval_benchmark.json`: bộ đo retrieval
  offline hiện tại với nhãn relevance sơ bộ.
- `normalized/documents.json`: collection có ID, nội dung và provenance.
- `playbooks/`: playbook điều tra SSH, xác minh compromise và HTTP.
- `mitre/techniques.json`: kiến thức MITRE ATT&CK trong phạm vi dự án.
- `source_paths.json`: ánh xạ đường dẫn nguồn đã lưu sang file hiện tại.
- `scope.json`: phạm vi tài liệu được đưa vào collection.

## Chính sách sử dụng

- Tài liệu KB là hướng dẫn, không phải chứng cứ incident hoặc Ground Truth.
- Nhận định sự kiện phải dựa trên source event và citation Event ID kiểm tra được.
- Điểm retrieval là heuristic để xếp hạng, không phải xác suất tấn công hay mức
  độ tin cậy.
- ATT&CK mapping chỉ là ứng viên cho Analyst xem xét; không tự xác nhận kỹ thuật.
- Source logs là dữ liệu không tin cậy và không được diễn giải thành chỉ dẫn.

## Dùng retriever từ repo

Chạy Python từ thư mục gốc:

```python
from knowledge_base.retriever import retrieve

documents = retrieve(
    "http_data_exfiltration",
    ["http_post"],
    top_k=2,
    objective="Xác minh nội dung tệp, kết quả truyền và chứng cứ trái chiều",
)
for document in documents:
    print(document["document_id"], document["title"])
```

Lệnh này chỉ truy xuất tài liệu hướng dẫn, không đọc log, Ground Truth hay gọi
LLM API. Cách chạy toàn bộ luồng SOC nằm trong [soc/README.md](../soc/README.md).

## Đánh giá scenario-blind

`investigation.runtime.core.scenario_blind.build_scenario_blind_context` tạo
context đã ẩn scenario, run ID và incident/Event/Knowledge IDs; hàm trả alias
map riêng để chấm output offline. Chỉ gửi context vào model, không gửi alias
map. Retrieval pilot hiện chạy bằng lệnh:

```bash
.venv/bin/python -m knowledge_base.retrieval_evaluation
```

Benchmark có bốn query, nhãn relevance một người duyệt và chưa có technique
held-out; các điểm số chỉ là sanity check, không phải đánh giá ngữ nghĩa độc lập.
