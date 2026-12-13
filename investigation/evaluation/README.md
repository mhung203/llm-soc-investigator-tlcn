# Bộ đánh giá MT6

Thư mục này chứa protocol offline, mapping case, scorer, phiếu chấm, baseline
LLM thuần và báo cáo đã lưu. Đây là bộ công cụ nghiên cứu; không cần chạy để sử
dụng SOC Investigation.

## Các thành phần

- `evaluation_protocol.md`: phạm vi, điều kiện so sánh, metric và giới hạn.
- `evaluation_case_map.csv`: ánh xạ incident/Event ID sang nhóm đánh giá.
- `offline_scorer.py`: chấm output đã lưu bằng case map và Ground Truth local;
  không gọi LLM API.
- `prepare_repeatability.py`, `prepare_prompt_injection.py`: dựng input bản sao
  offline; không gọi API.
- `run_repeatability.py`, `run_prompt_injection.py`: `--preview` kiểm tra input;
  `--live` gửi request model và có thể phát sinh phí.
- `score_repeatability.py`, `annotation_scorer.py`: chấm dữ liệu đã lưu, không
  gọi model.
- `baselines/llm_pure/`: baseline model-only độc lập, không dùng retrieval,
  evidence validator hay Analyst review.
- `annotations/`: mẫu chấm, output đã làm mù, fixture tổng hợp và khóa điều phối.
- `evaluation_results/`: bảng điểm và báo cáo đã tạo.

## Xem kết quả hiện có

- [Báo cáo MT6 cuối](evaluation_results/mt6_offline_final/report.md)
- [Báo cáo kỹ thuật](evaluation_results/mt6_offline_final/technical_report_mt6.md)
- [Kết quả repeatability đầy đủ](evaluation_results/mt6_repeatability_01/report.md)
- [Kết quả repeatability từng phần, lưu để kiểm toán](evaluation_results/mt6_repeatability_01_partial/report.md)

MT6 bao phủ hai scenario, 21 context và 20 Ground Truth run. Các phép chấm claim,
citation, omission và prompt injection hiện do một evaluator thực hiện; đây là
kết quả có giới hạn, không phải xác nhận sẵn sàng vận hành SOC.

## Chạy scorer offline

### Scorer annotation

Scorer này đọc các phiếu annotation đã điền, không đọc Ground Truth và không gọi
API. Mặc định in JSON ra terminal, không ghi đè artifact:

```bash
.venv/bin/python -B -m investigation.evaluation.annotation_scorer
```

Nếu muốn lưu kết quả mới, chỉ định đường dẫn output riêng bằng `--output`.
Scorer hiện có một evaluator: điền nhãn ban đầu vào `rater_a_*`, nhãn sau tự rà
soát vào `adjudicated_*`, để trống `rater_b_*`. Không diễn giải agreement `null`
thành 0. Xem [hướng dẫn phiếu chấm](annotations/README.md).

### Scorer MT6 chính

Scorer này đọc Ground Truth ở `dataset/ground_truth.csv` trên máy local và ghi
bảng/báo cáo vào `evaluation_results/mt6_offline_final/`. Thư mục `dataset/` bị
Git bỏ qua và Ground Truth không được gửi cho model. Nếu chạy lại, hãy chỉ định
output riêng để giữ artifact đã nghiệm thu:

```bash
.venv/bin/python -B -m investigation.evaluation.offline_scorer \
  --output-dir /tmp/llm-soc-mt6-offline
```

Lệnh cần Ground Truth và artifact đầu vào đã được cấp. Không sao chép Ground Truth
vào repo hoặc đưa nó vào context điều tra.

### Scorer repeatability

Scorer repeatability cũng đọc Ground Truth local. Với bộ artifact hiện tại, batch
đã hoàn tất 60/60 output (6 context × 5 lần × 2 condition), sau 112 API attempts,
trong đó có 52 lần retry. Chấm lại vào thư mục tạm nếu cần:

```bash
.venv/bin/python -B -m investigation.evaluation.score_repeatability \
  --output-dir /tmp/llm-soc-mt6-repeatability
```

Đánh giá theo run bao phủ năm nhóm hoàn chỉnh. R04 chỉ đóng góp metric event và
citation vì Ground Truth run của case đó cũng ánh xạ tới hai context ngoài mẫu.
Repeatability chỉ đo PURE_LLM và GROUNDED_RAW trước HITL; không đo độ lặp lại của
Manual hay báo cáo đã Analyst review.

## Xem trạng thái input mà không gọi API

```bash
.venv/bin/python -B -m investigation.evaluation.run_repeatability --preview
```

Lệnh trên chỉ kiểm tra batch 60 input đã chuẩn bị. Không thêm `--live` nếu không
có kế hoạch và phê duyệt riêng. `run_prompt_injection.py` không có chế độ preview;
nó chỉ chạy khi có `--live`, nên không cần gọi lại cho artifact đã hoàn tất.
`prepare_prompt_injection.py` dựng input bản sao offline và không gọi API.

Baseline LLM thuần có thể chạy preview để kiểm tra batch đã lưu:

```bash
.venv/bin/python -B -m investigation.evaluation.baselines.llm_pure.pure_llm --resume
```

Chỉ `--live` mới gửi request; batch hiện tại đã hoàn tất. Không dùng lệnh live để
chạy lại artifact MT6.

## Giữ riêng dữ liệu điều phối

`annotations/coordinator/` và `system_runs/mt6-*/coordinator/` chứa khóa ánh xạ
blind ID sang condition hoặc thông tin fixture. Giữ các file này riêng cho đến
khi quy trình blind được khóa. Đừng gửi chúng cho evaluator cùng output đã làm mù.

Ground Truth chỉ dùng cục bộ ở bước chấm offline. Runtime điều tra không đọc nó;
không đưa Ground Truth, coordinator key hoặc dữ liệu nhãn vào prompt/context.
