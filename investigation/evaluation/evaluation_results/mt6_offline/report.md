# Báo cáo chấm offline MT6

Ngày tạo: 2026-12-10

## Phạm vi

- 21 incident context; 20 Ground Truth run; 19 nhóm đánh giá sau xử lý split/merge.
- Case map: 318 hàng; 276 Event ID khác nhau.
- LLM thuần: 22 request attempts, 1 lần retry; đủ output cho 21 context.
- Ground Truth chỉ được đọc offline; không gửi API và không sửa context/output gốc.

## So sánh các điều kiện

IOC và ATT&CK dùng micro P/R/F1 theo evaluation group. Severity dùng exact-match. Event P/R tính trên event có nhãn attack hoặc supporting evidence.

| Điều kiện | IOC P/R/F1 | ATT&CK P/R/F1 | ATT&CK exact | Severity exact | Event P/R/F1 | Median thời gian* |
|---|---:|---:|---:|---:|---:|---:|
| Manual | 56.5% / 22.8% / 32.5% (13/10/44) | 100.0% / 5.3% / 10.0% (1/0/18) | 1/19 (5.3%) | 4/19 (21.1%) | 93.7% / 49.8% / 65.0% | 1339.3s |
| LLM thuần | 95.9% / 82.5% / 88.7% (47/2/10) | 28.6% / 42.1% / 34.0% (8/20/11) | 2/19 (10.5%) | 8/19 (42.1%) | 91.8% / 29.2% / 44.3% | 11.1s |
| Grounded raw (ablation no-HITL) | 100.0% / 36.8% / 53.8% (21/0/36) | 100.0% / 100.0% / 100.0% (19/0/0) | 19/19 (100.0%) | 9/19 (47.4%) | 100.0% / 41.2% / 58.4% | 59.4s |
| Hệ thống đề xuất (Grounded + HITL) | 100.0% / 36.8% / 53.8% (21/0/36) | 100.0% / 100.0% / 100.0% (19/0/0) | 19/19 (100.0%) | 9/19 (47.4%) | 100.0% / 41.2% / 58.4% | 690.5s |

*Các loại thời gian khác nhau giữa các điều kiện: Manual là analyst-active; LLM thuần là thời gian client đến output thành công, gồm retry; Grounded raw là API latency; hệ thống đề xuất là active workflow. Đây là mô tả, không phải so sánh nhân quả.

### IOC theo loại có nhãn

| Điều kiện | IP P/R/F1 (source+destination gộp) | Destination port P/R/F1 | Exact-match groups | IOC type không có GT |
|---|---:|---:|---:|---|
| Manual | 100.0% / 34.2% / 51.0% (13/0/25) | 0.0% / 0.0% / 0.0% (0/10/19) | 0/19 | — |
| LLM thuần | 100.0% / 97.4% / 98.7% (37/0/1) | 83.3% / 52.6% / 64.5% (10/2/9) | 10/19 | other: 35, url: 12, username: 8 |
| Grounded raw (ablation no-HITL) | 100.0% / 55.3% / 71.2% (21/0/17) | 0.0% / 0.0% / 0.0% (0/0/19) | 0/19 | — |
| Hệ thống đề xuất (Grounded + HITL) | 100.0% / 55.3% / 71.2% (21/0/17) | 0.0% / 0.0% / 0.0% (0/0/19) | 0/19 | — |

IOC IP source/destination được gộp vì schema LLM thuần không biểu diễn vai trò nguồn/đích. Domain, URL, username và `other` không có nhãn GT tương ứng nên không tính vào P/R/F1.

### Event, timeline và citation

Ground Truth có 276 Event ID: 267 attack/supporting evidence, gồm 136 attack evidence.
LLM thuần: 64/125 timeline entry khớp chính xác timestamp nguồn (51.2%); thứ tự cặp timestamp đúng 389/389 (100.0%).

| Điều kiện | Citation ID hợp lệ | Findings có citation / tổng findings |
|---|---:|---:|
| Manual | 571/571 (100.0%) | 60/60 (100.0%) |
| Grounded raw (ablation no-HITL) | 614/614 (100.0%) | 61/63 (96.8%) |
| Hệ thống đề xuất (Grounded + HITL) | 607/607 (100.0%) | 61/63 (96.8%) |
| LLM thuần | N/A (citation không bắt buộc) | N/A |

ID hợp lệ không chứng minh citation hỗ trợ ngữ nghĩa. Semantic citation precision chưa được chấm bởi người đánh giá độc lập.

### Severity và HITL

| Điều kiện | Severity đúng / N | Exact-match |
|---|---:|---:|
| Manual | 4/19 | 21.1% |
| LLM thuần | 8/19 | 42.1% |
| Grounded raw (ablation no-HITL) | 9/19 | 47.4% |
| Hệ thống đề xuất (Grounded + HITL) | 9/19 | 47.4% |

Output cuối khác raw grounded output ở 9/21 context (42.9%). Đây là output-difference proxy; chưa phân loại edit/add/reject hay xác nhận thay đổi là sửa đúng.

### Thời gian (giây)

| Đo lường | n | Mean | Median | SD mẫu |
|---|---:|---:|---:|---:|
| Manual active time | 21 | 1369.3 | 1339.3 | 172.6 |
| LLM thuần successful response latency | 21 | 11.8 | 11.1 | 3.0 |
| LLM thuần total latency gồm retry | 21 | 17.6 | 11.1 | 26.7 |
| Grounded raw API latency | 21 | 63.4 | 59.4 | 18.8 |
| System active workflow time | 21 | 686.9 | 690.5 | 70.7 |

System active time giảm trung bình theo cặp so với Manual: 49.2%; trung vị 49.9%. Cùng một Analyst làm Manual trước LLM nên không suy ra quan hệ nhân quả.

## N/A và giới hạn

- Root cause và attack-chain accuracy: không có nhãn Ground Truth chuẩn hóa.
- Hallucination/contradiction, omission và semantic citation precision: cần người chấm độc lập; không suy ra từ validator hoặc ID tồn tại.
- Query/step count: không có lịch sử thao tác hồi tố. Repeatability: mỗi context có một output hoàn tất; chưa chạy 5 lần trên 6 case. Prompt injection chưa thử.
- Metrics use connected evaluation groups to account for split/merge: 20 validated GT runs map to 21 contexts.
- IP source/destination direction is collapsed because the LLM-pure output schema records IPv4 values without a role; destination port is scored separately.
- Pure event detection uses exact source timestamps or explicitly mentioned opaque aliases; this does not validate the semantic correctness of event descriptions.
- Semantic citation precision, hallucination/contradiction labels, omission adjudication, root cause, and attack-chain accuracy require human annotations not present in this dataset.
- Pure citation metrics are N/A because citations were not required. System citation ID validity does not establish semantic support.
- Only one completed generation per context is available; repeatability and prompt-injection experiments were not run.
- Manual was completed before LLM-assisted investigation by the same Analyst; timing results are descriptive. Retrospective query/step counts are unavailable.
