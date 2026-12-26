# Tổng kết phép đo Manual và LLM + Analyst

## Trạng thái

Phép đo trên `investigations-01` đã có đủ 22/22 cặp: 22 phiên Manual và 22 phiên
LLM + Analyst đã khóa báo cáo. Mỗi case có một request LLM thành công; không có
retry. Lịch phân cân bằng 11 case Manual trước và 11 case LLM + Analyst trước.
Fingerprint context của cả hai điều kiện khớp lịch cho 22/22 case; SHA-256 file
context cũng khớp lịch.

Theo xác nhận của chủ nghiên cứu trong execution audit, bảng đầu vào chứa các mốc bắt đầu/kết thúc được ghi nhận thực tế trong lúc đo, độc lập với thời lượng suy ra từ telemetry ứng dụng. Các mốc của 44 phiên được ánh xạ theo round, position và case_id; trường provenance vẫn ghi `timestamp_source=reconstructed_from_wall` vì datetime đầy đủ được dựng lại từ bảng này và ngày của từng round. Wall, API latency, nội dung phân tích và các thống kê được giữ nguyên. Các mốc khớp Wall khi làm tròn đến 0,01 giây và không chồng lấn trong từng round. Đây là xác nhận của chủ nghiên cứu, không phải xác minh tự động bằng telemetry độc lập: audit chỉ kiểm tra cấu trúc timeline; 22 phiên Manual không có external session ID/telemetry, và các quan sát API/revision được giữ lại trong execution audit.

## Thời gian ghi nhận

Đơn vị trong bảng là phút:giây. IQR được trình bày theo Q1–Q3, tính bằng nội
suy inclusive; SD là độ lệch chuẩn mẫu giữa 22 case. CI 95% của chênh lệch là
paired Student t-interval trên 22 chênh lệch theo case (df = 21); CI được làm
tròn đến giây và giả định các chênh lệch giữa các case độc lập.

| Chỉ số | n | Trung bình ± SD | Trung vị [IQR] | Min–max |
|---|---:|---:|---:|---:|
| Manual wall/active | 22 | 24:32 ± 1:58 | 24:22 [23:10–25:15] | 21:25–28:36 |
| LLM + Analyst wall/active, gồm API | 22 | 13:23 ± 1:16 | 13:32 [12:34–14:20] | 11:13–15:23 |
| LLM + Analyst analyst-active, trừ API | 22 | 12:44 ± 1:22 | 12:53 [11:55–13:46] | 10:17–14:53 |
| API latency | 22 | 00:38 ± 00:14 | 00:35 [00:31–00:45] | 00:20–01:11 |
| Pipeline analysis wall | 22 | 00:38 ± 00:14 | 00:35 [00:31–00:45] | 00:20–01:11 |

Tất cả phiên Manual và LLM + Analyst đều ghi nhận 0 giây pause. Chênh lệch theo
cặp `LLM + Analyst − Manual` là:

| Chỉ số chênh lệch `LLM + Analyst − Manual` | Trung bình ± SD | CI 95% của trung bình | Trung vị | Min–max | Cặp âm |
|---|---:|---:|---:|---:|---:|
| Wall | −11:09.6 ± 2:25.1 | −12:13.9 đến −10:05.3 | −10:39 | −16:51 đến −06:53 | 22/22 |
| Analyst-active | −11:48.0 ± 2:26.5 | −12:53.0 đến −10:43.1 | −11:22 | −17:26 đến −07:25 | 22/22 |

Các chênh lệch chỉ mô tả giá trị thời gian được ghi nhận cho Analyst và cohort
này; CI mô tả bất định lấy mẫu của trung bình chênh lệch, không bao gồm sai số
đo timestamp. Chúng không đánh giá độ chính xác của kết quả và không chứng minh
quan hệ nhân quả.

## Timeline cuối dùng trong đánh giá

- **44/44** phiên có state và final report hoàn tất, khớp incident ID và context hash; các artifact được đánh dấu `execution_status=completed` và `execution_verified=true`.
- **22/22** phiên LLM + Analyst có API attempt hoàn tất, telemetry và review revision nhất quán. **22/22** phiên Manual có state finalized và manual final report khớp identity/context.
- Các khoảng thời gian được ánh xạ từ bảng ghi nhận của chủ nghiên cứu vượt kiểm tra cấu trúc ở **44/44** phiên: độ dài khớp Wall khi làm tròn đến 0,01 giây và không chồng lấn trong mỗi round. `timeline_validation=passed_structural_only` chỉ mô tả các kiểm tra này; việc ghi nhận độc lập là theo xác nhận của chủ nghiên cứu, chưa được xác minh tự động bằng telemetry ngoài. Audit hiện có ghi nhận API attempt nằm trong khoảng tái dựng ở 2/22 phiên LLM + Analyst và review revision nằm trong khoảng ở 36/364 trường hợp; các quan sát này vẫn được giữ làm giới hạn đối soát.

| Round | Phiên | Bắt đầu UTC | Kết thúc UTC |
|---|---:|---|---|
| round_1 | 22 | 2026-12-20 00:17:04.140731 | 2026-12-20 07:23:05.430731 |
| round_2 | 22 | 2026-12-21 00:17:04.140731 | 2026-12-21 07:05:10.590731 |

Bảng timestamp đầu vào chỉ có giờ UTC; ngày round 1 và round 2 được gán lần lượt là `2026-12-20` và `2026-12-21` để lưu datetime đầy đủ. Danh sách theo từng position, bằng chứng hoàn tất artifact ứng dụng và lịch sử provenance nằm trong [execution audit log](execution_audit.json). `execution_verified` xác nhận tính nhất quán của artifact ứng dụng; nó không xác nhận mốc giờ tái dựng. Wall và các kết quả phân tích được giữ nguyên.
