# Hồ sơ phân xử và bàn giao nhãn bất đồng

- Ngày phân xử: **2026-12-21**.
- Analyst thực tế: Hùng
- Tình trạng mù nguồn: **Có, đối với nguồn candidate A/B cho đến khi khóa**. Key không được đọc trước khi hoàn tất đủ 16 quyết định và ghi hash bản adjudication. Key được mở sau đó để lập source map. Vì vậy quyết định được đưa ra khi chưa biết A/B là nhãn cũ hay review độc lập.
- Packet đầu vào giữ nguyên: `label_disagreement_adjudication_packet.csv`.
- SHA-256 packet đầu vào tại thời điểm phân xử: `e05749e73491a7ed75ce52c5d98fb724f4d4a3897611381e8c784243b400f6d0`.
- README trước đó ghi hash packet `69f616ca847f75bc7ea86eacbe45d035bec3b61e9bd5809a2c8abf7cd49745e2`; hash hiện tại khác. Bản gốc không bị sửa và quyết định được ghi trên đúng nội dung hiện tại có hash ở trên.
- Packet khóa bàn giao: `label_disagreement_adjudication_packet_adjudicated_locked.csv`.
- SHA-256 packet khóa: `73709aeb0874cd51e4fac939b41f2fbe15d4f82d717f0c5e33e2f781b27960a6`.
- Kiểm tra: **16/16** dòng có nhãn hợp lệ và lý do; 16/16 cột ứng viên A/B cùng các trường packet gốc được giữ nguyên. Kết quả gồm 13 `attack_evidence`, 3 `supporting_evidence`, 0 `noise`, 0 `uncertain`.
- Căn cứ: packet, bản ghi Wazuh/Suricata theo source line và flow ID, cùng PCAP trong `ex_raw_evidence/`. Hai POST EX-001 đầu tiên được coi là lần thử upload vì capture không có phản hồi ứng dụng; các flow EX-002–EX-010 được đối chiếu với request body 89 byte và phản hồi HTTP 200 `Received`. Không suy ra thành công chỉ từ HTTP POST.
- `attack_success` của 10 run EX nhất trí không được phân xử lại; PCAP chỉ được dùng để xác định ý nghĩa của các sự kiện đang bất đồng.

## Nguồn candidate sau khi khóa

Source mapping đầy đủ của từng `review_id` nằm trong `label_disagreement_adjudication_source_map.csv`. `existing_label` là nhãn đã lưu trước review; `independent_review` là nhãn từ lượt review độc lập.

## Bàn giao

Gửi `label_disagreement_adjudication_packet_adjudicated_locked.csv` cho người tích hợp nhãn. Hãy giữ nguyên file này theo SHA-256 nêu trên khi nhập quyết định. Source map chỉ ghi nguồn A/B sau adjudication; không sửa ngược packet khóa.
