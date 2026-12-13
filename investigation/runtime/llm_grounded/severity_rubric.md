# Rubric severity incident — phiên bản 1.0

Rubric nghiên cứu đã được người dùng phê duyệt, áp dụng cho kết quả điều tra
Giai đoạn 4. Không thay severity nguồn, Ground Truth, correlation rules hay
baseline Nội dung 1–3. SOC Analyst quyết định cuối cùng.

Severity phản ánh hoạt động và tác động được bằng chứng hỗ trợ, không phải độ
tự tin của LLM. Mọi nhận định thực tế trong rationale phải có Event IDs hỗ trợ.

| Level | Điều kiện |
|---|---|
| `low` | Bằng chứng hỗ trợ hoạt động có mức ảnh hưởng hạn chế hoặc hành vi benign; không chọn chỉ vì chưa thấy hậu quả. |
| `medium` | Có bằng chứng hỗ trợ chuỗi thử xác thực thất bại đáng ngờ hoặc hoạt động truyền dữ liệu đáng ngờ; chưa xác nhận compromise/exfiltration. |
| `high` | Có bằng chứng liên kết đủ để hỗ trợ truy cập trái phép hoặc chuyển dữ liệu trái phép thành công. |
| `critical` | Đạt điều kiện high, đồng thời có bằng chứng về tác động nghiêm trọng như tài khoản đặc quyền, hệ thống trọng yếu hoặc dữ liệu nhạy cảm bị ảnh hưởng. |
| `insufficient_evidence` | Không đủ căn cứ để áp dụng rõ một mức trên, hoặc bằng chứng mâu thuẫn chưa giải quyết được. |

## SSH brute force

- Không đặt ngưỡng số lần thất bại mới để thay correlation rules.
- Chuỗi thất bại đáng ngờ có căn cứ có thể là medium.
- Đăng nhập thành công sau thất bại chưa đủ để lên high; cần căn cứ cho tính
  trái phép và mối liên kết. Session opened không tự chứng minh compromise.
- Thiếu thông tin về quyền tài khoản hoặc tác động thì không tự suy ra critical.

## HTTP data exfiltration

- POST, file transfer hoặc alert riêng lẻ không đủ xác nhận exfiltration.
- Medium cần chỉ ra bằng chứng khiến hoạt động truyền dữ liệu đáng ngờ.
- High cần căn cứ về dữ liệu, đích nhận, tính trái phép và việc truyền thành công.
- Không suy ra dữ liệu nhạy cảm hoặc tác động nghiêm trọng từ tên scenario.

## Cách áp dụng

- Chọn mức cao nhất mà toàn bộ điều kiện tương ứng được bằng chứng hỗ trợ.
  Nếu đủ căn cứ medium nhưng chưa đủ high thì giữ medium và nêu giới hạn;
  không bắt buộc hạ thành insufficient_evidence chỉ vì chưa xác nhận compromise.
- Khi không áp dụng rõ được mức nào, dùng insufficient_evidence và nêu cụ thể
  căn cứ còn thiếu hoặc mâu thuẫn trong rationale. Không dùng low thay cho thiếu dữ liệu.
- Các mức low, medium, high, critical phải có evidence_event_ids không rỗng.
  Insufficient_evidence vẫn trích các quan sát liên quan nếu có; có thể dùng []
  nếu không có bằng chứng phù hợp, nhưng không thêm khẳng định thực tế thiếu citation.
- Giá trị severity nguồn và retrieval score không quyết định severity incident.
- Rubric được diễn đạt đầy đủ trong investigation_prompt.md để LLM không cần
  truy cập tệp này. Đây chưa phải bộ phân loại severity tự động hay validator.
