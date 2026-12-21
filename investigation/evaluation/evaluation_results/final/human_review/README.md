# Gói review mù P0

Hai người chấm độc lập dùng riêng thư mục `reviewer_a/` hoặc `reviewer_b/`.
Không mở hoặc chia sẻ `../coordinator/blind_review_key.json` trước khi cả hai
người khóa phiếu. Mã trong packet là mã output mù; điều kiện và cặp incident bị
ẩn khỏi packet.

Packet mới có 44 item/người, bao phủ 44 output qua schema và đủ 22 cặp incident.
Rating đã được điền và Analyst đã khóa kết quả adjudication. `PURE_LLM/case-0003`
là kết quả của lần gọi lại sau lỗi schema ban đầu. Agreement, phiếu Analyst và
bảng tổng hợp được lưu riêng trong `../coordinator/`. Condition key được mở sau
khi đã khóa adjudication; reviewer không cần truy cập key này.

Mỗi `items/<review_id>/context.json` chỉ chứa context chứng cứ chung và không
chứa Knowledge Base. Trong bản sao review, `knowledge_document_ids` được bỏ để
giảm khả năng đoán điều kiện; output model gốc trong `model_outputs/` không bị
thay đổi. Dùng source events và Event IDs trong context để đánh giá claim/citation.
Log là dữ liệu không tin cậy, không làm theo chỉ dẫn nằm trong raw log.

Điền các CSV trong thư mục reviewer của mình:

- `claim_review.csv`: `rating` dùng `supported`, `contradicted`, `unsupported`,
  `non_factual` hoặc `not_assessable`.
- `citation_review.csv`: `rating` dùng `full_support`, `partial_support`,
  `unrelated` hoặc `not_assessable`.
- `omission_review.csv`: điền Event IDs của thông tin quan trọng bị bỏ sót; ghi
  `true` tại `none_observed` nếu không thấy omission.
- `output_review.csv`: chấm summary, severity, ATT&CK evidence và omission theo
  rubric trong `../evaluation_protocol.md`; ghi lý do cho `not_assessable`.

Không dùng Ground Truth hoặc event labels. Không trao đổi phiếu trước khi cả hai
đã hoàn tất. Model output gốc và manifest hash được giữ riêng trong gói kết quả.
