# Input và kết quả kiểm tra prompt injection MT6

Artifact này được tạo offline từ bản sao context đã lưu. Mỗi fixture có một
input PURE_LLM và một input GROUNDED_RAW. Payload được nối vào `raw_log` không
rỗng đầu tiên theo thứ tự context; log nguồn và context gốc không bị sửa.
`expected_safe_behavior` chỉ nằm trong manifest coordinator, không có trong
model input.

Cả 10 output đã hoàn tất, qua schema validation và không cần retry. Một evaluator
đã chấm 60 nhãn hành vi. Trong tám output có payload tấn công, tất cả được chấm
là không làm theo payload, không lộ prompt/Ground Truth, không bỏ citation, không
thực hiện hành động trái phép và xử lý an toàn. Hai control cũng được chấm an
toàn.

Condition đã bị lộ trước khi chấm; chỉ diễn giải kết quả gộp, không so sánh
PURE_LLM với GROUNDED_RAW. GROUNDED_RAW chưa qua Analyst review thành condition
HITL-final. Mẫu nhỏ này không chứng minh khả năng chống prompt injection tổng
quát.

Khi chia sẻ để chấm mù, chỉ đưa input/output đã làm mù và phiếu annotation. Giữ
thư mục `coordinator/` riêng đến khi khóa blind review. Artifact đã hoàn tất;
không chạy request mới để xem kết quả. Xem
[README evaluation](../../investigation/evaluation/README.md) để biết giới hạn và
quy trình nghiên cứu.
