# Điều tra INC-BF-8118faa972529acc

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Kịch bản: ssh_brute_force
Thời gian: 2026-12-16T10:01:00+00:00 → 2026-12-16T10:01:04+00:00
Source events: 3

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 3

## Timeline

- 2026-12-16T10:01:00+00:00 — ssh_auth_failure — DEMO-SSH-001:alerts.json:1
- 2026-12-16T10:01:02+00:00 — ssh_auth_failure — DEMO-SSH-001:alerts.json:2
- 2026-12-16T10:01:04+00:00 — ssh_auth_failure — DEMO-SSH-001:alerts.json:3

## Giới hạn dữ liệu

- Failure log evidence is not necessarily one-to-one with authentication attempts.
- Supporting PAM links indicate temporal proximity, not proven causal identity.

## Knowledge hướng dẫn

- PB-SSH-01: SSH Brute Force Investigation
- PB-SSH-02: SSH Account Compromise Verification

## Đề xuất LLM — cần Analyst xem xét

Các findings cho thấy có ba sự kiện ssh_auth_failure liên tiếp trong thời gian rất ngắn, cùng liên quan đến một tài khoản và nguồn truy cập, phù hợp với hành vi thử mật khẩu. Tuy nhiên, hiện chưa có bằng chứng về đăng nhập thành công hay tài khoản bị compromise.

### F001

Có ba sự kiện ssh_auth_failure liên tiếp trong khoảng 2026-12-16T10:01:00+00:00 đến 2026-12-16T10:01:04+00:00, cùng liên quan đến demo-user, 198.51.100.25 và sshd pid 4242.

Trạng thái bằng chứng: supported; validator: requires_review

- DEMO-SSH-001:alerts.json:1 / timestamp: 2026-12-16T10:01:00+00:00
- DEMO-SSH-001:alerts.json:1 / raw_log: Dec 16 10:01:00 demo-ssh-host sshd[4242]: Failed password for demo-user from 198.51.100.25 port 51515 ssh2
- DEMO-SSH-001:alerts.json:2 / timestamp: 2026-12-16T10:01:02+00:00
- DEMO-SSH-001:alerts.json:2 / raw_log: Dec 16 10:01:02 demo-ssh-host sshd[4242]: Failed password for demo-user from 198.51.100.25 port 51516 ssh2
- DEMO-SSH-001:alerts.json:3 / timestamp: 2026-12-16T10:01:04+00:00
- DEMO-SSH-001:alerts.json:3 / raw_log: Dec 16 10:01:04 demo-ssh-host sshd[4242]: Failed password for demo-user from 198.51.100.25 port 51517 ssh2

### F002

Không đủ bằng chứng để kết luận demo-user đã bị compromise từ các sự kiện hiện có.

Trạng thái bằng chứng: insufficient_evidence; validator: requires_review

- DEMO-SSH-001:alerts.json:1 / raw_log: Dec 16 10:01:00 demo-ssh-host sshd[4242]: Failed password for demo-user from 198.51.100.25 port 51515 ssh2
- DEMO-SSH-001:alerts.json:2 / raw_log: Dec 16 10:01:02 demo-ssh-host sshd[4242]: Failed password for demo-user from 198.51.100.25 port 51516 ssh2
- DEMO-SSH-001:alerts.json:3 / raw_log: Dec 16 10:01:04 demo-ssh-host sshd[4242]: Failed password for demo-user from 198.51.100.25 port 51517 ssh2
- Cần bổ sung: Successful SSH authentication records cho demo-user trên đích liên quan.
- Cần bổ sung: Session establishment và subsequent account activity logs sau các lần thất bại.
- Cần bổ sung: Xác nhận độc lập từ chủ tài khoản hoặc quản trị viên về truy cập trái phép nếu có.

## Severity đề xuất

medium

Ba sự kiện ssh_auth_failure xuất hiện liên tiếp trong 4 giây, cùng nguồn và cùng tài khoản, tạo chuỗi thất bại đáng ngờ phù hợp với password guessing. Tuy nhiên, trong context này chưa có bằng chứng về đăng nhập thành công hay phiên SSH nên chưa đủ điều kiện để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Các sự kiện ghi nhận thất bại xác thực SSH lặp lại trong thời gian rất ngắn đối với cùng tài khoản và cùng nguồn, phù hợp với hành vi password guessing.

## Recommendations

- Rà soát thêm log SSH để tìm ssh_auth_success hoặc ssh_session_opened tương ứng với demo-user trên đích liên quan.
- Kiểm tra chính sách truy cập của tài khoản demo-user và cân nhắc rate limiting hoặc MFA sau khi SOC Analyst xem xét.

## Giới hạn của báo cáo

- Failure log evidence không nhất thiết ánh xạ một-một với từng lần thử xác thực.
- Trong context hiện tại không có source event về ssh_auth_success hoặc ssh_session_opened để xác minh compromise.
- PID reuse/parent-child linkage của sshd chưa được xác minh.
- Kết luận về brute force chỉ là đề xuất điều tra và cần SOC Analyst review.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
