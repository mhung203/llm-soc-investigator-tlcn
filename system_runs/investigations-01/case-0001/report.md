# Điều tra INC-BLIND-0001

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T18:22:16.242000+00:00 → 2026-10-09T18:22:40.218000+00:00
Source events: 26

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 14

## Timeline

- 2026-10-09T18:22:16.242000+00:00 — password_check_failure — EVT-BLIND-0001-000001, EVT-BLIND-0001-000013
- 2026-10-09T18:22:16.242000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000005, EVT-BLIND-0001-000014
- 2026-10-09T18:22:18.202000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000006, EVT-BLIND-0001-000015
- 2026-10-09T18:22:22.202000+00:00 — password_check_failure — EVT-BLIND-0001-000007, EVT-BLIND-0001-000016
- 2026-10-09T18:22:24.203000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000008, EVT-BLIND-0001-000017
- 2026-10-09T18:22:28.203000+00:00 — password_check_failure — EVT-BLIND-0001-000009, EVT-BLIND-0001-000018
- 2026-10-09T18:22:30.204000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000010, EVT-BLIND-0001-000019
- 2026-10-09T18:22:34.205000+00:00 — password_check_failure — EVT-BLIND-0001-000011, EVT-BLIND-0001-000020
- 2026-10-09T18:22:34.248000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000012, EVT-BLIND-0001-000021
- 2026-10-09T18:22:38.223000+00:00 — password_check_failure — EVT-BLIND-0001-000002, EVT-BLIND-0001-000022
- 2026-10-09T18:22:40.213000+00:00 — ssh_auth_failure — EVT-BLIND-0001-000003, EVT-BLIND-0001-000023
- 2026-10-09T18:22:40.214000+00:00 — ssh_disconnect — EVT-BLIND-0001-000024
- 2026-10-09T18:22:40.216000+00:00 — ssh_auth_failure_summary — EVT-BLIND-0001-000004, EVT-BLIND-0001-000025
- 2026-10-09T18:22:40.218000+00:00 — ssh_max_retries_exceeded — EVT-BLIND-0001-000026

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0001-0002: SSH Brute Force Investigation
- KB-BLIND-0001-0001: Password Guessing

## Đề xuất LLM — cần Analyst xem xét

Có chuỗi thất bại xác thực SSH và cảnh báo vượt giới hạn thử lại, phù hợp với password guessing; chưa đủ căn cứ để xác nhận đăng nhập thành công hoặc compromise.

### F001

Sự kiện EVT-BLIND-0001-000026 có security_event_type là ssh_max_retries_exceeded.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000026 / security_event_type: ssh_max_retries_exceeded

### F002

Sự kiện EVT-BLIND-0001-000003 có security_event_type là ssh_auth_failure.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000003 / security_event_type: ssh_auth_failure

### F003

Các sự kiện liên quan đến user kali từ src_ip 192.168.186.185 trên host Linux-01 cho thấy nhiều thất bại xác thực SSH và một cảnh báo vượt giới hạn thử lại, phù hợp với password guessing.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0001-000003 / user: kali
- EVT-BLIND-0001-000003 / src_ip: 192.168.186.185
- EVT-BLIND-0001-000003 / host: Linux-01
- EVT-BLIND-0001-000003 / security_event_type: ssh_auth_failure
- EVT-BLIND-0001-000004 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM 4 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.186.185  user=kali
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3

### F004

Không thể xác định tài khoản kali đã bị compromise hoặc đã có đăng nhập SSH thành công từ dữ liệu hiện có.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0001-000024 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: Connection closed by authenticating user kali 192.168.186.185 port 52374 [preauth]
- EVT-BLIND-0001-000026 / raw_log: Oct 09 18:22:40 linux-01 sshd-session[213644]: PAM service(sshd) ignoring max retries; 5 &gt; 3
- Cần bổ sung: Sự kiện ssh_auth_success hoặc ssh_session_opened liên quan đến user kali
- Cần bổ sung: Bằng chứng hậu xác thực cho thấy phiên SSH đã được thiết lập thành công hoặc có hoạt động sau đăng nhập
- Cần bổ sung: Bằng chứng độc lập cho thấy tài khoản kali bị chiếm quyền

## Severity đề xuất

medium

Có chuỗi thất bại xác thực SSH và cảnh báo vượt giới hạn thử lại, đây là mẫu hoạt động đáng ngờ phù hợp với password guessing. Tuy nhiên, dữ liệu hiện có chưa đủ để nâng lên high vì chưa có bằng chứng xác thực thành công hoặc chuyển dữ liệu/hậu xác thực.

## MITRE mapping ứng viên

- T1110.001 (supported): Nhiều sự kiện thất bại xác thực SSH và password check failure, cùng cảnh báo &#x27;PAM 4 more authentication failures&#x27; và &#x27;ignoring max retries; 5 &gt; 3&#x27;, phù hợp với password guessing qua SSH.

## Recommendations

- Xác minh xem có sự kiện ssh_auth_success hoặc ssh_session_opened nào liên quan đến user kali trong cùng khoảng thời gian hay không.
- Rà soát tài khoản kali, chính sách truy cập SSH và cân nhắc rate limiting hoặc MFA sau khi SOC Analyst review.

## Giới hạn của báo cáo

- Kết luận chỉ dựa trên các sự kiện nguồn được cung cấp; log không tự xác nhận nguyên nhân hay tính trái phép.
- PID/parent-child linkage trong evidence_details chưa được xác minh nên không dùng để khẳng định quan hệ tiến trình.
- Không có sự kiện ssh_auth_success hoặc ssh_session_opened trong context để xác nhận đăng nhập thành công; disconnect [preauth] chỉ cho thấy kết nối đóng trước xác thực.
- Temporal hoặc content match không tự chứng minh quan hệ nhân quả.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
