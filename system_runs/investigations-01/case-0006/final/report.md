# Điều tra INC-BLIND-0006

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T22:42:30.915278+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:54:41.744000+00:00 → 2026-10-09T19:54:51.704000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:54:41.744000+00:00 — password_check_failure — EVT-BLIND-0006-000001, EVT-BLIND-0006-000014
- 2026-10-09T19:54:41.744000+00:00 — ssh_auth_failure — EVT-BLIND-0006-000003, EVT-BLIND-0006-000015
- 2026-10-09T19:54:43.701000+00:00 — ssh_auth_failure — EVT-BLIND-0006-000004, EVT-BLIND-0006-000016
- 2026-10-09T19:54:45.702000+00:00 — password_check_failure — EVT-BLIND-0006-000005, EVT-BLIND-0006-000017
- 2026-10-09T19:54:47.702000+00:00 — ssh_auth_failure — EVT-BLIND-0006-000006, EVT-BLIND-0006-000018
- 2026-10-09T19:54:47.703000+00:00 — password_check_failure — EVT-BLIND-0006-000007, EVT-BLIND-0006-000019
- 2026-10-09T19:54:47.705000+00:00 — ssh_auth_failure — EVT-BLIND-0006-000008, EVT-BLIND-0006-000020
- 2026-10-09T19:54:49.704000+00:00 — password_check_failure — EVT-BLIND-0006-000009, EVT-BLIND-0006-000011
- 2026-10-09T19:54:51.703000+00:00 — ssh_auth_failure — EVT-BLIND-0006-000010, EVT-BLIND-0006-000012
- 2026-10-09T19:54:51.704000+00:00 — password_check_failure — EVT-BLIND-0006-000002, EVT-BLIND-0006-000013

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0006-0001: SSH Brute Force Investigation
- KB-BLIND-0006-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Source events ghi nhận nhiều lần ssh_auth_failure từ 192.168.186.185 đối với user kali trên Linux-01, cùng với các password_check_failure cho cùng user và host. Các sự kiện trong case không ghi nhận ssh_auth_success hoặc ssh_session_opened; vì vậy chưa đủ căn cứ kết luận đăng nhập thành công hay tài khoản bị compromise.

### F001

Các sự kiện nguồn thể hiện nhiều lần ssh_auth_failure từ 192.168.186.185 đối với user kali trên Linux-01, cùng với các password_check_failure cho cùng user trên cùng host.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0006-000003 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000003 / src_ip: 192.168.186.185
- EVT-BLIND-0006-000003 / user: kali
- EVT-BLIND-0006-000003 / host: Linux-01
- EVT-BLIND-0006-000004 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000005 / security_event_type: password_check_failure
- EVT-BLIND-0006-000006 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000008 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000010 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000001 / security_event_type: password_check_failure
- EVT-BLIND-0006-000001 / user: kali
- EVT-BLIND-0006-000001 / host: Linux-01
- EVT-BLIND-0006-000002 / security_event_type: password_check_failure
- EVT-BLIND-0006-000002 / user: kali
- EVT-BLIND-0006-000002 / host: Linux-01

### F002

Chưa thể xác nhận tài khoản kali đã bị compromise hoặc đã có đăng nhập SSH thành công chỉ từ tập sự kiện thất bại này.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0006-000003 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000004 / security_event_type: ssh_auth_failure
- EVT-BLIND-0006-000001 / security_event_type: password_check_failure
- Cần bổ sung: Cần thêm ssh_auth_success hoặc ssh_session_opened cho cùng user/host/sshd pid để xác nhận có đăng nhập thành công hay không.
- Cần bổ sung: Nếu cần quy kết truy cập trái phép, cần thêm bằng chứng độc lập cho thấy phiên SSH thành công hoặc hoạt động sau xác thực từ cùng ngữ cảnh liên quan.

## Severity đề xuất

medium

Nhiều ssh_auth_failure đối với user kali từ 192.168.186.185 trong một khoảng thời gian ngắn hỗ trợ chuỗi thử xác thực đáng ngờ, đáp ứng mức medium theo rubric. Các password_check_failure cũng thuộc user kali và Linux-01, nhưng được liên kết theo host/user/thời gian; chúng không tự xác nhận cùng nguồn IP hoặc quan hệ tiến trình. Không có ssh_auth_success hay ssh_session_opened trong source_events, nên chưa có căn cứ nâng lên high hoặc kết luận account compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Nhiều ssh_auth_failure đối với cùng user kali từ một source IP trong khoảng thời gian ngắn hỗ trợ hành vi thử mật khẩu lặp lại phù hợp với T1110.001. Các password_check_failure là quan sát bổ sung cho cùng user/host, nhưng liên kết tới source IP hoặc cùng tiến trình SSH chưa được xác minh độc lập. Mapping này mô tả hành vi thử mật khẩu, không khẳng định đăng nhập thành công hay account compromise.

## Recommendations

- Xác minh với SOC Analyst và chủ sở hữu tài khoản `kali` xem các lần đăng nhập SSH thất bại này có hợp lệ hay không; nếu không hợp lệ, xử lý theo quy trình brute-force.
- Thu thập thêm bằng chứng `ssh_auth_success` hoặc `ssh_session_opened` cho cùng ngữ cảnh trước khi kết luận có compromise; nếu không có, tiếp tục theo dõi và ghi nhận là chưa xác minh.
- Sau khi analyst review, cân nhắc tăng cường kiểm soát truy cập SSH như giới hạn thử đăng nhập hoặc yêu cầu cơ chế xác thực mạnh hơn để giảm nỗ lực đoán mật khẩu.

## Giới hạn của báo cáo

- Chỉ có bằng chứng thất bại xác thực và kiểm tra mật khẩu; không có ssh_auth_success hoặc ssh_session_opened trong source_events để xác nhận compromise.
- Liên kết PID/parent-child của các tiến trình liên quan chưa được xác minh đầy đủ trong evidence_details; kết luận phải giới hạn trong source evidence đã trích.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
