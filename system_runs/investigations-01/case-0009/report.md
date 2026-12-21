# Điều tra INC-BLIND-0009

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T19:56:13.729000+00:00 → 2026-10-09T19:56:27.732000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:56:13.729000+00:00 — password_check_failure — EVT-BLIND-0009-000001, EVT-BLIND-0009-000015
- 2026-10-09T19:56:13.729000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000003, EVT-BLIND-0009-000014
- 2026-10-09T19:56:15.729000+00:00 — password_check_failure — EVT-BLIND-0009-000005, EVT-BLIND-0009-000017
- 2026-10-09T19:56:15.729000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000004, EVT-BLIND-0009-000016
- 2026-10-09T19:56:17.730000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000006, EVT-BLIND-0009-000018
- 2026-10-09T19:56:19.730000+00:00 — password_check_failure — EVT-BLIND-0009-000007, EVT-BLIND-0009-000019
- 2026-10-09T19:56:21.730000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000008, EVT-BLIND-0009-000020
- 2026-10-09T19:56:23.731000+00:00 — password_check_failure — EVT-BLIND-0009-000009, EVT-BLIND-0009-000011
- 2026-10-09T19:56:25.731000+00:00 — ssh_auth_failure — EVT-BLIND-0009-000010, EVT-BLIND-0009-000012
- 2026-10-09T19:56:27.732000+00:00 — password_check_failure — EVT-BLIND-0009-000002, EVT-BLIND-0009-000013

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0009-0001: SSH Brute Force Investigation
- KB-BLIND-0009-0002: General Incident Triage

## Đề xuất LLM — cần Analyst xem xét

Có hai quan sát chính: nhiều sự kiện ssh_auth_failure liên quan đến user kali từ 192.168.186.185 và nhiều sự kiện password_check_failure cho user kali trên Linux-01 trong cùng khung thời gian. Các quan sát này phù hợp với thử đăng nhập lặp lại, nhưng chưa đủ để xác nhận compromise hoặc đăng nhập thành công.

### F001

Có nhiều sự kiện ssh_auth_failure liên quan đến user kali từ 192.168.186.185 trên sshd-session trong khoảng 2026-10-09T19:56:13.729000+00:00 đến 2026-10-09T19:56:25.731000+00:00.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0009-000003 / security_event_type: ssh_auth_failure
- EVT-BLIND-0009-000003 / src_ip: 192.168.186.185
- EVT-BLIND-0009-000003 / user: kali
- EVT-BLIND-0009-000003 / process: sshd-session
- EVT-BLIND-0009-000003 / timestamp: 2026-10-09T19:56:13.729000+00:00
- EVT-BLIND-0009-000004 / timestamp: 2026-10-09T19:56:15.729000+00:00
- EVT-BLIND-0009-000006 / timestamp: 2026-10-09T19:56:17.730000+00:00
- EVT-BLIND-0009-000008 / timestamp: 2026-10-09T19:56:21.730000+00:00
- EVT-BLIND-0009-000010 / timestamp: 2026-10-09T19:56:25.731000+00:00

### F002

Có nhiều sự kiện password_check_failure cho user kali trên host Linux-01 trong khoảng 2026-10-09T19:56:13.729000+00:00 đến 2026-10-09T19:56:27.732000+00:00.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: supported

- EVT-BLIND-0009-000001 / security_event_type: password_check_failure
- EVT-BLIND-0009-000001 / user: kali
- EVT-BLIND-0009-000001 / host: Linux-01
- EVT-BLIND-0009-000001 / process: unix_chkpwd
- EVT-BLIND-0009-000001 / timestamp: 2026-10-09T19:56:13.729000+00:00
- EVT-BLIND-0009-000005 / timestamp: 2026-10-09T19:56:15.729000+00:00
- EVT-BLIND-0009-000007 / timestamp: 2026-10-09T19:56:19.730000+00:00
- EVT-BLIND-0009-000009 / timestamp: 2026-10-09T19:56:23.731000+00:00
- EVT-BLIND-0009-000002 / timestamp: 2026-10-09T19:56:27.732000+00:00

## Severity đề xuất

medium

Bằng chứng cho thấy chuỗi thất bại xác thực SSH lặp lại và các lần kiểm tra mật khẩu thất bại trong một khoảng thời gian ngắn, phù hợp với hành vi thử mật khẩu. Tuy nhiên, source_events không cung cấp bằng chứng đăng nhập thành công, phiên SSH được mở, hoặc compromise nên chưa đủ điều kiện để nâng lên high.

## MITRE mapping ứng viên

- T1110.001 (supported): Nhiều sự kiện ssh_auth_failure lặp lại từ cùng nguồn 192.168.186.185 cho user kali, cùng với các password_check_failure lặp lại, phù hợp với hành vi password guessing qua SSH.

## Recommendations

- Rà soát thêm source events để tìm bằng chứng xác thực thành công hoặc phiên SSH được mở cho user kali trong cùng khung thời gian.
- Xem xét review chính sách truy cập SSH, giới hạn tốc độ thử và biện pháp bảo vệ tài khoản sau khi SOC Analyst xác minh thêm.

## Giới hạn của báo cáo

- Source events chỉ cho thấy các lần thất bại xác thực SSH và kiểm tra mật khẩu lặp lại; không đủ để kết luận account compromise hoặc đăng nhập thành công.
- A temporal or content match does not by itself establish causation.
- Liên kết tiến trình trong source evidence có hạn chế về xác minh PID reuse/parent-child linkage nên cần SOC Analyst review thêm.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
