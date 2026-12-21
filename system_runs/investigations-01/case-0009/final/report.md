# Điều tra INC-BLIND-0009

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:39:23.281494+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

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

## Nội dung sau quyết định Analyst

Source logs ghi nhận 5 ssh_auth_failure cho user kali từ 192.168.186.185 trên sshd-session trong khoảng 12 giây, cùng 5 password_check_failure cho user kali trên Linux-01. Các password-check records không trực tiếp mang client source IP; liên hệ với chuỗi SSH dựa trên user/host/thời gian. Không có ssh_auth_success hoặc ssh_session_opened trong case, nên chưa đủ căn cứ kết luận đăng nhập thành công hoặc account compromise.

### F001

Có nhiều sự kiện ssh_auth_failure liên quan đến user kali từ 192.168.186.185 trên sshd-session trong khoảng 2026-10-09T19:56:13.729000+00:00 đến 2026-10-09T19:56:25.731000+00:00.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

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

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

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

Năm ssh_auth_failure records cho user kali từ 192.168.186.185 trong khoảng ngắn hỗ trợ một chuỗi thử xác thực đáng ngờ, đáp ứng mức medium theo rubric. Năm password_check_failure records thuộc user kali/Linux-01 nhưng không trực tiếp mang client source IP. Không có ssh_auth_success hoặc ssh_session_opened trong source_events; vì vậy chưa có căn cứ nâng lên high hoặc kết luận compromise.

## MITRE mapping ứng viên

- T1110.001 (supported): Năm ssh_auth_failure records cho cùng user kali từ 192.168.186.185 trên sshd-session hỗ trợ hành vi thử mật khẩu lặp lại phù hợp với T1110.001. Các password_check_failure records bổ sung quan sát về thất bại kiểm tra mật khẩu cho cùng user/host, nhưng không trực tiếp xác định client source IP hoặc quan hệ parent/child với sshd-session. Mapping mô tả hành vi thử mật khẩu, không khẳng định đăng nhập thành công hay account compromise.

## Recommendations

- Rà soát thêm source events để tìm bằng chứng xác thực thành công hoặc phiên SSH được mở cho user kali trong cùng khung thời gian.
- Xem xét review chính sách truy cập SSH, giới hạn tốc độ thử và biện pháp bảo vệ tài khoản sau khi SOC Analyst xác minh thêm.

## Giới hạn của báo cáo

- Source events chỉ ghi nhận ssh_auth_failure và password_check_failure; không có ssh_auth_success hoặc ssh_session_opened trong case.
- SSH failure records nêu client source IP và sshd-session; password-check records không trực tiếp mang client source IP, còn liên kết PID/parent-child chưa được xác minh đầy đủ.
- Bằng chứng hỗ trợ chuỗi thử xác thực đáng ngờ nhưng chưa chứng minh account compromise hoặc truy cập trái phép.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
