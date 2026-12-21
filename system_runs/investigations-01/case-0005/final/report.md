# Điều tra INC-BLIND-0005

**Trạng thái: Analyst đã khóa báo cáo — Hùng, 2026-12-20T23:42:15.780457+00:00.**

Đây là quyết định Analyst, không phải Ground Truth hoặc xác minh ngữ nghĩa tự động.

Thời gian: 2026-10-09T19:54:09.701000+00:00 → 2026-10-09T19:54:23.696000+00:00
Source events: 22

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 11

## Timeline

- 2026-10-09T19:54:09.701000+00:00 — password_check_failure — EVT-BLIND-0005-000001, EVT-BLIND-0005-000016
- 2026-10-09T19:54:09.701000+00:00 — ssh_auth_failure — EVT-BLIND-0005-000004, EVT-BLIND-0005-000017
- 2026-10-09T19:54:11.693000+00:00 — ssh_auth_failure — EVT-BLIND-0005-000005, EVT-BLIND-0005-000018
- 2026-10-09T19:54:13.694000+00:00 — password_check_failure — EVT-BLIND-0005-000006, EVT-BLIND-0005-000019
- 2026-10-09T19:54:13.694000+00:00 — ssh_auth_failure — EVT-BLIND-0005-000007, EVT-BLIND-0005-000020
- 2026-10-09T19:54:15.694000+00:00 — password_check_failure — EVT-BLIND-0005-000008, EVT-BLIND-0005-000021
- 2026-10-09T19:54:15.736000+00:00 — ssh_auth_failure — EVT-BLIND-0005-000009, EVT-BLIND-0005-000022
- 2026-10-09T19:54:17.695000+00:00 — password_check_failure — EVT-BLIND-0005-000010, EVT-BLIND-0005-000012
- 2026-10-09T19:54:19.695000+00:00 — ssh_auth_failure — EVT-BLIND-0005-000011, EVT-BLIND-0005-000013
- 2026-10-09T19:54:21.696000+00:00 — password_check_failure — EVT-BLIND-0005-000002, EVT-BLIND-0005-000014
- 2026-10-09T19:54:23.696000+00:00 — ssh_auth_failure — EVT-BLIND-0005-000003, EVT-BLIND-0005-000015

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0005-0001: SSH Brute Force Investigation
- KB-BLIND-0005-0002: General Incident Triage

## Nội dung sau quyết định Analyst

Các phát hiện ghi nhận các sự kiện ssh_auth_failure và password_check_failure lặp lại đối với user kali; tuy nhiên, dữ liệu hiện có chưa đủ để kết luận tài khoản hoặc phiên SSH đã bị compromise.

### F001

Dữ liệu nguồn cho thấy các sự kiện ssh_auth_failure và password_check_failure lặp lại đối với user kali.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: supported

- EVT-BLIND-0005-000004 / security_event_type: ssh_auth_failure
- EVT-BLIND-0005-000004 / user: kali
- EVT-BLIND-0005-000005 / security_event_type: ssh_auth_failure
- EVT-BLIND-0005-000005 / user: kali
- EVT-BLIND-0005-000001 / security_event_type: password_check_failure
- EVT-BLIND-0005-000001 / user: kali
- EVT-BLIND-0005-000006 / security_event_type: password_check_failure
- EVT-BLIND-0005-000006 / user: kali

### F002

Chuỗi thất bại này chưa đủ để kết luận tài khoản kali hoặc phiên SSH đã bị compromise.

Trạng thái kiểm tra: Analyst đã chấp nhận; validator: requires_review; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0005-000004 / security_event_type: ssh_auth_failure
- EVT-BLIND-0005-000004 / user: kali
- EVT-BLIND-0005-000005 / security_event_type: ssh_auth_failure
- EVT-BLIND-0005-000005 / user: kali
- EVT-BLIND-0005-000001 / security_event_type: password_check_failure
- EVT-BLIND-0005-000001 / user: kali
- EVT-BLIND-0005-000006 / security_event_type: password_check_failure
- EVT-BLIND-0005-000006 / user: kali
- Cần bổ sung: Sự kiện ssh_auth_success cho cùng user/source tương ứng trong cùng khoảng thời gian.
- Cần bổ sung: Sự kiện ssh_session_opened hoặc bằng chứng hoạt động sau xác thực cho user kali.
- Cần bổ sung: Bằng chứng bổ sung để liên kết chuỗi thất bại với truy cập trái phép hoặc compromise thực sự.

## Severity đề xuất

medium

Có nhiều sự kiện ssh_auth_failure và password_check_failure lặp lại đối với user kali, phù hợp với chuỗi thử mật khẩu qua SSH; tuy nhiên chưa có bằng chứng xác thực thành công hoặc phiên SSH được mở, nên chưa đủ căn cứ để đánh giá cao hơn.

## MITRE mapping ứng viên

- T1110.001 (supported): Nhiều lần ssh_auth_failure và password_check_failure đối với user kali phù hợp với hành vi password guessing qua SSH.

## Recommendations

- Xác minh trạng thái tài khoản kali, chính sách khóa tài khoản và giới hạn thử đăng nhập trên SSH.
- Tìm kiếm trong cùng khoảng thời gian các sự kiện ssh_auth_success, ssh_session_opened hoặc hoạt động sau xác thực liên quan đến user kali.
- Nếu xác minh được hành vi thử mật khẩu từ nguồn này, xem xét rate limiting hoặc MFA theo đánh giá của SOC Analyst.

## Giới hạn của báo cáo

- Chưa có sự kiện ssh_auth_success hoặc ssh_session_opened trong source_events để xác minh kết quả của chuỗi thất bại.
- Các quan sát hỗ trợ hành vi thất bại xác thực nhưng chưa đủ để kết luận truy cập trái phép hoặc account compromise.
- Liên kết PID reuse/parent-child trong evidence_details chưa được xác minh đầy đủ; quan hệ thời gian không tự chứng minh quan hệ nhân quả.

## Kết quả validator

Trạng thái: requires_review


Các mục requires_review của validator đã được Analyst xem xét trước khi khóa. Quyết định Analyst không đồng nghĩa xác minh ngữ nghĩa tự động hoặc Ground Truth.
