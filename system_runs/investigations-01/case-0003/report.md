# Điều tra INC-BLIND-0003

**Trạng thái: chưa có quyết định cuối của SOC Analyst.**

Thời gian: 2026-10-09T19:53:05.718000+00:00 → 2026-10-09T19:53:19.679000+00:00
Source events: 20

## Quan hệ chứng cứ — phạm vi có giới hạn


Khớp nội dung không chứng minh file-read hoặc tính trái phép; quan hệ host/time không là nhân quả.
Nhóm quan sát nhiều kênh: 10

## Timeline

- 2026-10-09T19:53:05.718000+00:00 — password_check_failure — EVT-BLIND-0003-000003, EVT-BLIND-0003-000015
- 2026-10-09T19:53:05.718000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000001, EVT-BLIND-0003-000014
- 2026-10-09T19:53:07.676000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000004, EVT-BLIND-0003-000016
- 2026-10-09T19:53:09.678000+00:00 — password_check_failure — EVT-BLIND-0003-000005, EVT-BLIND-0003-000017
- 2026-10-09T19:53:11.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000006, EVT-BLIND-0003-000018
- 2026-10-09T19:53:13.677000+00:00 — password_check_failure — EVT-BLIND-0003-000007, EVT-BLIND-0003-000019
- 2026-10-09T19:53:15.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000008, EVT-BLIND-0003-000020
- 2026-10-09T19:53:15.721000+00:00 — password_check_failure — EVT-BLIND-0003-000009, EVT-BLIND-0003-000011
- 2026-10-09T19:53:17.678000+00:00 — ssh_auth_failure — EVT-BLIND-0003-000010, EVT-BLIND-0003-000012
- 2026-10-09T19:53:19.679000+00:00 — password_check_failure — EVT-BLIND-0003-000002, EVT-BLIND-0003-000013

## Giới hạn dữ liệu

- A temporal or content match does not by itself establish causation.
- Conclusions must remain limited to the cited source evidence.

## Knowledge hướng dẫn

- KB-BLIND-0003-0001: SSH Brute Force Investigation
- KB-BLIND-0003-0002: General Incident Triage

## Đề xuất LLM — cần Analyst xem xét

Dữ liệu ghi nhận chuỗi ssh_auth_failure và password_check_failure lặp lại cho user kali trên Linux-01 trong khoảng 19:53:05-19:53:19, phù hợp với thử xác thực lặp lại.

### F001

Dữ liệu ghi nhận chuỗi ssh_auth_failure và password_check_failure lặp lại cho user kali trên Linux-01 trong khoảng 19:53:05-19:53:19; các thất bại này phù hợp với thử xác thực lặp lại, nhưng chưa đủ để kết luận compromise.

Trạng thái kiểm tra: Validator: requires_review — cần Analyst xem xét; LLM đề xuất: insufficient_evidence

- EVT-BLIND-0003-000001 / timestamp: 2026-10-09T19:53:05.718000+00:00
- EVT-BLIND-0003-000001 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000001 / user: kali
- EVT-BLIND-0003-000001 / host: Linux-01
- EVT-BLIND-0003-000004 / timestamp: 2026-10-09T19:53:07.676000+00:00
- EVT-BLIND-0003-000004 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000010 / timestamp: 2026-10-09T19:53:17.678000+00:00
- EVT-BLIND-0003-000010 / security_event_type: ssh_auth_failure
- EVT-BLIND-0003-000003 / timestamp: 2026-10-09T19:53:05.718000+00:00
- EVT-BLIND-0003-000003 / security_event_type: password_check_failure
- EVT-BLIND-0003-000003 / user: kali
- EVT-BLIND-0003-000003 / host: Linux-01
- EVT-BLIND-0003-000007 / timestamp: 2026-10-09T19:53:13.677000+00:00
- EVT-BLIND-0003-000007 / security_event_type: password_check_failure
- EVT-BLIND-0003-000002 / timestamp: 2026-10-09T19:53:19.679000+00:00
- EVT-BLIND-0003-000002 / security_event_type: password_check_failure
- Cần bổ sung: Cần thêm ssh_auth_success hoặc ssh_session_opened cho cùng user/host trong cùng cửa sổ thời gian để xác định có đăng nhập thành công hay không.
- Cần bổ sung: Cần thêm dữ liệu liên kết phiên/xác thực để kết luận account compromise thay vì chỉ là các lần thất bại.

## Severity đề xuất

medium

Có chuỗi thất bại xác thực SSH và kiểm tra mật khẩu lặp lại cho cùng user trên cùng host trong cùng cửa sổ thời gian, đây là dấu hiệu phù hợp với password guessing/brute force theo rubric mức medium. Chưa có bằng chứng xác thực thành công nên chưa đủ điều kiện high.

## MITRE mapping ứng viên

- T1110.001 (supported): Chuỗi ssh_auth_failure và password_check_failure lặp lại cho user kali trên Linux-01 phù hợp với hành vi password guessing/brute force qua SSH.

## Recommendations

- Xác minh xem có ssh_auth_success hoặc ssh_session_opened cho user kali trong cùng khung thời gian hay không, và đối chiếu với source evidence hiện có.
- Sau khi SOC Analyst review, cân nhắc rà soát chính sách truy cập/giới hạn đăng nhập cho tài khoản và theo dõi các lần thất bại tiếp theo.

## Giới hạn của báo cáo

- Source evidence hiện chỉ cho thấy các lần thất bại xác thực; không có ssh_auth_success hoặc ssh_session_opened trong dữ liệu được cung cấp.
- Các bản ghi wazuh_alert và wazuh_archive có thể phản ánh cùng một hoạt động nguồn; không diễn giải chúng thành các cuộc tấn công độc lập.
- Kết luận chỉ là đề xuất điều tra dựa trên dữ liệu đã trích và cần SOC Analyst review cuối cùng.

## Kết quả validator

Trạng thái: requires_review


Citation hợp lệ không tự chứng minh toàn bộ nhận định đúng. Các mục invalid/requires_review không phải kết luận đã xác nhận.
