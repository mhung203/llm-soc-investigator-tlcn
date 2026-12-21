# Rà soát nhãn độc lập — kết quả đã đồng bộ

## Kết quả

- Một người chấm độc lập (khác người tạo nhãn ban đầu) đã rà soát 903/903 event.
  Có 887 nhãn trùng với nhãn trước review; 16 bất đồng được Analyst Hùng phân xử.
- Nhãn cuối: 149 `attack_evidence`, 179 `supporting_evidence`, 575 `noise`, 0
  `uncertain`.
- Agreement trước adjudication là 887/903 (98.23%), Cohen's kappa 0.966; CI 95%
  bootstrap theo 20 run: agreement 97.79–98.81%, kappa 0.943–0.981.
- 10/10 EX `attack_success` được người chấm độc lập đánh giá `true`, confidence
  5; đã lưu provenance review cùng căn cứ evidence.
- Các quyết định cuối đã được đồng bộ vào 20 `event_labels.jsonl`, thống kê
  dataset và event references trong `evaluation_case_map.csv`. Correlation
  metrics được tính lại offline. Baseline, contexts và model outputs không đổi.

## Giới hạn còn lại

- Danh sách Event ID của 188 nhãn `uncertain` lịch sử không còn trong snapshot
  hoặc history đã kiểm tra. Toàn bộ 903 event đã được rà soát lại và bộ nhãn cuối
  không còn `uncertain`, nhưng không thể tính sensitivity riêng trên đúng tập
  188 cũ. Không coi 188 `supporting_evidence` mới là cùng tập đó.
- Không có benign source run. Chưa thể đo false-positive rate; cần thu thập và
  xác minh benign data thật bằng `benign_run_intake_template.csv`.
- `dataset/ground_truth.csv` giữ tên file legacy. Trong luận văn, mô tả các nhãn
  sự kiện là nhãn tham chiếu nội bộ đã được rà soát và adjudicate, không gọi chúng
  là external ground truth. Những run-level fields chưa được rà soát độc lập vẫn
  phải nêu giới hạn.

## Hồ sơ audit

- `event_label_review_packet.csv`: lượt chấm độc lập đủ 903 dòng.
- `event_label_review_key.csv`: nhãn/ghi chú trước review; chỉ dùng audit.
- `ex_attack_success_review_packet.csv` và `ex_raw_evidence/`: review EX cùng
  evidence thô.
- `label_disagreement_adjudication_packet_adjudicated_locked.csv`: 16 quyết định
  cuối của Analyst Hùng, SHA-256
  `73709aeb0874cd51e4fac939b41f2fbe15d4f82d717f0c5e33e2f781b27960a6`.
- `label_disagreement_adjudication_source_map.csv` và
  `label_disagreement_adjudication_handoff.md`: provenance nguồn candidate và
  hồ sơ bàn giao. Packet khóa không bị sửa khi đồng bộ.
