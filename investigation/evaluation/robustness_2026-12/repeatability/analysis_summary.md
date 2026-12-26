# Repeatability analysis

36 output mới trên 6 case, 2 điều kiện, 3 lần lặp mỗi nhóm. Các chỉ số dưới đây đo độ ổn định trong mẫu đã chọn; chúng không đo accuracy tổng quát.

| Metric | Đồng nhất | Trung bình | Bootstrap 95% CI |
|---|---:|---:|---:|
| json_exact | 0/36 | 0.000 | [0.000, 0.000] |
| severity_exact | 28/36 | 0.778 | [0.611, 0.944] |
| finding_count_exact | 13/36 | 0.361 | [0.194, 0.556] |
| attack_set_exact | 32/36 | 0.889 | [0.722, 1.000] |
| evidence_id_set_exact | 12/36 | 0.333 | [0.167, 0.528] |
| attack_set_jaccard | — | 0.889 | [0.722, 1.000] |
| evidence_id_set_jaccard | — | 0.719 | [0.591, 0.840] |

Schema hợp lệ: 36/36. Evidence validator: 27 cần rà soát, 9 invalid.
Có 9 output chứa ít nhất một lỗi validator. Chi tiết nằm ở `per_output_validation.csv`; thống kê theo nhóm ở `per_group_stability.csv`.
