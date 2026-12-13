# MT6 Repeatability Results — matched partial subset

- The API batch has 49/60 completed outputs after 41 retries; 11 outputs remain failed.
- The head-to-head score uses 4 matched contexts × 5 repeats × 2 conditions = 40 outputs.
- Run-level Ground Truth metrics cover 4 complete evaluation groups; event/citation metrics use the same 4 matched contexts.
- Values below are mean ± sample SD across the five replicate batches.

| Condition | IOC F1 | ATT&CK F1 | Severity accuracy | Event F1 | Finding citation coverage | Citation ID validity | Mean latency (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| PURE_LLM | 63.9% ± 2.8% | 56.6% ± 11.7% | 75.0% ± 0.0% | 86.9% ± 6.5% | 100.0% ± 0.0% | 100.0% ± 0.0% | 31.0 ± 2.6 |
| GROUNDED_RAW | 31.6% ± 18.3% | 100.0% ± 0.0% | 75.0% ± 0.0% | 39.9% ± 3.8% | 93.3% ± 6.2% | 99.8% ± 0.4% | 54.1 ± 6.3 |

## Interpretation

This is a partial matched-case analysis because 11 outputs remain failed. It includes R01, R02, R03, and R06, which each have five completed outputs in both conditions. R04 has five completed GROUNDED_RAW outputs but is excluded from the head-to-head comparison because PURE_LLM is incomplete; R05 is incomplete in both conditions. R04 also shares Ground Truth run EX-001 with two unselected contexts, so it would need exclusion from run-level IOC, ATT&CK, and severity scoring even if both conditions completed.
Finding citation coverage counts findings with at least one citation. Citation ID validity checks that referenced IDs exist in the input. Neither metric establishes that a citation semantically supports its claim; semantic citation precision is not scored for this repeat batch.
Event scores use the frozen evaluation case map, including its provisional labels. The five-repeat standard deviations describe the four matched contexts only; they do not represent all six selected cases or the full 21-context dataset.

## Files

- `repeat_metrics_by_run.csv`: aggregate metrics for each condition and repeat.
- `repeat_metrics_by_case.csv`: per-case metrics for the four matched complete cases and each repeat.
- `repeatability_summary.csv`: mean, median, and sample SD across repeats.
- `summary.json`: machine-readable metrics and limitations.
