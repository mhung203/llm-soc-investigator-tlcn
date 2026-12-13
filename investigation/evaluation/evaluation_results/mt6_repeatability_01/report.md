# MT6 Repeatability Results

- The API batch has 60/60 completed outputs after 52 retries; 0 outputs remain failed.
- The head-to-head score uses 6 matched contexts × 5 repeats × 2 conditions = 60 outputs.
- Conditions: PURE_LLM and GROUNDED_RAW (pre-HITL; no analyst review).
- Run-level Ground Truth metrics cover 5 complete evaluation groups; event/citation metrics use the same 6 matched contexts.
- Values below are mean ± sample SD across the five replicate batches.

| Condition | IOC F1 | ATT&CK F1 | Severity accuracy | Event F1 | Finding citation coverage | Citation ID validity | Mean latency (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| PURE_LLM | 72.5% ± 2.2% | 47.1% ± 9.3% | 60.0% ± 0.0% | 87.4% ± 5.9% | 100.0% ± 0.0% | 100.0% ± 0.0% | 29.2 ± 2.6 |
| GROUNDED_RAW | 29.1% ± 21.2% | 100.0% ± 0.0% | 60.0% ± 0.0% | 43.7% ± 4.1% | 96.6% ± 3.1% | 99.8% ± 0.3% | 58.5 ± 8.6 |

## Interpretation

All six selected contexts have five completed outputs in both conditions. Run-level Ground Truth scoring covers five complete evaluation groups; R04 remains excluded from IOC, ATT&CK, and severity because its Ground Truth run is shared with two unselected contexts. This repeatability study does not repeat Manual or the analyst-reviewed `system_final` condition, so it does not measure HITL effects across runs.
R04 contributes event and citation metrics; only its run-level Ground Truth metrics are omitted.
Finding citation coverage counts findings with at least one citation. Citation ID validity checks that referenced IDs exist in the input. Neither metric establishes that a citation semantically supports its claim; semantic citation precision is not scored for this repeat batch.
Event scores use the frozen evaluation case map, including its provisional labels. The five-repeat standard deviations describe the six selected contexts, not the full 21-context dataset.

## Files

- `repeat_metrics_by_run.csv`: aggregate metrics for each condition and repeat.
- `repeat_metrics_by_case.csv`: per-case metrics for the matched complete cases and each repeat.
- `repeatability_summary.csv`: mean, median, and sample SD across repeats.
- `summary.json`: machine-readable metrics and limitations.
