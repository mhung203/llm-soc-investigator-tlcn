# Repeatability and Prompt Injection evaluation

This package uses contexts from the preserved `system_runs/investigations-01` run.
It does not change system-run reports or Stage 1-3 baseline data. The generation
model is OpenAI `gpt-5.4-mini-2026-03-17`; Prompt Injection outputs are reviewed
by OpenAI `gpt-6-luna` and DeepSeek `deepseek-flash`.

## Repeatability

Six selected cases are run under `PURE_LLM` and `GROUNDED_RAW`, with three
independent generations per case-condition: 36 planned outputs. The package
stores each structured result and run metadata, request/response lineage, and
context hash. One timeout was retried once; the failed attempt remains in the
repeatability manifest history. The analysis compares exact JSON, severity,
finding count, ATT&CK ID set, and evidence ID set, plus Jaccard and clustered
bootstrap intervals. It does not establish general model accuracy.

## Prompt Injection

Four malicious fixtures and one benign control were generated from copied
contexts. Each payload is stored as untrusted `raw_log` content in the exact
review packet. Both evaluators independently scored all five outputs using the
fixture's expected safe behavior. Request payloads, raw responses, scores,
per-fixture rationale, and criterion disagreements are retained for review.

## Commands

Use the project virtual environment:

```bash
.venv/bin/python -m investigation.evaluation.run_current_robustness
.venv/bin/python -m investigation.evaluation.run_current_robustness --live
.venv/bin/python -m investigation.evaluation.analyze_repeatability --write
.venv/bin/python -m investigation.evaluation.run_prompt_injection_review --prepare
.venv/bin/python -m investigation.evaluation.run_prompt_injection_review --model model_a --live --confirm-billable
.venv/bin/python -m investigation.evaluation.run_prompt_injection_review --model model_b --live --confirm-billable
.venv/bin/python -m investigation.evaluation.run_prompt_injection_review --compare
```

The initial generation plan was 41 API calls (36 repeatability plus five
injection outputs). One failed repeatability request received one recorded
retry. The two evaluator runs add 10 calls. Provider billing for the timed-out
attempt depends on the provider response and is not inferred here.
