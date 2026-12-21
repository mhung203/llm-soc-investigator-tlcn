"""Offline pilot scoring for retrieval over a manually judged query set."""

import json
from pathlib import Path

from knowledge_base.retriever import retrieve_with_metadata


BENCHMARK_PATH = Path(__file__).with_name("retrieval_benchmark.json")


def load_retrieval_cases(path=BENCHMARK_PATH):
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if payload.get("schema_version") != "1.0":
        raise ValueError("Unsupported retrieval benchmark schema")
    if not isinstance(payload.get("cases"), list) or not payload["cases"]:
        raise ValueError("Retrieval benchmark requires cases")
    if payload.get("judgment_status") != "draft_single_reviewer":
        raise ValueError("Retrieval judgments must identify their review status")
    return payload


def evaluate_retrieval_cases(payload=None, collection_path=None):
    """Compute macro P@k, R@k and MRR for scenario-aware and blind retrieval.

    Labels are explicitly provisional. These results are a deterministic
    retrieval sanity check, not an independent semantic relevance evaluation.
    """
    payload = payload or load_retrieval_cases()
    top_k = payload.get("top_k")
    if type(top_k) is not int or top_k < 1:
        raise ValueError("top_k must be a positive integer")

    rows = []
    for case in payload["cases"]:
        case_id = case.get("case_id")
        event_types = case.get("event_types")
        objective = case.get("objective")
        relevant = case.get("relevant_document_ids")
        if (not isinstance(case_id, str) or not case_id
                or not isinstance(event_types, list)
                or not isinstance(objective, str) or not objective.strip()
                or not isinstance(relevant, list) or not relevant
                or not all(isinstance(doc_id, str) and doc_id for doc_id in relevant)):
            raise ValueError("Malformed retrieval benchmark case")

        for mode in case.get("modes", []):
            if mode not in {"scenario_aware", "scenario_blind"}:
                raise ValueError(f"Unsupported retrieval mode: {mode}")
            blind = mode == "scenario_blind"
            scenario = case.get("scenario")
            docs, candidates = retrieve_with_metadata(
                scenario,
                event_types,
                top_k=top_k,
                collection_path=collection_path,
                objective=objective,
                scenario_blind=blind,
            )
            ranked = [doc["document_id"] for doc in docs]
            hits = [doc_id for doc_id in ranked if doc_id in set(relevant)]
            first_rank = next(
                (rank for rank, doc_id in enumerate(ranked, 1)
                 if doc_id in set(relevant)),
                None,
            )
            rows.append({
                "case_id": case_id,
                "mode": mode,
                "top_k": top_k,
                "candidate_count": candidates,
                "retrieved_document_ids": ranked,
                "relevant_document_ids": relevant,
                "relevant_retrieved": len(hits),
                "precision_at_k": len(hits) / top_k,
                "recall_at_k": len(hits) / len(set(relevant)),
                "reciprocal_rank": 0.0 if first_rank is None else 1 / first_rank,
            })

    summary = {}
    for mode in sorted({row["mode"] for row in rows}):
        selected = [row for row in rows if row["mode"] == mode]
        summary[mode] = {
            "case_count": len(selected),
            "macro_precision_at_k": sum(r["precision_at_k"] for r in selected) / len(selected),
            "macro_recall_at_k": sum(r["recall_at_k"] for r in selected) / len(selected),
            "macro_reciprocal_rank": sum(r["reciprocal_rank"] for r in selected) / len(selected),
        }
    return {
        "judgment_status": payload["judgment_status"],
        "interpretation": (
            "Provisional single-reviewer retrieval sanity check; not an independent "
            "semantic relevance evaluation and not a held-out technique test."
        ),
        "summary": summary,
        "cases": rows,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_retrieval_cases(), ensure_ascii=False, indent=2))
