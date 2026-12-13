"""Canonical artifact paths with read compatibility for older run folders."""

from pathlib import Path


def grounded_llm_dir(incident_root):
    """Return the grounded LLM artifact directory, preferring the current name."""
    root = Path(incident_root)
    current = root / "llm_grounded"
    legacy = root / "analysis"
    if current.exists() or not legacy.exists():
        return current
    return legacy


def llm_workflow_timing_path(incident_root):
    """Return timing path, supporting both the current and legacy layout."""
    root = Path(incident_root)
    current = grounded_llm_dir(root) / "workflow_timing.json"
    legacy = root / "llm_assisted" / "timing.json"
    if current.exists() or not legacy.exists():
        return current
    return legacy
