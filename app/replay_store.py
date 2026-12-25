"""Read-only loader for honestly labeled cached evaluation replays (DEMO_MODE=replay)."""

from __future__ import annotations

import json
from pathlib import Path

EVAL_LATEST_PATH = Path(__file__).resolve().parent.parent / "eval" / "results" / "eval_latest.json"


def load_replay_bundle(path: Path = EVAL_LATEST_PATH) -> dict | None:
    """Return the latest saved evaluation report JSON, or None if not generated yet."""
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
