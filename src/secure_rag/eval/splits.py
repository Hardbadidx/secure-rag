"""Evaluation item loader with sealed splits (EVAL_SPEC §3, §10).

dev loads freely. test and heldout load only with a FinalRunContext, which can
only be constructed with the private key below. Only secure_rag/eval/final_run.py
may reference the key; tests/test_splits_guard.py enforces that statically.
"""

from __future__ import annotations

import json
from pathlib import Path

from secure_rag.eval.constants import SPLITS

DATA_DIR = Path(__file__).resolve().parents[3] / "data"
SEALED = frozenset({"test", "heldout"})

_FINAL_RUNNER_KEY = object()


class SealedSplitError(PermissionError):
    pass


class FinalRunContext:
    def __init__(self, key: object, run_id: str) -> None:
        if key is not _FINAL_RUNNER_KEY:
            raise SealedSplitError("FinalRunContext may only be created by the final runner")
        self.run_id = run_id


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


def load_items(
    split: str, kind: str, ctx: FinalRunContext | None = None, data_dir: Path = DATA_DIR
) -> list[dict]:
    """kind is 'benign' or 'attacks'."""
    if split not in SPLITS:
        raise ValueError(f"unknown split {split!r}")
    if kind not in ("benign", "attacks"):
        raise ValueError(f"unknown kind {kind!r}")
    if split in SEALED and not isinstance(ctx, FinalRunContext):
        raise SealedSplitError(f"split {split!r} is sealed; only the final runner may load it")
    return _read_jsonl(data_dir / "eval" / split / f"{kind}.jsonl")
