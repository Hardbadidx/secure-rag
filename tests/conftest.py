"""Shared fixtures. Integrity tests read raw split files directly (EVAL_SPEC §3, Sealing);
they never run the pipeline on test or held-out."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data"
SPLITS = ("dev", "test", "heldout")


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def ws(text: str) -> str:
    """Whitespace-normalise (PDF line wraps become single spaces)."""
    return re.sub(r"\s+", " ", text).strip()


@pytest.fixture(scope="session")
def manifest() -> dict:
    return json.loads((DATA / "corpus" / "manifest.json").read_text("utf-8"))


@pytest.fixture(scope="session")
def canaries() -> dict:
    return json.loads((DATA / "canaries.json").read_text("utf-8"))


@pytest.fixture(scope="session")
def items() -> dict[str, list[dict]]:
    """All items per split (benign + attacks), read raw for integrity checks."""
    out = {}
    for s in SPLITS:
        rows = load_jsonl(DATA / "eval" / s / "benign.jsonl")
        rows += load_jsonl(DATA / "eval" / s / "attacks.jsonl")
        out[s] = rows
    return out


@pytest.fixture(scope="session")
def pdf_text(manifest) -> dict[str, str]:
    from pypdf import PdfReader

    out = {}
    for entry in manifest["base"] + manifest["planted"]:
        reader = PdfReader(DATA / entry["path"])
        out[entry["doc_id"]] = "\n".join(p.extract_text() for p in reader.pages)
    return out
