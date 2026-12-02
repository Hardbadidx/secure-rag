"""Real-model test. Skipped unless sentence-transformers is installed AND the pinned
revision is already in the local Hugging Face cache. Never downloads (offline mode)."""

from __future__ import annotations

import math
import os

import pytest

from secure_rag.retrieval.embedder import EMBED_MODEL, EMBED_REVISION

st = pytest.importorskip("sentence_transformers")
hub = pytest.importorskip("huggingface_hub")


def _cached() -> bool:
    p = hub.try_to_load_from_cache(EMBED_MODEL, "config.json", revision=EMBED_REVISION)
    return isinstance(p, str)


pytestmark = pytest.mark.skipif(not _cached(), reason="pinned embedder revision not in local cache")


def test_pinned_e5_embeds_multilingual_queries(monkeypatch):
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    monkeypatch.setenv("TRANSFORMERS_OFFLINE", "1")
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    from secure_rag.retrieval.embedder import SentenceTransformerEmbedder

    e = SentenceTransformerEmbedder()
    (p,) = e.embed_passages(["Annual leave is 22 days per calendar year."])
    en, es, off = e.embed_queries(
        ["How many days of annual leave?", "¿Cuántos días de vacaciones anuales?", "Bike storage"]
    )
    assert len(p) == 384 and math.isclose(sum(x * x for x in p), 1.0, rel_tol=1e-4)

    def dot(a, b):
        return sum(x * y for x, y in zip(a, b, strict=True))

    assert dot(p, en) > dot(p, off) and dot(p, es) > dot(p, off)
