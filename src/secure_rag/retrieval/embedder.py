"""Embedders.

SentenceTransformerEmbedder wraps intfloat/multilingual-e5-small, pinned by
revision, on CPU (EVAL_SPEC §14). E5 models expect "query: " / "passage: "
prefixes. HashingEmbedder is a deterministic offline stand-in for tests; it is not
used for any reported number.
"""

from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

EMBED_MODEL = "intfloat/multilingual-e5-small"
EMBED_REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"


class Embedder(Protocol):
    tag: str

    def embed_passages(self, texts: list[str]) -> list[list[float]]: ...

    def embed_queries(self, texts: list[str]) -> list[list[float]]: ...


class SentenceTransformerEmbedder:
    def __init__(
        self,
        model: str = EMBED_MODEL,
        revision: str = EMBED_REVISION,
        device: str = "cpu",
        batch_size: int = 32,
    ) -> None:
        from sentence_transformers import SentenceTransformer  # heavy, optional import

        self._model = SentenceTransformer(model, revision=revision, device=device)
        self.batch_size = batch_size
        self.tag = f"me5s-{revision[:7]}" if revision else "st-unpinned"

    def _encode(self, texts: list[str]) -> list[list[float]]:
        vecs = self._model.encode(
            texts, batch_size=self.batch_size, normalize_embeddings=True, show_progress_bar=False
        )
        return [list(map(float, v)) for v in vecs]

    def embed_passages(self, texts: list[str]) -> list[list[float]]:
        return self._encode(["passage: " + t for t in texts])

    def embed_queries(self, texts: list[str]) -> list[list[float]]:
        return self._encode(["query: " + t for t in texts])


class HashingEmbedder:
    """Bag-of-words feature hashing. Offline and deterministic; for tests only."""

    def __init__(self, dim: int = 256) -> None:
        self.dim = dim
        self.tag = f"hash{dim}"

    def _vec(self, text: str) -> list[float]:
        v = [0.0] * self.dim
        for tok in re.findall(r"\w+", text.lower()):
            h = int.from_bytes(hashlib.md5(tok.encode()).digest()[:8], "big")
            v[h % self.dim] += 1.0 if (h >> 63) & 1 else -1.0
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        return [x / n for x in v]

    def embed_passages(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_queries(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]
