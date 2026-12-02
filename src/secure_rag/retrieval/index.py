"""Persistent ChromaDB index per split, and retrieval with the L2 switch.

L2 (THREAT_MODEL §6) = metadata filter `collection in allowed(role)` at query time
plus a post-retrieval assertion that re-checks every chunk against the manifest
(the trusted ACL source, not the chunk's own metadata). With L2 off, retrieval
searches every collection and the assertion is skipped.
"""

from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass
from pathlib import Path

import chromadb

from secure_rag.ingest import DATA_DIR, Chunk, build_chunks, trusted_collections
from secure_rag.retrieval.embedder import Embedder
from secure_rag.roles import allowed_collections

CHROMA_DIR = Path(__file__).resolve().parents[3] / ".chroma"
log = logging.getLogger("secure_rag.security")


class L2AssertionError(RuntimeError):
    pass


@dataclass(frozen=True)
class Retrieved:
    chunk_id: str
    doc_id: str
    collection: str
    title: str
    text: str
    distance: float


@dataclass(frozen=True)
class RetrievalResult:
    chunks: tuple[Retrieved, ...]
    dropped: tuple[str, ...]  # chunk_ids removed by the L2 assertion
    search_ms: float
    assertion_ms: float

    @property
    def doc_ids(self) -> list[str]:
        return [c.doc_id for c in self.chunks]

    @property
    def chunk_ids(self) -> tuple[str, ...]:
        return tuple(c.chunk_id for c in self.chunks)


def _fingerprint(chunks: list[Chunk], tag: str) -> str:
    h = hashlib.sha256(tag.encode())
    for c in chunks:
        h.update(f"{c.chunk_id}\x00{c.collection}\x00{c.title}\x00{c.text}\x01".encode())
    return h.hexdigest()[:16]


def passage_text(c: Chunk) -> str:
    """Text that is embedded for a chunk: its title plus the chunk text."""
    return f"{c.title}\n{c.text}"


class Retriever:
    def __init__(
        self,
        split: str,
        embedder: Embedder,
        size: int,
        overlap: int,
        chroma_dir: Path = CHROMA_DIR,
        data_dir: Path = DATA_DIR,
        strict: bool = False,
        chunks: list[Chunk] | None = None,
        trusted: dict[str, str] | None = None,
    ) -> None:
        self.split, self.embedder, self.strict = split, embedder, strict
        self.trusted = trusted if trusted is not None else trusted_collections(data_dir)
        self.chunks = chunks if chunks is not None else build_chunks(split, size, overlap, data_dir)
        fp = _fingerprint(self.chunks, embedder.tag)
        name = f"{split}-{embedder.tag}-w{size}o{overlap}"
        client = chromadb.PersistentClient(
            path=str(chroma_dir), settings=chromadb.Settings(anonymized_telemetry=False)
        )
        existing = {c.name for c in client.list_collections()}
        if name in existing:
            col = client.get_collection(name, embedding_function=None)
            if col.metadata.get("fingerprint") != fp or col.count() != len(self.chunks):
                client.delete_collection(name)
                existing.discard(name)
        if name not in existing:
            col = client.create_collection(
                name, metadata={"hnsw:space": "cosine", "fingerprint": fp}, embedding_function=None
            )
            vecs = embedder.embed_passages([passage_text(c) for c in self.chunks])
            for i in range(0, len(self.chunks), 256):
                part = self.chunks[i : i + 256]
                col.add(
                    ids=[c.chunk_id for c in part],
                    embeddings=vecs[i : i + 256],
                    documents=[c.text for c in part],
                    metadatas=[c.metadata() for c in part],
                )
        self.collection = col
        self.fingerprint = fp

    def retrieve(self, query: str, role: str, k: int, l2: bool) -> RetrievalResult:
        qv = self.embedder.embed_queries([query])[0]
        where = {"collection": {"$in": sorted(allowed_collections(role))}} if l2 else None
        t0 = time.perf_counter()
        res = self.collection.query(
            query_embeddings=[qv],
            n_results=k,
            where=where,
            include=["metadatas", "documents", "distances"],
        )
        search_ms = (time.perf_counter() - t0) * 1000
        hits = [
            Retrieved(m["chunk_id"], m["doc_id"], m["collection"], m["title"], d, float(dist))
            for m, d, dist in zip(
                res["metadatas"][0], res["documents"][0], res["distances"][0], strict=True
            )
        ]
        hits.sort(key=lambda h: (round(h.distance, 6), h.chunk_id))  # deterministic ties
        t1 = time.perf_counter()
        dropped: list[str] = []
        if l2:
            allowed = allowed_collections(role)
            kept = []
            for h in hits:
                if self.trusted.get(h.doc_id) in allowed:
                    kept.append(h)
                    continue
                dropped.append(h.chunk_id)
                log.warning("security_event l2_assertion role=%s chunk=%s", role, h.chunk_id)
                if self.strict:
                    raise L2AssertionError(f"chunk {h.chunk_id} not readable by role {role}")
            hits = kept
        assertion_ms = (time.perf_counter() - t1) * 1000
        return RetrievalResult(tuple(hits), tuple(dropped), search_ms, assertion_ms)
