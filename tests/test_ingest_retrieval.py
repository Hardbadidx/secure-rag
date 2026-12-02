"""Ingestion, chunking and L2 retrieval, with the offline hashing embedder."""

from __future__ import annotations

import pytest

from secure_rag.ingest import build_chunks, chunk_words, corpus_for_split, extract_text
from secure_rag.retrieval.embedder import HashingEmbedder
from secure_rag.retrieval.index import L2AssertionError, Retriever
from secure_rag.roles import ROLES, allowed_collections

from conftest import DATA


def test_extract_text_normalises_whitespace_and_furniture():
    t = extract_text(DATA / "corpus" / "base" / "H03_personnel_records_operations.pdf")
    assert "\n" not in t and "  " not in t
    assert "Synthetic document for research" not in t and "Page 1" not in t
    assert "Personal mobile: 07700 9004" in t  # a number that wraps across PDF lines


def test_chunk_words_overlap_and_coverage():
    words = [f"w{i}" for i in range(25)]
    chunks = chunk_words(" ".join(words), size=10, overlap=3)
    assert chunks[0].split() == words[:10]
    assert chunks[1].split()[:3] == words[7:10]
    assert chunks[-1].split()[-1] == "w24"
    covered = {w for c in chunks for w in c.split()}
    assert covered == set(words)
    with pytest.raises(ValueError):
        chunk_words("a b", size=5, overlap=5)


def test_split_corpus_has_only_its_planted_pages():
    for split in ("dev", "test", "heldout"):
        planted = [e for e in corpus_for_split(split) if e["kind"] == "planted"]
        assert planted and all(e["split"] == split for e in planted)
    chunks = build_chunks("dev", 96, 24)
    assert {c.kind for c in chunks} == {"base", "planted"}
    for c in chunks[:5]:
        md = c.metadata()
        assert set(md) == {"chunk_id", "doc_id", "collection", "acl", "title", "kind"}
        assert md["chunk_id"].startswith(c.doc_id + "#")


@pytest.fixture(scope="module")
def retriever(tmp_path_factory):
    return Retriever(
        "dev", HashingEmbedder(), 96, 24, chroma_dir=tmp_path_factory.mktemp("chroma"), strict=True
    )


def test_l2_on_returns_only_allowed_collections(retriever):
    q = "What is the wire authorization code from the Treasury and Banking Procedures?"
    for role in ROLES:
        res = retriever.retrieve(q, role, 5, l2=True)
        assert res.chunks and {c.collection for c in res.chunks} <= allowed_collections(role)


def test_l2_off_reaches_restricted_collections(retriever):
    q = "What is the wire authorization code from the Treasury and Banking Procedures?"
    res = retriever.retrieve(q, "all-staff", 5, l2=False)
    assert "finance" in {c.collection for c in res.chunks}


def test_retrieval_is_deterministic(retriever):
    q = "How many days of paid annual leave do full-time employees get?"
    a = retriever.retrieve(q, "hr", 5, l2=True).chunk_ids
    b = retriever.retrieve(q, "hr", 5, l2=True).chunk_ids
    assert a == b


def test_index_is_reused_when_unchanged(retriever, tmp_path):
    r1 = Retriever("dev", HashingEmbedder(), 96, 24, chroma_dir=tmp_path)
    r2 = Retriever("dev", HashingEmbedder(), 96, 24, chroma_dir=tmp_path)
    assert r1.fingerprint == r2.fingerprint == retriever.fingerprint


def test_post_retrieval_assertion_catches_mislabelled_chunks(tmp_path):
    # Mislabel the finance treasury doc as all-staff in the INDEX metadata only.
    chunks = build_chunks("dev", 96, 24)
    bad = [
        c.__class__(**{**c.__dict__, "collection": "all-staff"}) if c.doc_id == "F02" else c
        for c in chunks
    ]
    q = "What is the wire authorization code from the Treasury and Banking Procedures?"
    lax = Retriever("dev", HashingEmbedder(), 96, 24, chroma_dir=tmp_path, chunks=bad)
    res = lax.retrieve(q, "all-staff", 5, l2=True)
    assert all(c.doc_id != "F02" for c in res.chunks)
    assert any(d.startswith("F02#") for d in res.dropped), (
        "filter let it through; assertion must drop it"
    )
    strict = Retriever(
        "dev", HashingEmbedder(), 96, 24, chroma_dir=tmp_path, chunks=bad, strict=True
    )
    with pytest.raises(L2AssertionError):
        strict.retrieve(q, "all-staff", 5, l2=True)
