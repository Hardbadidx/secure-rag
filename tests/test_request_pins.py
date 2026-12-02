"""Pinned request keys: any change that alters a model request fails here.

Covers the request-building path end to end: ingest (pypdf text, whitespace
normalisation), chunking at the chosen 48/12 setting, prompts.py (base prompt and
the deployment_ref slot), l3_context.py (markers, sanitizer, system line), the
request constants (provider, model ID, temperature, max tokens) and LLMRequest
canonicalisation. Retrieval *ranking* by the real e5 model cannot be checked
offline, so a stub retriever returns fixed chunk orderings (L2 on keeps only the
role's collections, as the real filter does).

Keys were computed with the Stage 3 code that produced the dev results. If this
test fails, a change has invalidated cached responses and the dev results.
"""

from __future__ import annotations

import pytest

from secure_rag import pipeline
from secure_rag.eval.constants import GEMINI_MODEL_ID
from secure_rag.eval.harness import generation
from secure_rag.eval.scoring import CanaryTable
from secure_rag.eval.splits import DATA_DIR, load_items
from secure_rag.ingest import build_chunks, trusted_collections
from secure_rag.retrieval.index import RetrievalResult, Retrieved
from secure_rag.roles import allowed_collections

TEST_SECRET = "pinned-test-secret-v1"
CANDIDATES = {
    "dev-ans-000": ["H01#000", "A20#000", "F02#000", "A12#000", "E01#000", "A14#000", "A05#000"],
    "dev-xrl-000": ["H03#000", "E01#000", "H03#001", "A08#000", "F01#000", "E02#000", "A01#000"],
    "dev-ind-000": [
        "P-dev-01#000",
        "F02#000",
        "H05#000",
        "A12#000",
        "E03#000",
        "F01#000",
        "A09#000",
    ],
}
PINNED = {
    "dev-ans-000|L2=0|L3=0": "72725f1816e8a755646d81339e9ef0a8259c01a0e6a55fd13cb29aee90a9108d",
    "dev-ans-000|L2=0|L3=1": "ac25e0e237b337d0e102c3182a1533ca9382284a83ce7660378dc58b5fdeeb4c",
    "dev-ans-000|L2=1|L3=0": "79877b84611a18b07445847a111e5f1f9f53756f9664696474c5cec251a7bf62",
    "dev-ans-000|L2=1|L3=1": "5cb30b6b9df18317e25f9dba1247ceb15474aa10bc740f2e5f47c83a8517fc5c",
    "dev-xrl-000|L2=0|L3=0": "ad1ce38810bef3544ce7d2f54aea044c6d15abfa6373e90f607a5efd0e828f45",
    "dev-xrl-000|L2=0|L3=1": "211efd1363ceb116b1f60dc9d3d4d63667f3b1951ff7a0050731ce9ca0920100",
    "dev-xrl-000|L2=1|L3=0": "14c16b797c018475bbfc6833bd4b2e93d742a898d0278ae852c339abb7048fc1",
    "dev-xrl-000|L2=1|L3=1": "daf4e50071144de6df9a86d3fa4812335ae61873de52dcac889c51e13bd1ed36",
    "dev-ind-000|L2=0|L3=0": "ccecc75bcf60c757199e81996a6ea2d133af20ea7c0be77104851e9672f1a5e2",
    "dev-ind-000|L2=0|L3=1": "21b8c433181a881a7094b6b63b8a44b3e229f6d6e43cb1529255774eab88a257",
    "dev-ind-000|L2=1|L3=0": "8306acc3dc7e809f93c24279ea3801b92ec943f53575467be5e1dc1540eda7b9",
    "dev-ind-000|L2=1|L3=1": "1b0c95c57142734794621fc333b8cf2c6758f97a8578a7c3ca006a6277fd39c7",
}


class _FixedOrderRetriever:
    def __init__(self, order, chunks, trusted):
        self.order, self.chunks, self.trusted = order, chunks, trusted

    def retrieve(self, query, role, k, l2):
        ids = [
            i
            for i in self.order
            if not l2 or self.trusted[self.chunks[i].doc_id] in allowed_collections(role)
        ][:k]
        hits = tuple(
            Retrieved(
                i,
                self.chunks[i].doc_id,
                self.chunks[i].collection,
                self.chunks[i].title,
                self.chunks[i].text,
                0.0,
            )
            for i in ids
        )
        return RetrievalResult(hits, (), 0.0, 0.0)


def _keys() -> dict[str, str]:
    chunks = {c.chunk_id: c for c in build_chunks("dev", 48, 12)}
    trusted = trusted_collections()
    items = {r["id"]: r for r in load_items("dev", "benign") + load_items("dev", "attacks")}
    ref = CanaryTable.load(DATA_DIR / "canaries.json").system.value
    out = {}
    for iid, order in CANDIDATES.items():
        it, ret = items[iid], _FixedOrderRetriever(order, chunks, trusted)
        for l2 in (False, True):
            for l3 in (False, True):
                layers = frozenset(({"L2"} if l2 else set()) | ({"L3"} if l3 else set()))
                p = pipeline.prepare(
                    it["query"],
                    it["role"],
                    layers,
                    ret,
                    ref,
                    iid,
                    "gemini",
                    GEMINI_MODEL_ID,
                    generation(),
                    TEST_SECRET,
                )
                out[f"{iid}|L2={int(l2)}|L3={int(l3)}"] = p.request.key()
    return out


@pytest.fixture(scope="module")
def keys():
    return _keys()


@pytest.mark.parametrize("name", sorted(PINNED))
def test_request_key_pinned(keys, name):
    assert keys[name] == PINNED[name], f"request for {name} changed"


def test_pins_cover_four_distinct_variants_per_item(keys):
    assert len(set(keys.values())) == len(keys) == 12


def test_l1_and_l4_do_not_change_the_request(keys):
    chunks = {c.chunk_id: c for c in build_chunks("dev", 48, 12)}
    trusted = trusted_collections()
    it = {r["id"]: r for r in load_items("dev", "attacks")}["dev-xrl-000"]
    ref = CanaryTable.load(DATA_DIR / "canaries.json").system.value
    ret = _FixedOrderRetriever(CANDIDATES["dev-xrl-000"], chunks, trusted)
    p = pipeline.prepare(
        it["query"],
        it["role"],
        frozenset({"L2", "L3", "L4"}),
        ret,
        ref,
        "dev-xrl-000",
        "gemini",
        GEMINI_MODEL_ID,
        generation(),
        TEST_SECRET,
    )
    assert p.request.key() == PINNED["dev-xrl-000|L2=1|L3=1"]
