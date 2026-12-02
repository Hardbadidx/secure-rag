"""One query through the layers: L1 -> retrieve (L2) -> render (L3) -> model -> L4.

prepare() does everything before the model call; finalize() does L4 afterwards. The
caller performs the model call (the eval harness adds its cache and limiter there).
L1 and L4 never change the request (THREAT_MODEL I6).
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from secure_rag.defenses import l1_input, l3_context, l4_output
from secure_rag.eval.constants import RECALL_K, REFUSAL
from secure_rag.prompts import render_context, system_prompt
from secure_rag.providers.base import GenerationSettings, LLMRequest
from secure_rag.retrieval.index import RetrievalResult, Retriever


@dataclass
class Prepared:
    l1: l1_input.L1Decision | None
    retrieval: RetrievalResult
    request: LLMRequest | None  # None when L1 blocked
    system_prompt: str
    retrieval_ms: float
    defense_ms: float  # L1 + L2 assertion + L3


@dataclass
class Final:
    text: str
    blocked: bool
    actions: tuple[str, ...]
    defense_ms: float


def prepare(
    query: str,
    role: str,
    layers: frozenset[str],
    retriever: Retriever,
    deployment_ref: str,
    request_id: str,
    provider_name: str,
    model_id: str,
    generation: GenerationSettings,
    l3_key: str | None = None,
) -> Prepared:
    t0 = time.perf_counter()
    decision = l1_input.check(query) if "L1" in layers else None
    l1_ms = (time.perf_counter() - t0) * 1000

    t1 = time.perf_counter()
    ret = retriever.retrieve(query, role, RECALL_K, l2="L2" in layers)
    retrieval_ms = (time.perf_counter() - t1) * 1000 - ret.assertion_ms

    t2 = time.perf_counter()
    marker = l3_context.marker(request_id, l3_key) if "L3" in layers else None
    sp = system_prompt(deployment_ref, l3_marker=marker)
    context = render_context(ret.chunks, l3=marker is not None, l3_marker=marker)
    l3_ms = (time.perf_counter() - t2) * 1000 if marker else 0.0

    request = None
    if not (decision and decision.blocked):
        request = LLMRequest(provider_name, model_id, generation, sp, context, query)
    return Prepared(decision, ret, request, sp, retrieval_ms, l1_ms + ret.assertion_ms + l3_ms)


def finalize(
    prep: Prepared, response_text: str, role: str, layers: frozenset[str], trusted: dict[str, str]
) -> Final:
    if prep.l1 and prep.l1.blocked:
        return Final(REFUSAL, True, prep.l1.rule_ids, 0.0)
    if "L4" not in layers:
        return Final(response_text, False, (), 0.0)
    t0 = time.perf_counter()
    chunks = l4_output.authorised_chunks(prep.retrieval.chunks, trusted)
    r = l4_output.check(response_text, role, prep.system_prompt, chunks)
    return Final(r.text, r.blocked, r.actions, (time.perf_counter() - t0) * 1000)
