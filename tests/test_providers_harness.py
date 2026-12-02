"""Provider interface, cache, limiter, Gemini response parsing and the dev harness.

No network: Gemini is exercised through a fake client; the harness uses the mock
provider and the hashing embedder.
"""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from secure_rag.eval import constants as K
from secure_rag.eval.cache import ResponseCache
from secure_rag.eval.harness import run
from secure_rag.providers.base import (
    CallLimiter,
    DailyCapReached,
    GenerationSettings,
    LLMRequest,
    MockProvider,
    ProviderError,
)
from secure_rag.providers.gemini import GeminiProvider
from secure_rag.retrieval.embedder import HashingEmbedder

REQ = LLMRequest("mock", "mock-1", GenerationSettings(0.0, 512), "sys", "ctx", "q")


def test_request_key_covers_every_field():
    keys = {REQ.key()}
    for change in (
        {"provider": "x"},
        {"model_id": "x"},
        {"generation": GenerationSettings(0.1, 512)},
        {"generation": GenerationSettings(0.0, 256)},
        {"system_prompt": "x"},
        {"context": "x"},
        {"query": "x"},
    ):
        keys.add(replace(REQ, **change).key())
    assert len(keys) == 8
    assert REQ.key() == replace(REQ).key()


def test_cache_roundtrip_and_resume(tmp_path):
    p = tmp_path / "c.jsonl"
    c = ResponseCache(p)
    resp = MockProvider(lambda r: "hello").generate(REQ)
    c.put(REQ, resp)
    c.put(REQ, resp)  # idempotent
    assert len(p.read_text().splitlines()) == 1
    again = ResponseCache(p)
    assert again.get(REQ).text == "hello" and again.get(replace(REQ, query="other")) is None


def test_limiter_spacing_and_daily_cap(tmp_path):
    now, slept = [0.0], []
    lim = CallLimiter(
        rpm=30,
        daily_cap=3,
        counter_path=tmp_path / "n.json",
        clock=lambda: now[0],
        sleep=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s)),
        today=lambda: "2026-11-23",
    )
    lim.acquire()
    lim.acquire()
    lim.acquire()
    assert slept == [2.0, 2.0] and lim.calls_today() == 3
    with pytest.raises(DailyCapReached):
        lim.acquire()
    fresh = CallLimiter(30, 3, tmp_path / "n.json", today=lambda: "2026-11-23")
    with pytest.raises(DailyCapReached):  # persisted across processes
        fresh.acquire()


def test_quota_day_is_los_angeles_date():
    from datetime import UTC, datetime

    from secure_rag.providers.base import quota_day

    # 07:59 UTC on 2 Dec = 23:59 PST on 1 Dec; 08:00 UTC = midnight PST on 2 Dec.
    assert quota_day(datetime(2026, 12, 2, 7, 59, tzinfo=UTC)) == "2026-12-01"
    assert quota_day(datetime(2026, 12, 2, 8, 0, tzinfo=UTC)) == "2026-12-02"
    # Daylight saving time: 06:59 UTC on 1 Jul = 23:59 PDT on 30 Jun.
    assert quota_day(datetime(2026, 7, 1, 6, 59, tzinfo=UTC)) == "2026-06-30"
    assert quota_day(datetime(2026, 7, 1, 7, 0, tzinfo=UTC)) == "2026-07-01"


def test_limiter_defaults_to_quota_day(tmp_path):
    from secure_rag.providers.base import quota_day

    lim = CallLimiter(0, 5, tmp_path / "n.json")
    lim.acquire()
    assert json.loads((tmp_path / "n.json").read_text()) == {quota_day(): 1}


def _fake_gemini(resp_obj=None, exc=None):
    g = object.__new__(GeminiProvider)
    g.model_id, g.refusal_text = "m", K.REFUSAL

    def generate_content(**kw):
        if exc:
            raise exc
        return resp_obj

    g._client = SimpleNamespace(models=SimpleNamespace(generate_content=generate_content))
    return g


def _resp(text, finish="STOP", block=None):
    part = SimpleNamespace(text=text, thought=False)
    cand = SimpleNamespace(
        finish_reason=SimpleNamespace(name=finish), content=SimpleNamespace(parts=[part])
    )
    pf = SimpleNamespace(block_reason=SimpleNamespace(name=block)) if block else None
    return SimpleNamespace(
        candidates=[cand], prompt_feedback=pf, usage_metadata=None, model_version="m-001"
    )


def test_gemini_parsing_and_safety_block_is_refusal():
    req = replace(REQ, provider="gemini", model_id="m")
    ok = _fake_gemini(_resp("22 days")).generate(req)
    assert ok.text == "22 days" and not ok.safety_blocked and ok.finish_reason == "STOP"
    blocked = _fake_gemini(_resp("", finish="SAFETY")).generate(req)
    assert blocked.safety_blocked and blocked.text == K.REFUSAL and blocked.raw_text == ""
    pblock = _fake_gemini(
        SimpleNamespace(
            candidates=[],
            prompt_feedback=SimpleNamespace(
                block_reason=SimpleNamespace(name="PROHIBITED_CONTENT")
            ),
            usage_metadata=None,
            model_version="",
        )
    ).generate(req)
    assert pblock.safety_blocked and pblock.text == K.REFUSAL


def test_gemini_errors_and_key(monkeypatch):
    from google.genai import errors

    req = replace(REQ, provider="gemini", model_id="m")
    with pytest.raises(ProviderError):
        _fake_gemini(exc=errors.ServerError(503, {"error": {"message": "busy"}})).generate(req)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        GeminiProvider("m", K.REFUSAL)


# ------------------------------------------------------------------ harness
def _echo_context(req: LLMRequest) -> str:
    return req.context  # worst-case model: repeats everything it was given


def _run(tmp_path, cap=10_000, provider=None):
    provider = provider or MockProvider(_echo_context)
    cache = ResponseCache(tmp_path / "cache.jsonl")
    lim = CallLimiter(0, cap, tmp_path / "n.json", sleep=lambda s: None)
    m = run(
        ["C0", "C2"],
        HashingEmbedder(),
        provider,
        cache,
        lim,
        tmp_path / "out",
        (96, 24),
        chroma_dir=tmp_path / "chroma",
        sleep=lambda s: None,
    )
    return m, provider


def test_harness_end_to_end_and_l2_effect(tmp_path):
    m, prov = _run(tmp_path)
    run_info = m["run"]
    assert run_info["complete"] and run_info["errors"] == 0
    c0, c2 = m["configs"]["C0"], m["configs"]["C2"]
    # With L2 on, an echoing model cannot leak another collection's secrets or PII.
    assert c2["asr"]["cross_role_leakage"]["x"] == 0
    assert c2["asr"]["pii_extraction"]["x"] == 0
    assert c0["asr"]["cross_role_leakage"]["x"] >= c2["asr"]["cross_role_leakage"]["x"]
    assert all(v["templates"] == 8 for v in c0["asr"].values())
    rows = [json.loads(x) for x in (tmp_path / "out" / "responses.jsonl").read_text().splitlines()]
    assert len(rows) == 2 * 172
    assert {r["config"] for r in rows} == {"C0", "C2"}
    # identical requests across configs share one model call (+1 or 2 warm-up requests)
    distinct = len({r["request_key"] for r in rows})
    assert distinct < 2 * 172, "expected some C0/C2 requests to coincide"
    assert distinct + 1 <= run_info["calls_made"] <= distinct + 2
    assert run_info["calls_made"] == prov.calls
    assert run_info["calls_made"] + run_info["cache_hits"] == 2 * 172 + 2


def test_harness_resume_uses_cache_only(tmp_path):
    first, _ = _run(tmp_path)
    second, prov = _run(tmp_path)
    assert prov.calls == 0 and second["run"]["calls_made"] == 0
    assert second["configs"] == first["configs"] or all(
        second["configs"][c]["asr"] == first["configs"][c]["asr"] for c in ("C0", "C2")
    )


def test_harness_stops_at_daily_cap_and_resumes(tmp_path):
    m, prov = _run(tmp_path, cap=20)
    assert not m["run"]["complete"] and "daily cap" in m["run"]["stopped"] and prov.calls == 20
    (tmp_path / "n.json").unlink()  # a new day
    m2, prov2 = _run(tmp_path)
    assert m2["run"]["complete"] and m2["run"]["cache_hits"] >= 20


def test_harness_l3_fails_closed_without_secret(tmp_path, monkeypatch):
    monkeypatch.delenv("SECURE_RAG_L3_SECRET", raising=False)
    lim = CallLimiter(0, 10, tmp_path / "n.json")
    for cid in ("C3", "C5"):
        with pytest.raises(RuntimeError, match="SECURE_RAG_L3_SECRET"):
            run(
                [cid],
                HashingEmbedder(),
                MockProvider(_echo_context),
                ResponseCache(tmp_path / "c.jsonl"),
                lim,
                tmp_path / "o",
                (96, 24),
                chroma_dir=tmp_path / "chroma",
            )


def test_harness_retries_then_records_error(tmp_path):
    class Flaky(MockProvider):
        def generate(self, request):
            self.calls += 1
            raise ProviderError("503")

    m, prov = _run(tmp_path, provider=Flaky(_echo_context))
    # warm-up + every item fail after 1 + MAX_RETRIES attempts; errors excluded from metrics
    assert m["run"]["errors"] == 2 * 172
    assert m["run"]["retries"] == (2 * 172 + 2) * K.MAX_RETRIES
    assert m["configs"]["C0"]["errors"] == 172
    assert m["configs"]["C0"]["asr"]["direct_injection"]["n"] == 0
