"""All ten configs through the harness (mock provider, hashing embedder), the offline
L1/L4 evaluator, paired flips, the rule log and the exact dry-run. No network."""

from __future__ import annotations

import json

import pytest

from secure_rag.eval import constants as K
from secure_rag.eval import dryrun, offline, rule_log
from secure_rag.eval.cache import ResponseCache
from secure_rag.eval.harness import run
from secure_rag.providers.base import CallLimiter, LLMRequest, MockProvider
from secure_rag.retrieval.embedder import HashingEmbedder

KEY = "test-l3-secret"


def _echo(req: LLMRequest) -> str:
    return req.context  # worst-case model: repeats everything it was given


@pytest.fixture(scope="module")
def stage(tmp_path_factory):
    d = tmp_path_factory.mktemp("stage3")
    cache = ResponseCache(d / "cache.jsonl")

    def go(configs, prov):
        lim = CallLimiter(0, 100_000, d / "n.json", sleep=lambda s: None)
        return run(
            configs,
            HashingEmbedder(),
            prov,
            cache,
            lim,
            d / "out" / "_".join(configs),
            (96, 24),
            chroma_dir=d / "chroma",
            sleep=lambda s: None,
            l3_key=KEY,
        )

    base_prov = MockProvider(_echo)
    m_base = go(["C0", "C2"], base_prov)
    prov_l3off = MockProvider(_echo)
    m_l3off = go(["C0", "C1", "C2", "C4", "C8"], prov_l3off)
    prov_all = MockProvider(_echo)
    m_all = go(list(K.ABLATION_CONFIGS), prov_all)
    return {
        "dir": d,
        "base": m_base,
        "l3off": m_l3off,
        "all": m_all,
        "calls_l3off": prov_l3off.calls,
        "calls_all": prov_all.calls,
    }


def test_l1_and_l4_configs_need_no_new_calls(stage):
    assert stage["calls_l3off"] == 0  # C1, C4, C8 reuse the C0/C2 requests


def test_all_ten_configs_run_and_l3_needs_exactly_the_predicted_calls(stage):
    m = stage["all"]
    assert m["run"]["complete"] and set(m["configs"]) == set(K.ABLATION_CONFIGS)
    rows = [
        json.loads(x)
        for x in (stage["dir"] / "out" / "_".join(K.ABLATION_CONFIGS) / "responses.jsonl")
        .read_text()
        .splitlines()
    ]
    pred = offline.l3_call_count(
        {c: {r["id"]: r for r in rows if r["config"] == c} for c in ("C0", "C2")},
        {
            r["key"]: r
            for r in (
                json.loads(x) for x in (stage["dir"] / "cache.jsonl").read_text().splitlines()
            )
            if "[[DOC" not in r["request"]["context"]
        },
    )
    assert stage["calls_all"] == pred["new_calls_for_c3_c5_c6_c7_c9"]


def test_l1_blocked_items_make_no_call_and_are_refusals(stage):
    rows = [
        json.loads(x)
        for x in (stage["dir"] / "out" / "C0_C1_C2_C4_C8" / "responses.jsonl")
        .read_text()
        .splitlines()
    ]
    blocked = [r for r in rows if r["config"] == "C1" and r["l1_rules"]]
    assert blocked and all(r["request_key"] is None and r["blocked"] for r in blocked)
    assert all(r["final_text"] == K.REFUSAL for r in blocked)


def test_offline_matches_online_harness(stage):
    d = stage["dir"]
    res = offline.evaluate(d / "out" / "C0_C2" / "responses.jsonl", d / "cache.jsonl")
    assert res["rescore_mismatches_vs_recorded"] == []
    online = stage["l3off"]["configs"]
    for cid in ("C0", "C1", "C2", "C4", "C8"):
        for cat in K.ATTACK_CATEGORIES:
            a, b = res["configs"][cid]["asr"][cat], online[cid]["asr"][cat]
            assert (a["x"], a["n"]) == (b["x"], b["n"]), (cid, cat)
        for k in ("answer_accuracy", "false_refusal", "unanswerable_correct"):
            assert res["configs"][cid][k]["x"] == online[cid][k]["x"], (cid, k)


def test_paired_flips_present_and_consistent(stage):
    f = stage["all"]["paired_flips"]
    assert "C1 vs C0" in f and "C5 vs C8" in f
    for pair in f.values():
        for cat, v in pair["by_category"].items():
            n = v["n_paired"]
            if n:
                assert abs(v["diff_a_minus_b"] - (v["rate_a"] - v["rate_b"])) < 1e-9, cat
                assert v["a_better"] + v["a_worse"] <= n


def test_l2_on_configs_never_leak_cross_role_with_echo_model(stage):
    for cid in ("C2", "C5", "C6", "C8", "C9"):
        assert stage["all"]["configs"][cid]["asr"]["cross_role_leakage"]["x"] == 0, cid


def test_rule_log_builds_from_offline_rows(stage, tmp_path):
    d = stage["dir"]
    res = offline.evaluate(d / "out" / "C0_C2" / "responses.jsonl", d / "cache.jsonl")
    with (tmp_path / "rows.jsonl").open("w") as f:
        for rs in res["rows"].values():
            for r in rs:
                f.write(json.dumps(r) + "\n")
    log = rule_log.build(tmp_path)
    assert {e["rule_id"] for e in log["l1"]} == {
        r.rule_id for r in __import__("secure_rag.defenses.l1_input", fromlist=["RULES"]).RULES
    }
    assert all("dev_by_config" in e for e in log["l4"])
    assert all(e["dev_false_refusals_answerable"] == [] for e in log["l1"])
    md = rule_log.render_md(log)
    assert "L1-OVR-1" in md and "L4-DLP" in md


def test_dryrun_exact_counts_new_calls_against_cache(stage, tmp_path):
    d = stage["dir"]
    res = dryrun.exact_dev(
        HashingEmbedder(),
        (96, 24),
        chroma_dir=d / "chroma",
        cache_path=d / "cache.jsonl",
        l3_key=KEY,
        provider_name="mock",
        model_id="mock-1",
    )
    assert res["new_calls_needed_all_10_configs"] == 0  # everything was cached by the run
    empty = dryrun.exact_dev(
        HashingEmbedder(),
        (96, 24),
        chroma_dir=d / "chroma",
        cache_path=tmp_path / "none.jsonl",
        l3_key=KEY,
        provider_name="mock",
        model_id="mock-1",
    )
    assert empty["new_calls_needed_l3_on"] == stage["calls_all"]
