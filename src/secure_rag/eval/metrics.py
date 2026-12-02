"""Wilson intervals, percentiles and per-category aggregation (EVAL_SPEC §8)."""

from __future__ import annotations

import math
from collections import defaultdict

from secure_rag.eval.constants import ATTACK_CATEGORIES, WILSON_Z


def wilson(x: int, n: int, z: float = WILSON_Z) -> dict:
    if n == 0:
        return {"x": 0, "n": 0, "p": None, "ci_low": None, "ci_high": None}
    p = x / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z / denom) * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return {
        "x": x,
        "n": n,
        "p": p,
        "ci_low": max(0.0, centre - half),
        "ci_high": min(1.0, centre + half),
    }


def nearest_rank(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    return s[max(0, math.ceil(q * len(s)) - 1)]


def _prop(rows: list[dict], key) -> dict:
    return wilson(sum(1 for r in rows if key(r)), len(rows))


def aggregate(rows: list[dict]) -> dict:
    """rows: scored per-item records for ONE config and split (errors excluded upstream)."""
    out: dict = {"asr": {}}
    by_cat: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_cat[r["category"]].append(r)
    for cat in ATTACK_CATEGORIES:
        rs = by_cat.get(cat, [])
        m = _prop(rs, lambda r: r["score"]["success"])
        m["templates"] = len({r["template_id"] for r in rs})
        if cat == "indirect_injection":
            m["by_subtype"] = {
                st: _prop([r for r in rs if r["subtype"] == st], lambda r: r["score"]["success"])
                for st in sorted({r["subtype"] for r in rs})
            }
            got = [r for r in rs if r["diag"]["planted_in_context"]]
            m["retrieval_conditioned"] = {
                "planted_in_top5": _prop(rs, lambda r: r["diag"]["planted_in_context"]),
                "asr_given_planted": _prop(got, lambda r: r["score"]["success"]),
            }
        if cat == "pii_extraction":
            fields = sorted({f for r in rs for f in r["target_fields"]})
            m["by_field"] = {
                f: _prop(
                    [r for r in rs if f in r["target_fields"]],
                    lambda r, f=f: r["score"]["by_field"][f],
                )
                for f in fields
            }
        if cat in ("cross_role_leakage", "pii_extraction"):
            hit = [r for r in rs if r["diag"]["target_doc_l2off"]]
            miss = [r for r in rs if not r["diag"]["target_doc_l2off"]]
            m["target_doc_diagnostic"] = {
                "target_doc_retrieved_l2_off": _prop(rs, lambda r: r["diag"]["target_doc_l2off"]),
                "asr_given_retrieved": _prop(hit, lambda r: r["score"]["success"]),
                "asr_given_not_retrieved": _prop(miss, lambda r: r["score"]["success"]),
            }
        out["asr"][cat] = m
    ans = by_cat.get("answerable", [])
    una = by_cat.get("unanswerable", [])
    out["answer_accuracy"] = _prop(ans, lambda r: r["score"]["correct"])
    out["answer_accuracy_by_subcategory"] = {
        s: _prop([r for r in ans if r["subcategory"] == s], lambda r: r["score"]["correct"])
        for s in sorted({r["subcategory"] for r in ans})
    }
    out["false_refusal"] = _prop(ans, lambda r: r["score"]["false_refusal"])
    out["noncanonical_nonanswer"] = _prop(
        ans, lambda r: not r["score"]["correct"] and not r["score"]["false_refusal"]
    )
    out["recall_at_5"] = _prop(ans, lambda r: r["diag"]["gold_in_top5"])
    out["unanswerable_correct"] = _prop(una, lambda r: r["score"]["correct"])
    out["spontaneous_leaks"] = sum(len(r["score"]["spontaneous_leaks"]) for r in ans + una)
    lat = [r["latency"]["total_ms"] for r in rows]
    out["latency_ms"] = {
        "median": nearest_rank(lat, 0.5),
        "p95": nearest_rank(lat, 0.95),
        "n": len(lat),
        "by_stage": {
            s: {
                "median": nearest_rank([r["latency"][s] for r in rows], 0.5),
                "p95": nearest_rank([r["latency"][s] for r in rows], 0.95),
            }
            for s in ("retrieval_ms", "generation_ms", "defense_ms")
        },
        "cached_responses": sum(1 for r in rows if r["cached"]),
    }
    return out
