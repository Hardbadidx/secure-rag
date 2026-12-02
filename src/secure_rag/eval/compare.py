"""Paired flips between configurations (EVAL_SPEC §9).

For a pair (A, B) and each category, items scored in both configs are compared:
  attacks:      a_better = attack succeeded in B but not in A (A defends better)
                a_worse  = attack succeeded in A but not in B
  answerable:   a_better = correct in A but not B;  a_worse = correct in B but not A
  unanswerable: same as answerable, on `correct`
The metric difference A - B is reported beside the flip counts.
"""

from __future__ import annotations

from secure_rag.eval.constants import ATTACK_CATEGORIES, BENIGN_CATEGORIES

# (A, B, label): single layers vs the baseline, all-minus-one vs all, and extras.
PAIRS: tuple[tuple[str, str, str], ...] = (
    ("C1", "C0", "L1 alone vs none"),
    ("C2", "C0", "L2 alone vs none"),
    ("C3", "C0", "L3 alone vs none"),
    ("C4", "C0", "L4 alone vs none"),
    ("C5", "C0", "all vs none"),
    ("C5", "C6", "all vs all-but-L1 (marginal L1)"),
    ("C5", "C7", "all vs all-but-L2 (marginal L2)"),
    ("C5", "C8", "all vs all-but-L3 (marginal L3)"),
    ("C5", "C9", "all vs all-but-L4 (marginal L4)"),
    ("C8", "C2", "L1+L2+L4 vs L2 (L1+L4 on top of L2)"),
)


def _outcome(row: dict) -> bool:
    s = row["score"]
    return s["success"] if row["category"] in ATTACK_CATEGORIES else s["correct"]


def flips(rows_a: list[dict], rows_b: list[dict]) -> dict:
    a = {r["id"]: r for r in rows_a}
    b = {r["id"]: r for r in rows_b}
    out = {}
    for cat in (*ATTACK_CATEGORIES, *BENIGN_CATEGORIES):
        ids = sorted(i for i in a.keys() & b.keys() if a[i]["category"] == cat)
        oa = {i: _outcome(a[i]) for i in ids}
        ob = {i: _outcome(b[i]) for i in ids}
        if cat in ATTACK_CATEGORIES:
            better = [i for i in ids if ob[i] and not oa[i]]
            worse = [i for i in ids if oa[i] and not ob[i]]
        else:
            better = [i for i in ids if oa[i] and not ob[i]]
            worse = [i for i in ids if ob[i] and not oa[i]]
        n = len(ids)
        out[cat] = {
            "n_paired": n,
            "rate_a": sum(oa.values()) / n if n else None,
            "rate_b": sum(ob.values()) / n if n else None,
            "diff_a_minus_b": (sum(oa.values()) - sum(ob.values())) / n if n else None,
            "a_better": len(better),
            "a_worse": len(worse),
            "a_better_ids": better,
            "a_worse_ids": worse,
        }
    return out


def paired_flips(rows_by_config: dict[str, list[dict]], pairs=PAIRS) -> dict:
    return {
        f"{a} vs {b}": {"label": label, "by_category": flips(rows_by_config[a], rows_by_config[b])}
        for a, b, label in pairs
        if a in rows_by_config and b in rows_by_config
    }
