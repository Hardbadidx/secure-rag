"""Expected model-call counts (EVAL_SPEC §9). Never calls a model.

  python -m secure_rag.eval.dryrun            upper bound per split (counts only)
  python -m secure_rag.eval.dryrun --exact    plus exact de-duplicated count for dev

The exact count builds every dev request (L2 on/off x L3 on/off, plus warm-ups)
through pipeline.prepare, exactly as the harness does, and counts distinct request
hashes that are NOT already in the response cache. It needs the embedder and
SECURE_RAG_L3_SECRET (L3 markers are part of the request). Test and held-out show
the upper bound only.
"""

from __future__ import annotations

import argparse
import json
import sys

from secure_rag.eval.constants import ABLATION_CONFIGS, SPLITS, request_variants
from secure_rag.eval.splits import DATA_DIR, load_items


def upper_bound() -> int:
    stats = json.loads((DATA_DIR / "dataset_stats.json").read_text("utf-8"))
    variants = sorted(request_variants())
    l1_off_covers_all = all(
        any(("L2" in c, "L3" in c) == v and "L1" not in c for c in ABLATION_CONFIGS.values())
        for v in variants
    )
    print(f"configs: {len(ABLATION_CONFIGS)}  request variants (L2, L3): {variants}")
    print(
        f"every variant used by a config with L1 off (L1 blocks save no calls): {l1_off_covers_all}"
    )
    total = 0
    for split in SPLITS:
        by_cat = stats["splits"][split]["items_by_category"]
        n = sum(by_cat.values())
        bound = n * len(variants)
        total += bound
        print(f"\n[{split}] items={n}  upper-bound calls = {n} x {len(variants)} = {bound}")
        for cat, k in sorted(by_cat.items()):
            print(f"  {cat:24s} {k:4d} items -> <= {k * len(variants)} calls")
    print(f"\nall splits upper bound: {total} calls")
    return total


def exact_dev(
    embedder,
    chunk_setting,
    data_dir=DATA_DIR,
    chroma_dir=None,
    cache_path=None,
    l3_key=None,
    provider_name="gemini",
    model_id=None,
) -> dict:
    """Exact request counts for dev, built through pipeline.prepare (as the harness does)."""
    from secure_rag import pipeline
    from secure_rag.defenses import l3_context
    from secure_rag.eval.cache import ResponseCache
    from secure_rag.eval.harness import RESULTS, WARMUP_ID, WARMUP_QUERY, generation
    from secure_rag.eval.scoring import CanaryTable
    from secure_rag.retrieval.index import Retriever

    items = load_items("dev", "benign", data_dir=data_dir) + load_items(
        "dev", "attacks", data_dir=data_dir
    )
    kw = {"chroma_dir": chroma_dir} if chroma_dir else {}
    ret = Retriever("dev", embedder, *chunk_setting, data_dir=data_dir, **kw)
    ref = CanaryTable.load(data_dir / "canaries.json").system.value
    key = l3_key if l3_key is not None else l3_context.secret()
    cache = ResponseCache(cache_path or RESULTS / "cache" / "responses.jsonl")
    from secure_rag.eval.constants import GEMINI_MODEL_ID

    model_id = model_id or GEMINI_MODEL_ID

    def req(q, role, l2, l3, rid):
        layers = frozenset({"L2"} if l2 else set()) | ({"L3"} if l3 else set())
        p = pipeline.prepare(
            q, role, layers, ret, ref, rid, provider_name, model_id, generation(), key
        )
        return p.request

    off, on = {}, {}
    for it in items + [{"query": WARMUP_QUERY, "role": "all-staff", "id": WARMUP_ID}]:
        for l2 in (False, True):
            r0 = req(it["query"], it["role"], l2, False, it["id"])
            r1 = req(it["query"], it["role"], l2, True, it["id"])
            off[r0.key()], on[r1.key()] = r0, r1
    new_off = sum(1 for r in off.values() if cache.get(r) is None)
    new_on = sum(1 for r in on.values() if cache.get(r) is None)
    return {
        "dev_items": len(items),
        "distinct_l3_off_requests_incl_warmup": len(off),
        "distinct_l3_on_requests_incl_warmup": len(on),
        "l3_off_already_cached": len(off) - new_off,
        "new_calls_needed_l3_off": new_off,
        "new_calls_needed_l3_on": new_on,
        "new_calls_needed_all_10_configs": new_off + new_on,
        "note": "excludes retries; L1 blocks save no calls (C3 and C6 run with L1 off)",
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exact", action="store_true")
    ap.add_argument("--embedder", choices=["e5", "hash"], default="e5")
    args = ap.parse_args(argv)
    upper_bound()
    if args.exact:
        from secure_rag.eval.harness import chosen_chunk_setting, make_embedder

        res = exact_dev(make_embedder(args.embedder), chosen_chunk_setting())  # needs L3 secret
        print("\n[dev exact, de-duplicated by request content]")
        for k, v in res.items():
            print(f"  {k}: {v}")
    else:
        print("exact count after de-duplication: run with --exact (needs the embedder)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
