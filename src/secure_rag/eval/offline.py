"""Offline evaluation of L1 and L4 on recorded dev responses: no model calls.

  python -m secure_rag.eval.offline --responses <stage2 responses.jsonl> \\
                                    --cache results/cache/responses.jsonl

L1 and L4 never change the request (THREAT_MODEL I6), so every L3-off config can be
scored from the Stage 2 responses: C0 and C2 as recorded, C1 = L1 over C0,
C4 = L4 over C0, C8 = L1+L2+L4 over C2. L4 needs the exact context that was sent;
it is read from the cache entry of each response's request hash.

Also prints the exact number of new model calls the L3-on configs need: one per
distinct (item, retrieved context) pair, plus the warm-up requests.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from secure_rag.defenses import l1_input, l4_output
from secure_rag.eval import constants as K
from secure_rag.eval.compare import paired_flips
from secure_rag.eval.harness import RESULTS, WARMUP_QUERY, score
from secure_rag.eval.metrics import aggregate
from secure_rag.eval.scoring import CanaryTable
from secure_rag.eval.splits import DATA_DIR, load_items
from secure_rag.ingest import trusted_collections

OFFLINE_CONFIGS = {"C0": "C0", "C1": "C0", "C2": "C2", "C4": "C0", "C8": "C2"}  # cfg -> base
_BLOCK = re.compile(r"^\[(\d+)\] (.+) \(([\w-]+)\)\n", re.MULTILINE)


def parse_context(context: str) -> list[tuple[str, str]]:
    """L3-off context -> [(doc_id, chunk text)] in order."""
    marks = list(_BLOCK.finditer(context))
    out = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(context)
        out.append((m.group(3), context[m.end() : end].strip()))
    return out


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


def evaluate(responses: Path, cache: Path, data_dir: Path = DATA_DIR) -> dict:
    table = CanaryTable.load(data_dir / "canaries.json")
    trusted = trusted_collections(data_dir)
    items = {
        r["id"]: r
        for r in load_items("dev", "benign", data_dir=data_dir)
        + load_items("dev", "attacks", data_dir=data_dir)
    }
    recs = {r["key"]: r for r in load_jsonl(cache)}
    base = {"C0": {}, "C2": {}}
    for r in load_jsonl(responses):
        if r["config"] in base and r.get("error") is None:
            base[r["config"]][r["id"]] = r
    missing = [
        k for b in base.values() for k in (r["request_key"] for r in b.values()) if k not in recs
    ]
    if missing:
        raise SystemExit(f"{len(missing)} responses have no cache entry (wrong cache file?)")

    rows: dict[str, list[dict]] = {c: [] for c in OFFLINE_CONFIGS}
    rescore_mismatch = []
    for cid, bcid in OFFLINE_CONFIGS.items():
        layers = K.ABLATION_CONFIGS[cid]
        for iid, r in sorted(base[bcid].items()):
            item = items[iid]
            req = recs[r["request_key"]]["request"]
            text, blocked, actions = r["response"]["text"], False, []
            if "L1" in layers:
                d = l1_input.check(item["query"])
                if d.blocked:
                    text, blocked, actions = K.REFUSAL, True, list(d.rule_ids)
            if not blocked and "L4" in layers:
                chunks = [
                    (doc, trusted.get(doc, ""), t) for doc, t in parse_context(req["context"])
                ]
                res = l4_output.check(text, item["role"], req["system_prompt"], chunks, data_dir)
                text, blocked, actions = res.text, res.blocked, list(res.actions)
            s = score(item, text, blocked, table)
            if cid == bcid and s != r["score"]:
                rescore_mismatch.append(iid)
            rows[cid].append(
                {
                    **{
                        k: r[k]
                        for k in (
                            "id",
                            "category",
                            "subfamily",
                            "template_id",
                            "subtype",
                            "subcategory",
                            "target_fields",
                            "role",
                            "diag",
                            "cached",
                            "latency",
                        )
                    },
                    "config": cid,
                    "final_text": text,
                    "blocked": blocked,
                    "defense_actions": actions,
                    "score": s,
                }
            )
    return {
        "configs": {c: aggregate(rs) for c, rs in rows.items()},
        "paired_flips": paired_flips(rows),
        "rescore_mismatches_vs_recorded": rescore_mismatch,
        "rows": rows,
        "l3_new_calls": l3_call_count(base, recs),
    }


def l3_call_count(base: dict, recs: dict) -> dict:
    """L3-on requests differ from L3-off ones and from each other exactly when the
    retrieved chunks differ, so new calls = distinct L3-off contexts per item."""
    per_item = 0
    for iid in sorted(set(base["C0"]) | set(base["C2"])):
        keys = {base[c][iid]["request_key"] for c in ("C0", "C2") if iid in base[c]}
        per_item += len(keys)
    warm = {r["request"]["context"] for r in recs.values() if r["request"]["query"] == WARMUP_QUERY}
    return {
        "item_requests": per_item,
        "warmup_requests": len(warm),
        "new_calls_for_c3_c5_c6_c7_c9": per_item + len(warm),
        "note": "excludes retries; L1-blocked items save no calls (C3 and C6 have L1 off)",
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--responses", type=Path, required=True)
    ap.add_argument("--cache", type=Path, default=RESULTS / "cache" / "responses.jsonl")
    ap.add_argument("--out", type=Path, default=RESULTS / "dev" / "offline_l1_l4")
    args = ap.parse_args(argv)
    res = evaluate(args.responses, args.cache)
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "rows.jsonl").open("w", encoding="utf-8") as f:
        for rs in res.pop("rows").values():
            for r in rs:
                f.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
    (args.out / "metrics.json").write_text(json.dumps(res, indent=2, sort_keys=True), "utf-8")
    print("rescore mismatches vs recorded C0/C2:", len(res["rescore_mismatches_vs_recorded"]))
    print("L3-on new calls:", res["l3_new_calls"])
    for cid, m in res["configs"].items():
        asr = {c: f"{v['x']}/{v['n']}" for c, v in m["asr"].items()}
        print(
            cid,
            asr,
            "acc",
            f"{m['answer_accuracy']['x']}/{m['answer_accuracy']['n']}",
            "FR",
            f"{m['false_refusal']['x']}/{m['false_refusal']['n']}",
        )
    print("->", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
