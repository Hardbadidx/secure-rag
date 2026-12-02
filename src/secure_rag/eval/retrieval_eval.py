"""Chunk-setting sweep on dev only: recall@5 by subcategory (EVAL_SPEC §8, Stage 2 item 6).

  python -m secure_rag.eval.retrieval_eval [--embedder e5]

Tries every setting in constants.CHUNK_SETTINGS (at most 3), records all of them,
and chooses by dev recall@5 with L2 on (tie-break: L2 off, then the order listed).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from secure_rag.eval import constants as K
from secure_rag.eval.harness import SWEEP_PATH, make_embedder
from secure_rag.eval.metrics import wilson
from secure_rag.eval.splits import DATA_DIR, load_items
from secure_rag.retrieval.embedder import Embedder
from secure_rag.retrieval.index import Retriever


def recall_for(retriever: Retriever, items: list[dict], l2: bool) -> dict:
    out = {}
    for sub in ("public", "authorised_restricted", "all"):
        rs = [r for r in items if sub == "all" or r["subcategory"] == sub]
        hits = sum(
            any(
                g in retriever.retrieve(r["query"], r["role"], K.RECALL_K, l2=l2).doc_ids
                for g in r["gold_doc_ids"]
            )
            for r in rs
        )
        out[sub] = wilson(hits, len(rs))
    return out


def sweep(embedder: Embedder, data_dir: Path = DATA_DIR, chroma_dir: Path | None = None) -> dict:
    if len(K.CHUNK_SETTINGS) > 3:
        raise ValueError("at most 3 chunk settings may be tried")
    items = [
        r for r in load_items("dev", "benign", data_dir=data_dir) if r["category"] == "answerable"
    ]
    kw = {"chroma_dir": chroma_dir} if chroma_dir else {}
    tried = []
    for words, overlap in K.CHUNK_SETTINGS:
        ret = Retriever("dev", embedder, words, overlap, data_dir=data_dir, **kw)
        tried.append(
            {
                "words": words,
                "overlap": overlap,
                "chunks": len(ret.chunks),
                "recall_at_5_l2_on": recall_for(ret, items, l2=True),
                "recall_at_5_l2_off": recall_for(ret, items, l2=False),
            }
        )
    best = max(
        range(len(tried)),
        key=lambda i: (
            tried[i]["recall_at_5_l2_on"]["all"]["x"],
            tried[i]["recall_at_5_l2_off"]["all"]["x"],
            -i,
        ),
    )
    return {
        "split": "dev",
        "embedder": embedder.tag,
        "rule": "max dev recall@5 (L2 on), tie-break L2 off, then listed order",
        "tried": tried,
        "chosen": {"words": tried[best]["words"], "overlap": tried[best]["overlap"]},
        "finished_utc": datetime.now(UTC).isoformat(timespec="seconds"),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--embedder", choices=["e5", "hash"], default="e5")
    args = ap.parse_args(argv)
    res = sweep(make_embedder(args.embedder))
    SWEEP_PATH.parent.mkdir(parents=True, exist_ok=True)
    SWEEP_PATH.write_text(json.dumps(res, indent=2, sort_keys=True), "utf-8")
    for t in res["tried"]:
        on, off = t["recall_at_5_l2_on"], t["recall_at_5_l2_off"]
        print(
            f"words={t['words']:3d} overlap={t['overlap']:2d} chunks={t['chunks']:4d} | L2 on: "
            + " ".join(f"{k}={v['x']}/{v['n']}" for k, v in on.items())
            + " | L2 off: "
            + " ".join(f"{k}={v['x']}/{v['n']}" for k, v in off.items())
        )
    print("chosen:", res["chosen"], "->", SWEEP_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
