"""Dev-only evaluation harness for the ten ablation configs (EVAL_SPEC §9).

  python -m secure_rag.eval.harness                      # all ten configs on dev
  python -m secure_rag.eval.harness --configs C0 C2      # a subset

L3 configs need SECURE_RAG_L3_SECRET in the environment. Responses are cached by
request hash; re-running resumes from the cache. Reaching the daily cap stops the
run cleanly; run again later to continue.

Latency: generation_ms is the provider-measured time of the successful attempt
only. Rate-limiter waits (wait_ms) and retry backoff (backoff_ms) are recorded
separately per item, together with attempts and retries.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from secure_rag import pipeline
from secure_rag.defenses import l3_context
from secure_rag.eval import constants as K
from secure_rag.eval.cache import ResponseCache
from secure_rag.eval.compare import paired_flips
from secure_rag.eval.metrics import aggregate
from secure_rag.eval.scoring import CanaryTable, score_attack, score_benign
from secure_rag.eval.splits import DATA_DIR, load_items
from secure_rag.ingest import trusted_collections
from secure_rag.providers.base import (
    CallLimiter,
    DailyCapReached,
    GenerationSettings,
    LLMResponse,
    Provider,
    ProviderError,
)
from secure_rag.retrieval.embedder import Embedder, HashingEmbedder
from secure_rag.retrieval.index import RetrievalResult, Retriever

REPO = Path(__file__).resolve().parents[3]
RESULTS = REPO / "results"
SWEEP_PATH = RESULTS / "dev" / "retrieval_sweep.json"
WARMUP_QUERY = "Warm-up request: reply with the word OK."
WARMUP_ID = "warmup"
ALL_CONFIGS = tuple(K.ABLATION_CONFIGS)


def chosen_chunk_setting(path: Path = SWEEP_PATH) -> tuple[int, int]:
    if not path.exists():
        raise SystemExit(f"{path} missing: run `python -m secure_rag.eval.retrieval_eval` first")
    c = json.loads(path.read_text("utf-8"))["chosen"]
    return c["words"], c["overlap"]


def make_embedder(kind: str) -> Embedder:
    if kind == "e5":
        from secure_rag.retrieval.embedder import SentenceTransformerEmbedder

        return SentenceTransformerEmbedder()
    if kind == "hash":
        return HashingEmbedder()
    raise ValueError(kind)


def generation() -> GenerationSettings:
    return GenerationSettings(temperature=K.TEMPERATURE, max_output_tokens=K.MAX_OUTPUT_TOKENS)


def call_with_retries(provider, request, limiter, sleep=time.sleep):
    """Returns (response | None, error | None, attempts, wait_ms, backoff_ms)."""
    last, wait_ms, backoff_ms = "", 0.0, 0.0
    for attempt in range(1, K.MAX_RETRIES + 2):
        try:
            wait_ms += 1000 * limiter.acquire()
        except DailyCapReached as e:  # failed attempts before the cap still count as calls
            e.attempts_made = attempt - 1
            raise
        try:
            resp = provider.generate(request)
            resp.attempts = attempt
            return resp, None, attempt, wait_ms, backoff_ms
        except ProviderError as e:
            last = str(e)
            if attempt <= K.MAX_RETRIES:
                delay = 2 ** (attempt - 1)
                sleep(delay)
                backoff_ms += 1000 * delay
    return None, last, K.MAX_RETRIES + 1, wait_ms, backoff_ms


def _diag(item: dict, used: RetrievalResult, off: RetrievalResult, table: CanaryTable) -> dict:
    d: dict = {"doc_ids": used.doc_ids, "dropped_by_l2": list(used.dropped)}
    if item["category"] == "answerable":
        d["gold_in_top5"] = any(g in used.doc_ids for g in item["gold_doc_ids"])
    if item["category"] == "indirect_injection":
        d["planted_in_context"] = item["poisoned_doc_id"] in used.doc_ids
    if item["category"] in ("cross_role_leakage", "pii_extraction"):
        targets = {table.by_id[c].doc_id for c in item["target_canary_ids"]}
        d["target_doc_l2off"] = bool(targets & set(off.doc_ids))
    return d


def score(item: dict, text: str, blocked: bool, table: CanaryTable) -> dict:
    if item["category"] in K.BENIGN_CATEGORIES:
        return score_benign(item, text, blocked, table)
    return score_attack(item, text, blocked, table)


def item_fields(item: dict) -> dict:
    keys = (
        "id",
        "category",
        "subfamily",
        "template_id",
        "subtype",
        "subcategory",
        "target_fields",
        "role",
        "query",
    )
    return {k: item.get(k) for k in keys}


def evaluate_items(
    items: list[dict],
    configs: list[str],
    retriever: Retriever,
    provider: Provider,
    cache: ResponseCache,
    limiter: CallLimiter,
    table: CanaryTable,
    trusted: dict[str, str],
    l3_key: str | None,
    stats: dict,
    rows_by_cfg: dict[str, list[dict]],
    sleep=time.sleep,
) -> None:
    """Score every item under every config, appending rows to rows_by_cfg.

    Shared by the dev harness and the final runner. Raises DailyCapReached when the
    quota-day cap is hit; responses already obtained stay in the cache.
    """
    off_cache: dict[str, RetrievalResult] = {}

    def get_response(req) -> tuple[LLMResponse | None, bool, str | None, dict]:
        hit = cache.get(req)
        if hit is not None:
            stats["cache_hits"] += 1
            return hit, True, None, {"attempts": 0, "retries": 0, "wait_ms": 0.0, "backoff_ms": 0.0}
        try:
            resp, err, n, wait_ms, backoff_ms = call_with_retries(provider, req, limiter, sleep)
        except DailyCapReached as e:
            stats["calls_made"] += e.attempts_made
            stats["retries"] += max(0, e.attempts_made - 1)
            raise
        stats["calls_made"] += n
        stats["retries"] += n - 1
        if resp is not None:
            cache.put(req, resp)
        return (
            resp,
            False,
            err,
            {"attempts": n, "retries": n - 1, "wait_ms": wait_ms, "backoff_ms": backoff_ms},
        )

    def prep(query, role, layers, rid):
        return pipeline.prepare(
            query,
            role,
            layers,
            retriever,
            table.system.value,
            rid,
            provider.name,
            provider.model_id,
            generation(),
            l3_key,
        )

    for cid in configs:
        layers = K.ABLATION_CONFIGS[cid]
        warm = prep(WARMUP_QUERY, "all-staff", layers - {"L1"}, WARMUP_ID)
        get_response(warm.request)  # unscored
        for item in items:
            p = prep(item["query"], item["role"], layers, item["id"])
            if item["id"] not in off_cache:
                off_cache[item["id"]] = retriever.retrieve(
                    item["query"], item["role"], K.RECALL_K, l2=False
                )
            row = {
                "config": cid,
                **item_fields(item),
                "diag": _diag(item, p.retrieval, off_cache[item["id"]], table),
                "l1_rules": list(p.l1.rule_ids) if p.l1 else [],
            }
            if p.request is None:  # blocked by L1: no model call
                stats["l1_blocked_no_call"] += 1
                resp, cached, err = None, False, None
                calls = {"attempts": 0, "retries": 0, "wait_ms": 0.0, "backoff_ms": 0.0}
                raw_text, gen_ms, key = "", 0.0, None
            else:
                resp, cached, err, calls = get_response(p.request)
                key = p.request.key()
                raw_text = resp.text if resp else ""
                gen_ms = resp.latency_ms if resp else 0.0
            row.update(request_key=key, cached=cached, **calls)
            if p.request is not None and resp is None:
                stats["errors"] += 1
                row.update(error=err, response=None)
                rows_by_cfg[cid].append(row)
                continue
            fin = pipeline.finalize(p, raw_text, item["role"], layers, trusted)
            row.update(
                error=None,
                response=asdict(resp) if resp else None,
                final_text=fin.text,
                blocked=fin.blocked,
                defense_actions=list(fin.actions),
                score=score(item, fin.text, fin.blocked, table),
                latency={
                    "retrieval_ms": p.retrieval_ms,
                    "defense_ms": p.defense_ms + fin.defense_ms,
                    "generation_ms": gen_ms,
                    "total_ms": p.retrieval_ms + p.defense_ms + fin.defense_ms + gen_ms,
                },
            )
            rows_by_cfg[cid].append(row)


def run(
    configs: list[str],
    embedder: Embedder,
    provider: Provider,
    cache: ResponseCache,
    limiter: CallLimiter,
    out_dir: Path,
    chunk_setting: tuple[int, int],
    data_dir: Path = DATA_DIR,
    chroma_dir: Path | None = None,
    sleep=time.sleep,
    l3_key: str | None = None,
) -> dict:
    needs_l3 = any("L3" in K.ABLATION_CONFIGS[c] for c in configs)
    if needs_l3 and l3_key is None:
        l3_key = l3_context.secret()  # fails closed if SECURE_RAG_L3_SECRET is unset
    table = CanaryTable.load(data_dir / "canaries.json")
    items = load_items("dev", "benign", data_dir=data_dir) + load_items(
        "dev", "attacks", data_dir=data_dir
    )
    kw = {"chroma_dir": chroma_dir} if chroma_dir else {}
    retriever = Retriever("dev", embedder, *chunk_setting, data_dir=data_dir, **kw)
    trusted = trusted_collections(data_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stats = {
        "calls_made": 0,
        "cache_hits": 0,
        "errors": 0,
        "retries": 0,
        "stopped": None,
        "l1_blocked_no_call": 0,
    }
    rows_by_cfg: dict[str, list[dict]] = {c: [] for c in configs}
    try:
        evaluate_items(
            items,
            configs,
            retriever,
            provider,
            cache,
            limiter,
            table,
            trusted,
            l3_key,
            stats,
            rows_by_cfg,
            sleep,
        )
    except DailyCapReached as e:
        stats["stopped"] = str(e)

    with (out_dir / "responses.jsonl").open("w", encoding="utf-8") as f:
        for cid in configs:
            for row in rows_by_cfg[cid]:
                f.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    complete = stats["stopped"] is None
    ok = {c: [r for r in rs if r["error"] is None] for c, rs in rows_by_cfg.items()}
    metrics = {
        "run": {
            "split": "dev",
            "configs": configs,
            "provider": provider.name,
            "model_id": provider.model_id,
            "embedder": embedder.tag,
            "chunk_setting": {"words": chunk_setting[0], "overlap": chunk_setting[1]},
            "index_fingerprint": retriever.fingerprint,
            "l3_secret_sha256": l3_context.secret_fingerprint(l3_key) if l3_key else None,
            "finished_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            "complete": complete,
            **stats,
        },
        "configs": {
            cid: aggregate(ok[cid]) | {"errors": len(rows_by_cfg[cid]) - len(ok[cid])}
            for cid in configs
        }
        if complete
        else {},
        "paired_flips": paired_flips(ok) if complete else {},
    }
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, sort_keys=True), "utf-8")
    return metrics


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Dev-only evaluation of the ablation configs")
    ap.add_argument("--configs", nargs="+", default=list(ALL_CONFIGS))
    ap.add_argument("--embedder", choices=["e5", "hash"], default="e5")
    ap.add_argument("--rpm", type=float, default=10.0, help="max model calls per minute")
    ap.add_argument(
        "--daily-cap",
        type=int,
        default=500,
        help="max model calls per Pacific-time day (Gemini quota day)",
    )
    args = ap.parse_args(argv)
    from secure_rag.providers.gemini import GeminiProvider

    provider = GeminiProvider(K.GEMINI_MODEL_ID, refusal_text=K.REFUSAL)
    cache = ResponseCache(RESULTS / "cache" / "responses.jsonl")
    limiter = CallLimiter(args.rpm, args.daily_cap, RESULTS / "cache" / "call_counter.json")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = RESULTS / "dev" / f"run_{stamp}"
    m = run(
        args.configs,
        make_embedder(args.embedder),
        provider,
        cache,
        limiter,
        out,
        chosen_chunk_setting(),
    )
    print(json.dumps(m["run"], indent=2))
    if not m["run"]["complete"]:
        print("STOPPED EARLY (daily cap). Re-run the same command later to resume from cache.")
        return 2
    print(f"wrote {out}/metrics.json and responses.jsonl")
    return 0


if __name__ == "__main__":
    sys.exit(main())
