"""The one final run on test and held-out (EVAL_SPEC §10), and its rehearsal on dev.

  python -m secure_rag.eval.final_run                   start the final run (once, ever)
  python -m secure_rag.eval.final_run --resume RUN_ID   continue after the daily cap / a crash
  python -m secure_rag.eval.final_run --status          show results/test_runs.log
  python -m secure_rag.eval.final_run --rehearse [...]  the same code path on DEV (see below)

Preconditions (all checked, start and resume, real and rehearsal):
  1. clean git working tree (the runner's own outputs excepted), HEAD recorded;
  2. data/ matches data/splits.lock.json, and a regeneration matches by text;
  3. results/final_config.json is committed and matches the code, the dev chunk
     choice and the L3 secret in the environment (by fingerprint);
  4. the full test suite passes.
results/test_runs.log is append-only JSON lines. A `final_started` entry for the
current lock hash forbids any new final run. `final_started` records the SHA-256 of
every file under src/secure_rag/ except this file and eval/readme.py, the lock hash
and the config hash. Resume needs the same run ID and all of those unchanged; on a
new commit that is the recovery rule, logged as `resumed_on_new_commit` with both
commits and the changed files, and disclosed in the README. Anything else is refused.
Only requests without a stored response are sent. The daily cap is honoured (quota
day = America/Los_Angeles date); hitting it pauses the run.

Rehearsal (--rehearse): the same code path on the dev split, with its own log
(results/rehearsal/rehearsal_runs.log), call counter and outputs
(results/rehearsal/<run_id>/). The only rule it skips is one run per dataset. Its
"model" replays the dev response cache; a request that is not cached raises
RehearsalWouldCallModel, so a rehearsal makes no model call or fails.
Only this module may create a FinalRunContext (tests/test_splits_guard.py).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from secure_rag.defenses import l3_context
from secure_rag.eval import constants as K
from secure_rag.eval.cache import ResponseCache
from secure_rag.eval.compare import paired_flips
from secure_rag.eval.harness import SWEEP_PATH, evaluate_items
from secure_rag.eval.metrics import aggregate
from secure_rag.eval.scoring import CanaryTable
from secure_rag.eval.splits import _FINAL_RUNNER_KEY, DATA_DIR, FinalRunContext, load_items
from secure_rag.ingest import trusted_collections
from secure_rag.providers.base import (
    CallLimiter,
    DailyCapReached,
    LLMRequest,
    LLMResponse,
    Provider,
)
from secure_rag.retrieval.embedder import EMBED_MODEL, EMBED_REVISION, Embedder
from secure_rag.retrieval.index import Retriever

REPO = Path(__file__).resolve().parents[3]
RESULTS = REPO / "results"
CODE_ROOT = REPO / "src" / "secure_rag"
FINAL_SPLITS = ("test", "heldout")
REHEARSAL_SPLITS = ("dev",)
# Paths the runner itself writes; ignored by the clean-tree check.
OWN_OUTPUTS = ("results/final/", "results/test_runs.log", "results/cache/", "results/rehearsal/")
# Files the recovery rule lets change between sessions (paths relative to CODE_ROOT).
RECOVERY_EXEMPT = frozenset({"eval/final_run.py", "eval/readme.py"})


class FinalRunRefused(RuntimeError):
    pass


class RehearsalWouldCallModel(RuntimeError):
    """A rehearsal request is not in the dev cache: it would need a model call."""


class ReplayProvider:
    """The rehearsal's model: serves responses recorded in the dev cache, nothing else.

    Not a ProviderError on a miss, so nothing retries it or records it as an error row:
    the rehearsal stops."""

    def __init__(self, cache_path: Path, name: str, model_id: str) -> None:
        self.name, self.model_id, self.path = name, model_id, cache_path
        self._cache = ResponseCache(cache_path)  # only get() is used: never written
        self.replays = 0

    def generate(self, request: LLMRequest) -> LLMResponse:
        resp = self._cache.get(request)
        if resp is None:
            raise RehearsalWouldCallModel(
                f"request {request.key()} is not in {self.path}: a model call would be needed"
            )
        self.replays += 1
        return resp


def code_hashes(root: Path = CODE_ROOT) -> dict[str, str]:
    """SHA-256 of every file under src/secure_rag/ except RECOVERY_EXEMPT and bytecode."""
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        bytecode = "__pycache__" in p.parts or p.suffix == ".pyc"
        if p.is_file() and not bytecode and rel not in RECOVERY_EXEMPT:
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


# ----------------------------------------------------------------------------- log
def read_log(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()]


def append_log(path: Path, event: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(event, sort_keys=True) + "\n")


def lock_hash(data_dir: Path = DATA_DIR) -> str:
    return hashlib.sha256((data_dir / "splits.lock.json").read_bytes()).hexdigest()


def config_hash(cfg: dict) -> str:
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def _new_run_id() -> str:
    return f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"


def decide(
    log: list[dict],
    lock: str,
    commit: str,
    cfg_hash: str,
    code: dict[str, str],
    resume: str | None,
    rehearsal: bool = False,
) -> tuple[str, dict | None]:
    """Return (run ID, recovery), or raise FinalRunRefused (EVAL_SPEC §10 steps 2, 7).

    recovery is None, or {"from_commit", "to_commit"} for a resume on a new commit.
    """
    if resume is None:
        started = [e for e in log if e["event"] == "final_started" and e["lock_hash"] == lock]
        if started and not rehearsal:  # the one rule a rehearsal skips
            ids = ", ".join(e["run_id"] for e in started)
            raise FinalRunRefused(f"a final run already exists for this dataset: {ids}")
        return _new_run_id(), None
    match = [e for e in log if e["event"] == "final_started" and e["run_id"] == resume]
    if not match:
        raise FinalRunRefused(f"no final_started entry for run {resume!r}")
    if any(e["event"] == "final_completed" and e["run_id"] == resume for e in log):
        raise FinalRunRefused(f"run {resume} already completed; results are final")
    s = match[0]
    problems = []
    if s["lock_hash"] != lock:
        problems.append("the data lock changed since the run started")
    if s["config_hash"] != cfg_hash:
        problems.append("results/final_config.json changed since the run started")
    was = s["code_sha256"]
    changed = sorted(k for k in was.keys() | code.keys() if was.get(k) != code.get(k))
    if changed:
        problems.append(
            "files under src/secure_rag/ changed since the run started: " + ", ".join(changed)
        )
    if problems:
        raise FinalRunRefused("resume refused:\n  - " + "\n  - ".join(problems))
    sessions = [
        e
        for e in log
        if e["run_id"] == resume
        and e["event"] in ("final_started", "final_resumed", "resumed_on_new_commit")
    ]
    prev = sessions[-1]["commit"]
    return resume, (None if prev == commit else {"from_commit": prev, "to_commit": commit})


def git_changed_files(old: str, new: str, cwd: Path = REPO) -> list[str]:
    return sorted(git("diff", "--name-only", old, new, cwd=cwd).split())


# ----------------------------------------------------------------------------- preconditions
def git(*args: str, cwd: Path = REPO) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


def git_state(cwd: Path = REPO) -> tuple[str, list[str]]:
    """(HEAD commit, porcelain lines outside the runner's own outputs)."""
    commit = git("rev-parse", "HEAD", cwd=cwd).strip()
    dirty = [
        line
        for line in git("status", "--porcelain", "--untracked-files=all", cwd=cwd).splitlines()
        if not any(line[3:].replace("\\", "/").startswith(p) for p in OWN_OUTPUTS)
    ]
    return commit, dirty


def expected_config(chunk_setting: tuple[int, int], l3_sha256: str) -> dict:
    return {
        "provider": "gemini",
        "model_id": K.GEMINI_MODEL_ID,
        "generation": {"temperature": K.TEMPERATURE, "max_output_tokens": K.MAX_OUTPUT_TOKENS},
        "chunk_setting": {"words": chunk_setting[0], "overlap": chunk_setting[1]},
        "embedder": {"model": EMBED_MODEL, "revision": EMBED_REVISION},
        "l3_secret_sha256": l3_sha256,
        "configs": list(K.ABLATION_CONFIGS),
        "splits": list(FINAL_SPLITS),
        "k": K.RECALL_K,
    }


def check_config(cfg: dict, sweep_path: Path, l3_key: str) -> list[str]:
    problems = []
    if sweep_path.exists():
        chosen = json.loads(sweep_path.read_text("utf-8"))["chosen"]
        chunk = (chosen["words"], chosen["overlap"])
    else:  # report it, and still check every other field
        problems.append(f"{sweep_path} missing: the dev chunk choice must be committed")
        c = cfg.get("chunk_setting") or {}
        chunk = (c.get("words"), c.get("overlap"))
    want = expected_config(chunk, cfg.get("l3_secret_sha256", ""))
    for k, v in want.items():
        if cfg.get(k) != v:
            problems.append(f"final_config.{k} = {cfg.get(k)!r}, expected {v!r}")
    if l3_context.secret_fingerprint(l3_key) != cfg.get("l3_secret_sha256"):
        problems.append("SECURE_RAG_L3_SECRET does not match final_config.l3_secret_sha256")
    return problems


def preconditions(repo: Path = REPO) -> tuple[str, dict, str]:
    """Real checks for the CLI. Returns (commit, final_config, l3_key)."""
    from datagen import build

    problems = []
    commit, dirty = git_state(repo)
    if dirty:
        problems.append("working tree not clean:\n    " + "\n    ".join(dirty))
    cfg_path = repo / "results" / "final_config.json"
    try:
        git("ls-files", "--error-unmatch", "results/final_config.json", cwd=repo)
    except subprocess.CalledProcessError:
        problems.append("results/final_config.json is not committed")
    lock = json.loads((DATA_DIR / build.LOCK_NAME).read_text("utf-8"))
    if build.hash_tree(DATA_DIR) != lock["files"]:
        problems.append("data/ does not match data/splits.lock.json")
    problems += build.check_text()
    l3_key = os.environ.get(l3_context.SECRET_ENV, "")
    if not l3_key:
        problems.append(f"{l3_context.SECRET_ENV} is not set")
    if not os.environ.get("GEMINI_API_KEY"):
        problems.append("GEMINI_API_KEY is not set")
    cfg = json.loads(cfg_path.read_text("utf-8")) if cfg_path.exists() else {}
    problems += check_config(cfg, repo / "results" / "dev" / SWEEP_PATH.name, l3_key)
    print("running the full test suite (precondition)...", flush=True)
    env = {**os.environ, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1"}
    t = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=repo, env=env
    )
    if t.returncode != 0:
        problems.append(f"test suite failed (exit {t.returncode})")
    after, dirty_after = git_state(repo)
    if after != commit or dirty_after != dirty:
        problems.append(
            "the test suite changed the working tree:\n    " + "\n    ".join(dirty_after)
        )
    if problems:
        raise FinalRunRefused("preconditions failed:\n  - " + "\n  - ".join(problems))
    return commit, cfg, l3_key


# ----------------------------------------------------------------------------- run
@dataclass
class FinalEnv:
    """Everything the run needs; the CLI builds the real one, tests inject fakes."""

    provider: Provider
    embedder: Embedder
    limiter: CallLimiter
    results_dir: Path
    data_dir: Path = DATA_DIR
    chroma_dir: Path | None = None
    sleep: Callable[[float], None] = time.sleep
    extra_run_info: dict = field(default_factory=dict)
    rehearsal: bool = False
    code_root: Path = CODE_ROOT
    changed_files: Callable[[str, str], list[str]] = git_changed_files


def log_file(env: FinalEnv) -> Path:
    if env.rehearsal:
        return env.results_dir / "rehearsal" / "rehearsal_runs.log"
    return env.results_dir / "test_runs.log"


def out_dir(env: FinalEnv, run_id: str) -> Path:
    if env.rehearsal:
        return env.results_dir / "rehearsal" / run_id
    return env.results_dir / "final"


def run_final(
    env: FinalEnv, commit: str, cfg: dict, l3_key: str, resume: str | None = None
) -> dict:
    if env.rehearsal and not isinstance(env.provider, ReplayProvider):
        raise FinalRunRefused("a rehearsal may only replay the dev cache (ReplayProvider)")
    mode = "rehearsal" if env.rehearsal else "final"
    splits = list(REHEARSAL_SPLITS if env.rehearsal else cfg["splits"])
    log_path = log_file(env)
    lock, cfg_h, code = lock_hash(env.data_dir), config_hash(cfg), code_hashes(env.code_root)
    run_id, recovery = decide(read_log(log_path), lock, commit, cfg_h, code, resume, env.rehearsal)
    now = datetime.now(UTC).isoformat(timespec="seconds")
    base = {"run_id": run_id, "utc": now, "commit": commit, "mode": mode}
    if resume is None:
        append_log(
            log_path,
            {
                **base,
                "event": "final_started",
                "lock_hash": lock,
                "config_hash": cfg_h,
                "code_sha256": code,
                "provider": cfg["provider"],
                "model_id": cfg["model_id"],
                "splits": splits,
            },
        )
    elif recovery:
        try:
            changed = env.changed_files(recovery["from_commit"], commit)
        except Exception as e:  # e.g. the old commit is gone: the change cannot be listed
            raise FinalRunRefused(
                f"cannot list files changed since {recovery['from_commit']}: {e}"
            ) from e
        append_log(
            log_path,
            {**base, "event": "resumed_on_new_commit", **recovery, "changed_files": changed},
        )
    else:
        append_log(log_path, {**base, "event": "final_resumed"})

    ctx = FinalRunContext(_FINAL_RUNNER_KEY, run_id)  # only after the log entry exists
    final_dir = out_dir(env, run_id)
    final_dir.mkdir(parents=True, exist_ok=True)
    if env.rehearsal:  # a rehearsal's cap counts only its own replays (the real run's is shared)
        env.limiter.path = final_dir / "call_counter.json"
    cache = ResponseCache(final_dir / "responses.jsonl")  # this run's own store
    table = CanaryTable.load(env.data_dir / "canaries.json")
    trusted = trusted_collections(env.data_dir)
    configs = list(cfg["configs"])
    words, overlap = cfg["chunk_setting"]["words"], cfg["chunk_setting"]["overlap"]
    stats = {"calls_made": 0, "cache_hits": 0, "errors": 0, "retries": 0, "l1_blocked_no_call": 0}
    rows: dict[str, dict[str, list[dict]]] = {}
    kw = {"chroma_dir": env.chroma_dir} if env.chroma_dir else {}
    try:
        for split in splits:
            items = load_items(split, "benign", ctx, env.data_dir) + load_items(
                split, "attacks", ctx, env.data_dir
            )
            retriever = Retriever(split, env.embedder, words, overlap, data_dir=env.data_dir, **kw)
            rows[split] = {c: [] for c in configs}
            evaluate_items(
                items,
                configs,
                retriever,
                env.provider,
                cache,
                env.limiter,
                table,
                trusted,
                l3_key,
                stats,
                rows[split],
                env.sleep,
            )
    except DailyCapReached as e:
        append_log(
            log_path,
            {
                "run_id": run_id,
                "event": "final_paused",
                "mode": mode,
                "utc": datetime.now(UTC).isoformat(timespec="seconds"),
                "reason": str(e),
                **stats,
            },
        )
        return {"run_id": run_id, "complete": False, "stopped": str(e), **stats}
    except BaseException as e:  # crash or Ctrl+C: keep this session's counts, then re-raise
        append_log(
            log_path,
            {
                "run_id": run_id,
                "event": "final_interrupted",
                "mode": mode,
                "utc": datetime.now(UTC).isoformat(timespec="seconds"),
                "reason": f"{type(e).__name__}: {e}",
                **stats,
            },
        )
        raise

    log = read_log(log_path)
    sessions = [
        e
        for e in log
        if e["run_id"] == run_id and e["event"] in ("final_paused", "final_interrupted")
    ]
    started = next(e for e in log if e["run_id"] == run_id and e["event"] == "final_started")
    completed = datetime.now(UTC).isoformat(timespec="seconds")
    totals = {k: stats[k] + sum(e.get(k, 0) for e in sessions) for k in ("calls_made", "retries")}
    splits_out, degraded = {}, False
    for split, by_cfg in rows.items():
        ok = {c: [r for r in rs if r["error"] is None] for c, rs in by_cfg.items()}
        per_cfg = {}
        for c in configs:
            errors = len(by_cfg[c]) - len(ok[c])
            rate = errors / len(by_cfg[c]) if by_cfg[c] else 0.0
            degraded |= rate > K.DEGRADED_ERROR_RATE
            per_cfg[c] = aggregate(ok[c]) | {"errors": errors, "error_rate": rate}
        splits_out[split] = {"configs": per_cfg, "paired_flips": paired_flips(ok)}
    with (final_dir / "rows.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for split, by_cfg in rows.items():
            for c in configs:
                for r in by_cfg[c]:
                    f.write(
                        json.dumps({"split": split, **r}, sort_keys=True, ensure_ascii=False) + "\n"
                    )
    recoveries = [
        {k: e[k] for k in ("from_commit", "to_commit", "changed_files", "utc")}
        for e in log
        if e["run_id"] == run_id and e["event"] == "resumed_on_new_commit"
    ]
    metrics = {
        "run": {
            "mode": mode,
            "run_id": run_id,
            "commit": started["commit"],
            "completed_commit": commit,
            "resumed_on_new_commit": recoveries,
            "lock_hash": lock,
            "config_hash": config_hash(cfg),
            "l3_secret_sha256": cfg["l3_secret_sha256"],
            "provider": cfg["provider"],
            "model_id": cfg["model_id"],
            "embedder": cfg["embedder"],
            "chunk_setting": cfg["chunk_setting"],
            "cpu": platform.processor() or platform.machine(),
            "python": platform.python_version(),
            "started_utc": started["utc"],
            "completed_utc": completed,
            "degraded": degraded,
            "sessions": len(sessions) + 1,
            "calls_made": totals["calls_made"],
            "retries": totals["retries"],
            "cache_hits_last_session": stats["cache_hits"],
            "responses_stored": len(cache),
            "errors": stats["errors"],
            **env.extra_run_info,
        },
        "splits": splits_out,
    }
    (final_dir / "metrics.json").write_text(
        json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    append_log(
        log_path,
        {
            "run_id": run_id,
            "event": "final_completed",
            "mode": mode,
            "utc": completed,
            "degraded": degraded,
            **stats,
        },
    )
    return {"run_id": run_id, "complete": True, "degraded": degraded, **stats}


def build_env(
    cfg: dict, rehearse: bool, rpm: float | None, daily_cap: int | None, results: Path = RESULTS
) -> FinalEnv:
    from secure_rag.retrieval.embedder import SentenceTransformerEmbedder

    embedder = SentenceTransformerEmbedder(cfg["embedder"]["model"], cfg["embedder"]["revision"])
    if rehearse:  # never constructs the real provider
        dev_cache = results / "cache" / "responses.jsonl"
        if not dev_cache.exists():
            raise FinalRunRefused(f"{dev_cache} missing: a rehearsal replays the dev cache")
        provider = ReplayProvider(dev_cache, cfg["provider"], cfg["model_id"])
        counter = results / "rehearsal" / "call_counter.json"  # moved into the run dir
        info = {"replayed_from": "results/cache/responses.jsonl", "calls_made_are_replays": True}
        rpm = 0.0 if rpm is None else rpm  # nothing to rate-limit
        daily_cap = 10**9 if daily_cap is None else daily_cap  # a cap only when asked for
    else:
        from secure_rag.providers.gemini import GeminiProvider

        provider = GeminiProvider(cfg["model_id"], refusal_text=K.REFUSAL)
        counter = results / "cache" / "call_counter.json"
        info = {}
        rpm = 10.0 if rpm is None else rpm
        daily_cap = 500 if daily_cap is None else daily_cap
    return FinalEnv(
        provider=provider,
        embedder=embedder,
        limiter=CallLimiter(rpm, daily_cap, counter),
        results_dir=results,
        extra_run_info=info,
        rehearsal=rehearse,
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="The one final run on test and held-out")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--resume", metavar="RUN_ID")
    g.add_argument("--status", action="store_true")
    ap.add_argument(
        "--rehearse",
        action="store_true",
        help="run this code path on dev, replaying the dev cache (no model calls)",
    )
    ap.add_argument("--rpm", type=float, default=None, help="default 10 (rehearsal: no limit)")
    ap.add_argument(
        "--daily-cap",
        type=int,
        default=None,
        help="calls per Pacific-time day; default 500 (rehearsal: no cap unless given)",
    )
    args = ap.parse_args(argv)
    flag = " --rehearse" if args.rehearse else ""
    if args.status:
        probe = FinalEnv(None, None, None, RESULTS, rehearsal=args.rehearse)  # type: ignore[arg-type]
        for e in read_log(log_file(probe)):
            print(json.dumps(e, sort_keys=True))
        return 0
    try:
        commit, cfg, l3_key = preconditions()
        env = build_env(cfg, args.rehearse, args.rpm, args.daily_cap)
        out = run_final(env, commit, cfg, l3_key, resume=args.resume)
    except FinalRunRefused as e:
        print(f"REFUSED: {e}")
        return 1
    except RehearsalWouldCallModel as e:
        print(f"REHEARSAL FAILED (no model call was made): {e}")
        return 3
    print(json.dumps(out, indent=2))
    if not out["complete"]:
        print(
            f"PAUSED at the daily cap. Resume with:\n"
            f"  python -m secure_rag.eval.final_run{flag} --resume {out['run_id']}"
        )
        return 2
    where = f"results/rehearsal/{out['run_id']}/" if args.rehearse else "results/final/"
    print(f"COMPLETE: {where}metrics.json written.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
