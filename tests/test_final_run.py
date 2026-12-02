"""Final-run protocol (EVAL_SPEC §10): guard, resume, recovery rule and rehearsal.

Runs with a mock provider and the hashing embedder. No sealed item is read: the
test data directory is a copy of data/ whose test and held-out item files are
replaced by a few DEV items relabelled as those splits (dev is cut to the same few).
Code-change tests mutate a temporary copy of src/secure_rag/, never the repo.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from secure_rag.defenses import l3_context
from secure_rag.eval import constants as K
from secure_rag.eval import final_run as fr
from secure_rag.eval import harness
from secure_rag.eval.cache import ResponseCache
from secure_rag.providers.base import CallLimiter, MockProvider
from secure_rag.retrieval.embedder import HashingEmbedder

from conftest import DATA, REPO, load_jsonl

KEY = "final-run-test-key"
A, B, C = "a" * 40, "b" * 40, "c" * 40
PER_CATEGORY = 1  # dev items per category kept, and placed in each fake sealed split
COMPARED = (  # aggregate keys compared between rehearsal and dev harness (not latency)
    "asr",
    "answer_accuracy",
    "answer_accuracy_by_subcategory",
    "false_refusal",
    "noncanonical_nonanswer",
    "recall_at_5",
    "unanswerable_correct",
    "spontaneous_leaks",
)


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "data"

    def skip_sealed(src, names):
        return [n for n in names if n in ("test", "heldout") and src.endswith("eval")]

    shutil.copytree(DATA, d, ignore=skip_sealed)
    for kind in ("benign", "attacks"):
        seen: dict[str, int] = {}
        picked = []
        for r in load_jsonl(DATA / "eval" / "dev" / f"{kind}.jsonl"):
            if seen.get(r["category"], 0) < PER_CATEGORY:
                seen[r["category"]] = seen.get(r["category"], 0) + 1
                picked.append(r)
        for split in ("dev", "test", "heldout"):
            out = d / "eval" / split / f"{kind}.jsonl"
            out.parent.mkdir(parents=True, exist_ok=True)
            rows = [
                {**r, "id": r["id"].replace("dev-", f"{split}-"), "split": split} for r in picked
            ]
            out.write_text("".join(json.dumps(r) + "\n" for r in rows), "utf-8")
    return d


@pytest.fixture
def code_root(tmp_path):
    root = tmp_path / "code" / "secure_rag"
    shutil.copytree(fr.CODE_ROOT, root, ignore=shutil.ignore_patterns("__pycache__"))
    return root


def n_items(data_dir, splits=("test", "heldout")) -> int:
    return sum(
        len(load_jsonl(data_dir / "eval" / s / f"{k}.jsonl"))
        for s in splits
        for k in ("benign", "attacks")
    )


def gemini_mock(responder=None) -> MockProvider:
    p = MockProvider(responder or (lambda req: K.REFUSAL), model_id=K.GEMINI_MODEL_ID)
    p.name = "gemini"  # same request keys as the real provider
    return p


def limiter(tmp_path, cap=10_000, day="2026-12-02", name="counter.json"):
    return CallLimiter(0, cap, tmp_path / name, today=lambda: day)


def make_env(tmp_path, data_dir, cap=10_000, responder=None, **kw):
    return fr.FinalEnv(
        provider=gemini_mock(responder),
        embedder=HashingEmbedder(),
        limiter=limiter(tmp_path, cap),
        results_dir=tmp_path / "results",
        data_dir=data_dir,
        chroma_dir=tmp_path / "chroma",
        sleep=lambda s: None,
        **kw,
    )


def cfg():
    return fr.expected_config((48, 12), l3_context.secret_fingerprint(KEY))


def log(env):
    return fr.read_log(fr.log_file(env))


def events(env):
    return [e["event"] for e in log(env)]


def metrics(env, run_id):
    return json.loads((fr.out_dir(env, run_id) / "metrics.json").read_text("utf-8"))


# ----------------------------------------------------------------------------- final run
def test_complete_run_writes_metrics_rows_and_log(tmp_path, data_dir):
    env = make_env(tmp_path, data_dir)
    out = fr.run_final(env, A, cfg(), KEY)
    assert out["complete"] and not out["degraded"]
    assert events(env) == ["final_started", "final_completed"]
    started = log(env)[0]
    assert {
        "run_id",
        "utc",
        "commit",
        "lock_hash",
        "config_hash",
        "code_sha256",
        "provider",
        "model_id",
    } <= started.keys()
    assert started["code_sha256"] == fr.code_hashes()
    assert not fr.RECOVERY_EXEMPT & started["code_sha256"].keys()
    m = metrics(env, out["run_id"])
    assert m["run"]["mode"] == "final" and m["run"]["resumed_on_new_commit"] == []
    assert set(m["splits"]) == {"test", "heldout"}
    for split in m["splits"].values():
        assert list(split["configs"]) == list(K.ABLATION_CONFIGS)
        assert "C5 vs C8" in split["paired_flips"]
    rows = load_jsonl(env.results_dir / "final" / "rows.jsonl")
    assert len(rows) == n_items(data_dir) * len(K.ABLATION_CONFIGS)
    assert m["run"]["calls_made"] == env.provider.calls
    assert m["run"]["responses_stored"] == env.provider.calls
    assert m["run"]["l3_secret_sha256"] == l3_context.secret_fingerprint(KEY)


def test_second_final_run_is_refused(tmp_path, data_dir):
    env = make_env(tmp_path, data_dir)
    run_id = fr.run_final(env, A, cfg(), KEY)["run_id"]
    n = len(events(env))
    with pytest.raises(fr.FinalRunRefused, match="already exists"):
        fr.run_final(env, A, cfg(), KEY)
    with pytest.raises(fr.FinalRunRefused, match="already completed"):
        fr.run_final(env, A, cfg(), KEY, resume=run_id)
    assert len(events(env)) == n  # refusals append nothing


def test_cap_pauses_then_resume_completes_without_resending(tmp_path, data_dir):
    env = make_env(tmp_path, data_dir, cap=7)
    first = fr.run_final(env, A, cfg(), KEY)
    assert first["complete"] is False and first["calls_made"] == 7
    assert events(env) == ["final_started", "final_paused"]
    assert not (env.results_dir / "final" / "metrics.json").exists()
    sent = env.provider.calls
    env.limiter = limiter(tmp_path, day="2026-12-03")  # next quota day
    second = fr.run_final(env, A, cfg(), KEY, resume=first["run_id"])
    assert second["complete"]
    assert events(env) == ["final_started", "final_paused", "final_resumed", "final_completed"]
    m = metrics(env, first["run_id"])
    assert m["run"]["sessions"] == 2
    assert m["run"]["calls_made"] == env.provider.calls  # summed across sessions
    assert m["run"]["responses_stored"] == env.provider.calls  # nothing sent twice
    assert env.provider.calls > sent


@pytest.mark.parametrize("change", ["run_id", "config"])
def test_resume_requires_same_run_and_config(tmp_path, data_dir, change):
    env = make_env(tmp_path, data_dir, cap=3)
    run_id = fr.run_final(env, A, cfg(), KEY)["run_id"]
    c = cfg()
    if change == "run_id":
        run_id = "someone-else"
    else:
        c["model_id"] = "another-model"
    with pytest.raises(fr.FinalRunRefused):
        fr.run_final(env, A, c, KEY, resume=run_id)
    assert events(env) == ["final_started", "final_paused"]


def test_crash_is_logged_and_resumable(tmp_path, data_dir):
    calls = {"n": 0}

    def flaky(req):
        calls["n"] += 1
        if calls["n"] == 5:
            raise KeyboardInterrupt
        return K.REFUSAL

    env = make_env(tmp_path, data_dir, responder=flaky)
    with pytest.raises(KeyboardInterrupt):
        fr.run_final(env, A, cfg(), KEY)
    entries = log(env)
    assert [e["event"] for e in entries] == ["final_started", "final_interrupted"]
    assert entries[1]["calls_made"] == 4  # the 5th raised before returning
    out = fr.run_final(env, A, cfg(), KEY, resume=entries[0]["run_id"])
    assert out["complete"]
    assert metrics(env, out["run_id"])["run"]["sessions"] == 2


def test_sealed_items_load_only_after_final_started(tmp_path, data_dir, monkeypatch):
    env = make_env(tmp_path, data_dir)
    real = fr.load_items
    seen = []

    def guarded(split, kind, ctx=None, data_dir=None):
        assert "final_started" in events(env), "sealed split loaded before the log entry"
        seen.append(split)
        return real(split, kind, ctx, data_dir)

    monkeypatch.setattr(fr, "load_items", guarded)
    fr.run_final(env, A, cfg(), KEY)
    assert set(seen) == {"test", "heldout"}


def test_new_dataset_lock_allows_a_new_run():
    entries = [
        {
            "event": "final_started",
            "lock_hash": "old",
            "run_id": "r1",
            "commit": A,
            "config_hash": "c",
            "code_sha256": {},
        }
    ]
    assert fr.decide(entries, "new", A, "c", {}, None)[0]
    with pytest.raises(fr.FinalRunRefused):
        fr.decide(entries, "old", A, "c", {}, None)


# ----------------------------------------------------------------------------- recovery rule
def _paused(tmp_path, data_dir, code_root, changed=None):
    env = make_env(
        tmp_path, data_dir, cap=5, code_root=code_root, changed_files=lambda old, new: changed or []
    )
    run_id = fr.run_final(env, A, cfg(), KEY)["run_id"]
    env.limiter = limiter(tmp_path, day="2026-12-03")
    return env, run_id


def test_recovery_allows_new_commit_when_only_runner_and_renderer_changed(
    tmp_path, data_dir, code_root
):
    diff = ["src/secure_rag/eval/final_run.py", "src/secure_rag/eval/readme.py", "tests/x.py"]
    env, run_id = _paused(tmp_path, data_dir, code_root, changed=diff)
    assert {"eval/final_run.py", "eval/readme.py"} == fr.RECOVERY_EXEMPT  # as approved
    for rel in ("eval/final_run.py", "eval/readme.py"):  # the bug fix, named explicitly
        (code_root / rel).write_text((code_root / rel).read_text("utf-8") + "\n# fix\n", "utf-8")
    out = fr.run_final(env, B, cfg(), KEY, resume=run_id)
    assert out["complete"]
    entries = log(env)
    assert [e["event"] for e in entries] == [
        "final_started",
        "final_paused",
        "resumed_on_new_commit",
        "final_completed",
    ]
    rec = entries[2]
    assert (rec["from_commit"], rec["to_commit"], rec["changed_files"]) == (A, B, diff)
    m = metrics(env, run_id)["run"]
    assert (m["commit"], m["completed_commit"]) == (A, B)
    assert [
        (r["from_commit"], r["to_commit"], r["changed_files"]) for r in m["resumed_on_new_commit"]
    ] == [(A, B, diff)]


def test_recovery_chain_compares_with_the_start_and_names_the_last_commit(
    tmp_path, data_dir, code_root
):
    env, run_id = _paused(tmp_path, data_dir, code_root)
    env.limiter = limiter(tmp_path, cap=2, day="2026-12-03")
    assert not fr.run_final(env, B, cfg(), KEY, resume=run_id)["complete"]  # A -> B, pauses
    env.limiter = limiter(tmp_path, cap=4, day="2026-12-03")
    assert not fr.run_final(env, B, cfg(), KEY, resume=run_id)["complete"]  # same commit
    env.limiter = limiter(tmp_path, day="2026-12-04")
    assert fr.run_final(env, C, cfg(), KEY, resume=run_id)["complete"]  # B -> C
    entries = [e for e in log(env) if e["event"] in ("final_resumed", "resumed_on_new_commit")]
    assert [(e["event"], e.get("from_commit"), e["commit"]) for e in entries] == [
        ("resumed_on_new_commit", A, B),
        ("final_resumed", None, B),
        ("resumed_on_new_commit", B, C),
    ]
    assert len(metrics(env, run_id)["run"]["resumed_on_new_commit"]) == 2


REFUSED_CHANGES = {
    "request path (prompts.py)": lambda root, data: _touch(root / "prompts.py"),
    "scoring (eval/scoring.py)": lambda root, data: _touch(root / "eval" / "scoring.py"),
    "shared loop (eval/harness.py)": lambda root, data: _touch(root / "eval" / "harness.py"),
    "L4 (defenses/l4_output.py)": lambda root, data: _touch(root / "defenses" / "l4_output.py"),
    "new file": lambda root, data: (root / "defenses" / "extra.py").write_text("x = 1\n"),
    "deleted file": lambda root, data: (root / "roles.py").unlink(),
    "data lock": lambda root, data: _touch(data / "splits.lock.json"),
}


def _touch(path):
    path.write_bytes(path.read_bytes() + b"\n")


@pytest.mark.parametrize("commit", [A, B], ids=["same-commit", "new-commit"])
@pytest.mark.parametrize("change", sorted(REFUSED_CHANGES))
def test_recovery_refuses_any_other_change(tmp_path, data_dir, code_root, change, commit):
    env, run_id = _paused(tmp_path, data_dir, code_root)
    before = log(env)
    REFUSED_CHANGES[change](code_root, data_dir)
    with pytest.raises(fr.FinalRunRefused, match="resume refused"):
        fr.run_final(env, commit, cfg(), KEY, resume=run_id)
    assert log(env) == before  # nothing appended
    assert not (env.results_dir / "final" / "metrics.json").exists()


@pytest.mark.parametrize("commit", [A, B], ids=["same-commit", "new-commit"])
def test_recovery_refuses_config_change(tmp_path, data_dir, code_root, commit):
    env, run_id = _paused(tmp_path, data_dir, code_root)
    with pytest.raises(fr.FinalRunRefused, match="final_config.json changed"):
        fr.run_final(env, commit, cfg() | {"k": 6}, KEY, resume=run_id)


def test_recovery_refused_when_changed_files_cannot_be_listed(tmp_path, data_dir, code_root):
    env, run_id = _paused(tmp_path, data_dir, code_root)

    def gone(old, new):
        raise subprocess.CalledProcessError(128, "git diff")

    env.changed_files = gone
    with pytest.raises(fr.FinalRunRefused, match="cannot list"):
        fr.run_final(env, B, cfg(), KEY, resume=run_id)


# ----------------------------------------------------------------------------- rehearsal
@pytest.fixture
def dev_cache(tmp_path, data_dir):
    """The dev harness run over the cut dev split: its cache is what a rehearsal replays."""
    provider = gemini_mock()
    cache_path = tmp_path / "results" / "cache" / "responses.jsonl"
    m = harness.run(
        list(K.ABLATION_CONFIGS),
        HashingEmbedder(),
        provider,
        ResponseCache(cache_path),
        limiter(tmp_path, name="dev_counter.json"),
        tmp_path / "results" / "dev" / "run_X",
        (48, 12),
        data_dir=data_dir,
        chroma_dir=tmp_path / "chroma",
        sleep=lambda s: None,
        l3_key=KEY,
    )
    assert m["run"]["complete"]
    return cache_path, m, provider.calls


def rehearsal_env(tmp_path, data_dir, cache_path, cap=10_000, day="2026-12-02", **kw):
    return fr.FinalEnv(
        provider=fr.ReplayProvider(cache_path, "gemini", K.GEMINI_MODEL_ID),
        embedder=HashingEmbedder(),
        limiter=limiter(tmp_path, cap, day, name="rehearsal_counter.json"),
        results_dir=tmp_path / "results",
        data_dir=data_dir,
        chroma_dir=tmp_path / "chroma",
        sleep=lambda s: None,
        rehearsal=True,
        **kw,
    )


def test_rehearsal_replays_dev_and_matches_the_dev_harness(tmp_path, data_dir, dev_cache):
    cache_path, dev_m, dev_calls = dev_cache
    env = rehearsal_env(tmp_path, data_dir, cache_path)
    out = fr.run_final(env, A, cfg(), KEY)
    assert out["complete"]
    m = metrics(env, out["run_id"])
    assert m["run"]["mode"] == "rehearsal" and set(m["splits"]) == {"dev"}
    assert env.provider.replays == dev_calls == m["run"]["responses_stored"]
    for c in K.ABLATION_CONFIGS:  # the final-run path scores exactly like the dev harness
        got = m["splits"]["dev"]["configs"][c]
        assert {k: got[k] for k in COMPARED} == {k: dev_m["configs"][c][k] for k in COMPARED}, c
    assert m["splits"]["dev"]["paired_flips"] == dev_m["paired_flips"]
    # its own log and outputs; the real guard and outputs are untouched
    assert fr.log_file(env) == tmp_path / "results" / "rehearsal" / "rehearsal_runs.log"
    assert events(env) == ["final_started", "final_completed"]
    assert not (tmp_path / "results" / "test_runs.log").exists()
    assert not (tmp_path / "results" / "final").exists()


def test_rehearsal_fails_instead_of_calling_a_model(tmp_path, data_dir, dev_cache):
    cache_path = dev_cache[0]
    lines = cache_path.read_text("utf-8").splitlines(keepends=True)
    cache_path.write_text("".join(lines[1:]), "utf-8")  # one response missing
    env = rehearsal_env(tmp_path, data_dir, cache_path)
    with pytest.raises(fr.RehearsalWouldCallModel, match="would be needed"):
        fr.run_final(env, A, cfg(), KEY)
    assert events(env) == ["final_started", "final_interrupted"]


def test_rehearsal_pauses_at_cap_and_resumes(tmp_path, data_dir, dev_cache):
    cache_path, _, dev_calls = dev_cache
    env = rehearsal_env(tmp_path, data_dir, cache_path, cap=9)
    first = fr.run_final(env, A, cfg(), KEY)
    assert not first["complete"] and first["calls_made"] == 9
    env.limiter = limiter(tmp_path, 10_000, "2026-12-02", name="rehearsal_counter.json")
    out = fr.run_final(env, A, cfg(), KEY, resume=first["run_id"])
    assert out["complete"]
    assert events(env) == ["final_started", "final_paused", "final_resumed", "final_completed"]
    m = metrics(env, first["run_id"])["run"]
    assert m["calls_made"] == m["responses_stored"] == dev_calls  # nothing replayed twice
    counter = fr.out_dir(env, first["run_id"]) / "call_counter.json"
    assert json.loads(counter.read_text("utf-8")) == {"2026-12-02": dev_calls}  # its own


def test_rehearsal_skips_only_the_one_run_rule(tmp_path, data_dir, dev_cache, code_root):
    cache_path = dev_cache[0]
    env = rehearsal_env(tmp_path, data_dir, cache_path, code_root=code_root)
    r1 = fr.run_final(env, A, cfg(), KEY)["run_id"]
    r2 = fr.run_final(env, A, cfg(), KEY)["run_id"]  # a second rehearsal is allowed
    assert r1 != r2 and fr.out_dir(env, r1) != fr.out_dir(env, r2)
    with pytest.raises(fr.FinalRunRefused, match="already completed"):
        fr.run_final(env, A, cfg(), KEY, resume=r1)
    env.limiter = limiter(tmp_path, 3, "2026-12-09", name="rehearsal_counter.json")
    r3 = fr.run_final(env, A, cfg(), KEY)["run_id"]  # paused
    _touch(code_root / "pipeline.py")
    with pytest.raises(fr.FinalRunRefused, match="resume refused"):
        fr.run_final(env, B, cfg(), KEY, resume=r3)  # the recovery rule still applies
    # rehearsal entries never count against the real final run
    real = make_env(tmp_path, data_dir)
    assert fr.run_final(real, A, cfg(), KEY)["complete"]


def test_rehearsal_requires_the_replay_provider(tmp_path, data_dir):
    env = make_env(tmp_path, data_dir, rehearsal=True)  # a provider that could answer
    with pytest.raises(fr.FinalRunRefused, match="only replay"):
        fr.run_final(env, A, cfg(), KEY)
    assert not fr.log_file(env).exists()


def test_build_env_rehearsal_never_constructs_the_real_provider(tmp_path, monkeypatch):
    import secure_rag.providers.gemini as gemini
    import secure_rag.retrieval.embedder as emb

    built = []
    monkeypatch.setattr(emb, "SentenceTransformerEmbedder", lambda *a, **k: HashingEmbedder())
    monkeypatch.setattr(gemini, "GeminiProvider", lambda *a, **k: built.append(a) or object())
    with pytest.raises(fr.FinalRunRefused, match="dev cache"):
        fr.build_env(cfg(), True, None, 50, results=tmp_path)
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache" / "responses.jsonl").write_text("", "utf-8")
    env = fr.build_env(cfg(), True, None, None, results=tmp_path)
    assert isinstance(env.provider, fr.ReplayProvider) and env.rehearsal and not built
    assert env.limiter.daily_cap == 10**9 and env.limiter.interval == 0  # no cap unless asked
    assert fr.build_env(cfg(), True, None, 150, results=tmp_path).limiter.daily_cap == 150
    assert env.limiter.path == tmp_path / "rehearsal" / "call_counter.json"
    real = fr.build_env(cfg(), False, None, None, results=tmp_path)
    assert built and not real.rehearsal
    assert real.limiter.daily_cap == 500 and real.limiter.interval == 6.0
    assert real.limiter.path == tmp_path / "cache" / "call_counter.json"


# ----------------------------------------------------------------------------- config, git
def test_check_config(tmp_path):
    sweep = tmp_path / "retrieval_sweep.json"
    sweep.write_text(json.dumps({"chosen": {"words": 48, "overlap": 12}}), "utf-8")
    assert fr.check_config(cfg(), sweep, KEY) == []
    assert any("SECURE_RAG_L3_SECRET" in p for p in fr.check_config(cfg(), sweep, "wrong"))
    bad = cfg() | {"model_id": "other"}
    assert any("model_id" in p for p in fr.check_config(bad, sweep, KEY))
    sweep.write_text(json.dumps({"chosen": {"words": 96, "overlap": 24}}), "utf-8")
    assert any("chunk_setting" in p for p in fr.check_config(cfg(), sweep, KEY))
    assert fr.check_config(cfg(), tmp_path / "missing.json", KEY)


def test_committed_final_config_pins_the_approved_values():
    got = json.loads((REPO / "results" / "final_config.json").read_text("utf-8"))
    fp = "91e0a6fdddeaca22e0378740ccaf3dd622d839c379f8c53ffd85cf4cea4e4a42"
    assert got == fr.expected_config((48, 12), fp)
    assert got["model_id"] == "gemini-3.5-flash-lite"


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_clean_tree_check_and_changed_files(tmp_path):
    def g(*a):
        return subprocess.run(
            ["git", *a], cwd=tmp_path, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(msg):
        g("add", "-A")
        g("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", msg, "--allow-empty")
        return g("rev-parse", "HEAD")

    g("init", "-q")
    (tmp_path / "f.txt").write_text("x", "utf-8")
    first = commit("init")
    for rel in (
        "results/final/metrics.json",
        "results/test_runs.log",
        "results/cache/responses.jsonl",
        "results/rehearsal/r1/metrics.json",
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("{}", "utf-8")
    head, dirty = fr.git_state(tmp_path)
    assert head == first and dirty == []
    (tmp_path / "results" / "dev.json").write_text("{}", "utf-8")
    (tmp_path / "f.txt").write_text("changed", "utf-8")
    _, dirty = fr.git_state(tmp_path)
    assert len(dirty) == 2
    second = commit("change")
    assert fr.git_changed_files(first, second, cwd=tmp_path) == [  # no .gitignore here
        "f.txt",
        "results/cache/responses.jsonl",
        "results/dev.json",
        "results/final/metrics.json",
        "results/rehearsal/r1/metrics.json",
        "results/test_runs.log",
    ]
    assert fr.git_changed_files(second, commit("empty"), cwd=tmp_path) == []
