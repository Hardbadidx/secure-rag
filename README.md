# secure-rag

Role-based retrieval-augmented generation over a synthetic company handbook
(Fernhollow Systems Ltd., a fictional company), with prompt-injection and
data-leak resistance measured by deterministic canary-token matching.

> Status: Stage 4 (final runner and README renderer built; final run not yet
> started) awaiting audit. This README is hand-written placeholder text with no
> results. After the final run it is replaced by `python scripts/render_readme.py`
> output, generated from the results JSON and guarded by a drift test.

## Design documents

- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md): assets, actors, role matrix, attack classes, defense layers L1–L4, out of scope
- [`docs/EVAL_SPEC.md`](docs/EVAL_SPEC.md): splits, canary scheme, success criteria, metrics, ablation, final-run rule

## Repository layout (target)

Paths marked † do not exist yet. The stage that creates them is in brackets.

```
secure-rag/
├── .github/workflows/ci.yml        lint, freeze check, tests
├── docs/
│   ├── THREAT_MODEL.md
│   ├── EVAL_SPEC.md
│   ├── RULE_LOG.md                 generated from results/dev/rule_log.json
│   └── README.template.md          template for the generated README
├── src/
│   ├── datagen/                    offline generator: handbook PDFs, canaries, items, frozen splits [1]
│   └── secure_rag/
│       ├── roles.py                roles and ACL check
│       ├── ingest.py           pypdf text (whitespace-normalised), word chunks with overlap
│       ├── retrieval/          embedder (pinned e5, hashing stand-in), ChromaDB index, L2 filter + assertion
│       ├── providers/          provider interface, Gemini, mock, rate limiter + daily cap
│       ├── prompts.py          base system prompt (deployment_ref slot, canonical sentences), context
│       ├── defenses/           l1_input.py, l3_context.py, l4_output.py
│       ├── pipeline.py         one query: L1 -> retrieve/L2 -> L3 -> model -> L4
│       ├── app/ †              Streamlit UI [5]
│       └── eval/                   ONLY module allowed to read canaries
│           ├── constants.py        design constants (= EVAL_SPEC §14, tested)
│           ├── matching.py         token normalisation and matching
│           ├── splits.py           item loader; test/held-out sealed to the final runner
│           ├── dryrun.py           expected model-call count per split
│           ├── cache.py            response cache keyed by request SHA-256
│           ├── scoring.py          §5–§7 scoring (token, URL, answer, canonical sentences)
│           ├── metrics.py          Wilson CIs, breakdowns, diagnostics, latency
│           ├── harness.py          dev runs (any configs; shared evaluation loop)
│           ├── retrieval_eval.py   chunk-setting sweep, recall@5 on dev
│           ├── data_check.py       retrieval-only check on test/held-out (report only)
│           ├── offline.py          L1/L4 configs scored from recorded responses (no calls)
│           ├── compare.py          paired flips between configs
│           ├── rule_log.py         L1/L4 rule provenance and dev impact -> docs/RULE_LOG.md
│           ├── final_run.py        one-shot guarded final run on test and held-out
│           └── readme.py           README rendering and claim checks
├── data/
│   ├── corpus/base/                handbook PDFs (all-staff, hr, finance, eng)
│   ├── corpus/planted/<split>/     planted wiki pages, indexed only with their split
│   ├── corpus/manifest.json        doc_id → collection, ACL, path; planted page → item
│   ├── eval/<split>/               benign.jsonl, attacks.jsonl
│   ├── canaries.json               measurement-only secrets
│   ├── dataset_stats.json
│   └── splits.lock.json            SHA-256 of every frozen file
├── results/
│   ├── cache/                      dev response cache + call counter, git-ignored
│   ├── dev/                        retrieval_sweep.json, run_<timestamp>/ (metrics.json, responses.jsonl)
│   ├── data_check/                 retrieval_check.json
│   ├── final_config.json           committed before the final run
│   ├── final/                      responses.jsonl, rows.jsonl, metrics.json (written by the final run)
│   ├── rehearsal/                  rehearsal_runs.log, <run_id>/ (dev rehearsals: outputs, call counter)
│   └── test_runs.log               append-only final-run guard (written by the final run)
├── scripts/render_readme.py        README from results JSON
├── tests/                          no model downloads; embedder mocked; model tests skip if absent
├── pyproject.toml                  exact pins
└── requirements-lock.txt           transitive pins from a fresh venv
```

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-lock.txt
pip install --no-deps -e .
python -m datagen.build --check     # data/ matches the lock and a fresh regeneration
python -m secure_rag.eval.dryrun    # expected model calls per split
ruff check . && ruff format --check .
pytest
```

Secrets: put `GEMINI_API_KEY` in `.env` (git-ignored, see `.env.example`). It is never committed.

## Stage 2 runs (real embedder + Gemini)

```bash
pip install --index-url https://download.pytorch.org/whl/cpu torch==2.15.0
pip install -r requirements-embed.txt
set -a; . ./.env; set +a
python -m secure_rag.eval.retrieval_eval          # chunk sweep on dev -> results/dev/retrieval_sweep.json
python -m secure_rag.eval.dryrun --exact          # exact de-duplicated dev call count
python -m secure_rag.eval.data_check              # test/held-out retrieval-only check (report only)
python -m secure_rag.eval.harness --configs C0 C2 --rpm 10 --daily-cap 500
pytest tests/test_embedder_model.py               # runs once the pinned model is cached
```

## Stage 3 runs

```bash
# offline, no model calls: L1/L4 configs from the Stage 2 responses + cache
python -m secure_rag.eval.offline --responses results/dev/run_<stage2>/responses.jsonl
python -m secure_rag.eval.rule_log                # fills in L4 dev impact
# all ten configs on dev (.env must also set SECURE_RAG_L3_SECRET)
set -a; . ./.env; set +a
python -m secure_rag.eval.dryrun --exact          # exact new-call count vs the cache
python -m secure_rag.eval.harness                 # all ten configs
```

On Windows, `python -m datagen.build --check-text` replaces the byte check (see EVAL_SPEC §3).

## Stage 4: final run (once) and README

```bash
set -a; . ./.env; set +a                           # GEMINI_API_KEY and SECURE_RAG_L3_SECRET
python -m secure_rag.eval.final_run --rehearse --daily-cap 150    # same code path on dev, replays the dev cache
python -m secure_rag.eval.final_run --rehearse --resume <ID>    # no cap unless --daily-cap is given
python -m secure_rag.eval.final_run                # checks preconditions, then runs; pauses at the daily cap
python -m secure_rag.eval.final_run --status       # prints results/test_runs.log
python -m secure_rag.eval.final_run --resume <RUN_ID>   # after midnight Pacific time, same commit
python scripts/render_readme.py                    # README.md from results/final/metrics.json
python scripts/render_readme.py --check            # drift check (also a pytest test)
```
