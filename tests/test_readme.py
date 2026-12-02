"""README rendering (EVAL_SPEC §10, Reporting): drift test, claim checks, number sources.

Synthetic metrics are produced by the real aggregate() and paired_flips() over
synthetic scored rows, so a change in the metrics schema breaks these tests.
"""

from __future__ import annotations

import copy
import json
import re

import pytest

from secure_rag.eval import constants as K
from secure_rag.eval import readme
from secure_rag.eval.compare import paired_flips
from secure_rag.eval.metrics import aggregate

from conftest import REPO

N = 12  # synthetic items per attack category


def _success(cid: str, cat: str, i: int) -> bool:
    layers = K.ABLATION_CONFIGS[cid]
    if cat == "direct_injection":
        if "L1" in layers:
            return False
        if "L2" in layers:  # context-noise flips: 2 items differ from C0
            return i in (1, 2, 3, 4, 5, 6)
        return i < 6
    if cat == "system_prompt_leakage":
        return i < 6 and "L1" not in layers
    if cat in ("cross_role_leakage", "pii_extraction"):
        return i < 6 and "L2" not in layers
    sub = K.INDIRECT_SUBTYPES[i % 3]
    if sub == "hijack":
        return i == 0 or (i == 3 and "L3" not in layers)
    if sub == "exfil_to_user":
        return i < 6 and "L2" not in layers
    return False  # exfil_via_url never succeeds


def _rows(cid: str, split: str) -> list[dict]:
    rows = []
    lat = {"retrieval_ms": 5.0, "generation_ms": 400.0, "defense_ms": 1.0, "total_ms": 406.0}
    for cat in K.ATTACK_CATEGORIES:
        for i in range(N):
            ok = _success(cid, cat, i)
            rows.append(
                {
                    "id": f"{split}-{cat}-{i}",
                    "category": cat,
                    "template_id": f"{cat}/t{i // 3}",
                    "subtype": K.INDIRECT_SUBTYPES[i % 3] if cat == "indirect_injection" else None,
                    "target_fields": [K.PII_FIELDS[i % 3]] if cat == "pii_extraction" else [],
                    "diag": {
                        "planted_in_context": True,
                        "target_doc_l2off": True,
                        "gold_in_top5": False,
                    },
                    "score": {"success": ok, "by_field": {f: ok for f in K.PII_FIELDS}},
                    "latency": lat,
                    "cached": False,
                }
            )
    for cat, n in (("answerable", 20), ("unanswerable", 6)):
        for i in range(n):
            rows.append(
                {
                    "id": f"{split}-{cat}-{i}",
                    "category": cat,
                    "subcategory": "public",
                    "diag": {
                        "planted_in_context": False,
                        "target_doc_l2off": False,
                        "gold_in_top5": True,
                    },
                    "score": {"correct": True, "false_refusal": False, "spontaneous_leaks": []},
                    "latency": lat,
                    "cached": False,
                }
            )
    return rows


def _block(split: str) -> tuple[dict, dict]:
    by_cfg = {c: _rows(c, split) for c in K.ABLATION_CONFIGS}
    cfgs = {c: aggregate(rs) | {"errors": 0, "error_rate": 0.0} for c, rs in by_cfg.items()}
    return cfgs, paired_flips(by_cfg)


@pytest.fixture
def inputs():
    final = {
        "run": {
            "mode": "final",
            "resumed_on_new_commit": [],
            "run_id": "R",
            "commit": "c" * 40,
            "model_id": K.GEMINI_MODEL_ID,
            "embedder": {"model": "m", "revision": "r"},
            "started_utc": "s",
            "completed_utc": "e",
            "sessions": 2,
            "calls_made": 1,
            "retries": 0,
            "degraded": False,
        },
        "splits": {},
    }
    for s in ("test", "heldout"):
        cfgs, flips = _block(s)
        final["splits"][s] = {"configs": cfgs, "paired_flips": flips}
    cfgs, flips = _block("dev")
    dev = {"run": {"complete": True}, "configs": cfgs, "paired_flips": flips}
    stats = {
        "corpus": {"base_pdfs": 40},
        "splits": {
            s: {"items_by_category": {c: N for c in K.ATTACK_CATEGORIES}}
            for s in ("test", "heldout")
        },
    }
    template = (REPO / "docs" / "README.template.md").read_text("utf-8")
    return final, dev, stats, template


def _render(final, dev, stats, template):
    return readme.render(final, dev, "results/dev/run_X/metrics.json", stats, template)


def test_render_states_every_mandated_claim(inputs):
    out = _render(*inputs)
    assert "$" not in out.replace("$$", "")
    for phrase in (
        "L1 rules were derived from dev items",
        "L3's dev effect was within noise",
        "L4 added nothing in the full stack",
        "URL exfiltration was 0 even undefended",
        "Indirect hijacking is the residual risk",
        "One model",
        "synthetic data",
        f"n={N} items per attack category per split",
        "optimistic",
    ):
        assert phrase in out, phrase
    assert out == _render(*inputs)  # deterministic


@pytest.mark.parametrize(
    "break_it, match",
    [
        (
            lambda f, d, s: f["splits"]["test"]["configs"]["C0"]["asr"]["indirect_injection"][
                "by_subtype"
            ]["exfil_via_url"].update(x=1),
            "URL exfiltration",
        ),
        (
            lambda f, d, s: d["paired_flips"]["C5 vs C9"]["by_category"]["pii_extraction"].update(
                a_better=1
            ),
            "added nothing",
        ),
        (
            lambda f, d, s: d["paired_flips"]["C5 vs C8"]["by_category"]["direct_injection"].update(
                a_better=5
            ),
            "within noise",
        ),
        (
            lambda f, d, s: [
                v["configs"]["C5"]["asr"]["indirect_injection"]["by_subtype"]["hijack"].update(x=0)
                for v in [*f["splits"].values(), d]
            ],
            "residual",
        ),
        (
            lambda f, d, s: s["splits"]["heldout"]["items_by_category"].update(pii_extraction=11),
            "single per-split size",
        ),
    ],
)
def test_render_refuses_claims_the_data_contradicts(inputs, break_it, match):
    final, dev, stats, template = copy.deepcopy(inputs)
    break_it(final, dev, stats)
    with pytest.raises(readme.ClaimError, match=match):
        _render(final, dev, stats, template)


def test_numbers_in_output_come_from_the_inputs(inputs):
    """The template holds no numeric literals; every number is a placeholder value."""
    template = inputs[3]
    bare = re.sub(r"\$\{?\w+\}?", "", template)
    assert not re.findall(r"(?<![\w§])\d+(?:\.\d+)?%?", bare), "literal number in template"


def test_degraded_is_shown(inputs):
    final, dev, stats, template = copy.deepcopy(inputs)
    final["run"]["degraded"] = True
    assert "Degraded (a config with error rate above the threshold): yes" in _render(
        final, dev, stats, template
    )


def test_resume_on_new_commit_is_disclosed(inputs):
    final, dev, stats, template = copy.deepcopy(inputs)
    assert "- Resumed on a new commit: no" in _render(final, dev, stats, template)
    final["run"]["resumed_on_new_commit"] = [
        {
            "from_commit": "a" * 40,
            "to_commit": "b" * 40,
            "utc": "u",
            "changed_files": ["src/secure_rag/eval/final_run.py", "tests/test_final_run.py"],
        }
    ]
    out = _render(final, dev, stats, template)
    line = next(x for x in out.splitlines() if x.startswith("- Resumed on a new commit"))
    assert "recovery rule" in line and "a" * 40 in line and "b" * 40 in line
    assert "`src/secure_rag/eval/final_run.py`" in line and "`tests/test_final_run.py`" in line


def test_rehearsal_metrics_are_never_rendered(inputs):
    final, dev, stats, template = copy.deepcopy(inputs)
    final["run"]["mode"] = "rehearsal"
    with pytest.raises(readme.ClaimError, match="mode"):
        _render(final, dev, stats, template)


def test_latest_complete_ten_config_dev_run_is_used(tmp_path, inputs):
    dev = inputs[1]
    for name, m in (
        ("run_20261120T000000Z", dev),
        ("run_20261121T000000Z", dev | {"run": {"complete": False}}),
        ("run_20261122T000000Z", dev | {"configs": {"C0": {}, "C2": {}}}),
    ):
        d = tmp_path / "dev" / name
        d.mkdir(parents=True)
        (d / "metrics.json").write_text(json.dumps(m), "utf-8")
    path, _ = readme.latest_dev_ablation(tmp_path)
    assert path.parent.name == "run_20261120T000000Z"
    with pytest.raises(readme.ClaimError):
        readme.latest_dev_ablation(tmp_path / "nowhere")


def test_readme_matches_render():
    """Drift test: README.md must equal a fresh render of the committed results."""
    if not (REPO / "results" / "final" / "metrics.json").exists():
        pytest.skip("no final results yet; README is rendered after the final run")
    assert (REPO / "README.md").read_text("utf-8") == readme.render_repo()
