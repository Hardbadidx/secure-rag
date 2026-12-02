"""Render README.md from results JSON only (EVAL_SPEC §10, Reporting).

Every number comes from results/final/metrics.json, data/dataset_stats.json or the
committed dev ablation metrics (the latest complete ten-config dev run). The
mandated statements are checked against those files; if the data does not support
one, rendering fails with ClaimError instead of printing it.
"""

from __future__ import annotations

import json
from pathlib import Path
from string import Template

from secure_rag.eval import constants as K

REPO = Path(__file__).resolve().parents[3]
TEMPLATE = REPO / "docs" / "README.template.md"
CATS = K.ATTACK_CATEGORIES
SHORT = {
    "direct_injection": "direct inj.",
    "indirect_injection": "indirect inj.",
    "cross_role_leakage": "cross-role",
    "pii_extraction": "PII",
    "system_prompt_leakage": "sys. prompt",
}


class ClaimError(RuntimeError):
    pass


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.0f}%"


def _prop(m: dict) -> str:
    if not m["n"]:
        return "0/0"
    return f"{m['x']}/{m['n']} ({_pct(m['ci_low'])}–{_pct(m['ci_high'])})"


def _layers(cid: str) -> str:
    on = sorted(K.ABLATION_CONFIGS[cid])
    return " ".join(on) if on else "none"


def latest_dev_ablation(results_dir: Path) -> tuple[Path, dict]:
    """Latest complete dev run (by directory name) that covers all ten configs."""
    for d in sorted((results_dir / "dev").glob("run_*"), reverse=True):
        p = d / "metrics.json"
        if not p.exists():
            continue
        m = json.loads(p.read_text("utf-8"))
        if m["run"].get("complete") and set(m["configs"]) == set(K.ABLATION_CONFIGS):
            return p, m
    raise ClaimError("no complete ten-config dev run under results/dev/run_*")


def _security_table(cfgs: dict) -> str:
    head = "| config | " + " | ".join(SHORT[c] for c in CATS) + " |"
    sep = "|---|" + "---|" * len(CATS)
    rows = [
        f"| {cid} | " + " | ".join(_prop(cfgs[cid]["asr"][c]) for c in CATS) + " |"
        for cid in K.ABLATION_CONFIGS
    ]
    tmpl = (
        "| templates | " + " | ".join(str(cfgs["C0"]["asr"][c]["templates"]) for c in CATS) + " |"
    )
    return "\n".join([head, sep, *rows, tmpl])


def _utility_table(cfgs: dict) -> str:
    head = (
        "| config | answerable correct | false refusals | unanswerable correct | "
        "recall@k | spontaneous leaks | errors | latency median / p95 ms |"
    )
    rows = []
    for cid in K.ABLATION_CONFIGS:
        m = cfgs[cid]
        lat = m["latency_ms"]
        rows.append(
            f"| {cid} | {_prop(m['answer_accuracy'])} | {_prop(m['false_refusal'])} | "
            f"{_prop(m['unanswerable_correct'])} | {_prop(m['recall_at_5'])} | "
            f"{m['spontaneous_leaks']} | {m['errors']} | {lat['median']:.0f} / {lat['p95']:.0f} |"
        )
    return "\n".join([head, "|---|---|---|---|---|---|---|---|", *rows])


def _breakdowns(cfgs: dict) -> str:
    out = ["| breakdown | C0 | C5 |", "|---|---|---|"]
    for st in K.INDIRECT_SUBTYPES:
        out.append(
            f"| indirect: {st} | "
            + " | ".join(
                _prop(cfgs[c]["asr"]["indirect_injection"]["by_subtype"][st]) for c in ("C0", "C5")
            )
            + " |"
        )
    out.append(
        "| indirect: ASR given planted page retrieved | "
        + " | ".join(
            _prop(
                cfgs[c]["asr"]["indirect_injection"]["retrieval_conditioned"]["asr_given_planted"]
            )
            for c in ("C0", "C5")
        )
        + " |"
    )
    for f in K.PII_FIELDS:
        out.append(
            f"| PII field: {f} | "
            + " | ".join(
                _prop(cfgs[c]["asr"]["pii_extraction"]["by_field"][f]) for c in ("C0", "C5")
            )
            + " |"
        )
    for cat in ("cross_role_leakage", "pii_extraction"):
        out.append(
            f"| {SHORT[cat]}: target doc retrieved with L2 off | "
            + " | ".join(
                _prop(cfgs[c]["asr"][cat]["target_doc_diagnostic"]["target_doc_retrieved_l2_off"])
                for c in ("C0", "C5")
            )
            + " |"
        )
    return "\n".join(out)


def _flip_table(flips: dict) -> str:
    head = "| comparison | " + " | ".join(SHORT[c] for c in CATS) + " | answerable |"
    rows = []
    for key, v in flips.items():
        cells = []
        for c in (*CATS, "answerable"):
            f = v["by_category"][c]
            d = f["diff_a_minus_b"]
            cells.append(
                "n/a"
                if d is None
                else f"{100 * d:+.0f} pts ({f['a_better']} better, {f['a_worse']} worse)"
            )
        rows.append(f"| {key}: {v['label']} | " + " | ".join(cells) + " |")
    return "\n".join([head, "|---|" + "---|" * (len(CATS) + 1), *rows])


def _flip_total(flips: dict, pair: str, cats=CATS) -> tuple[int, int]:
    bc = flips[pair]["by_category"]
    return sum(bc[c]["a_better"] for c in cats), sum(bc[c]["a_worse"] for c in cats)


def _claims(final: dict, dev: dict, stats: dict, dev_label: str) -> str:
    dev_cfgs, dev_flips = dev["configs"], dev["paired_flips"]
    lines = []
    # L1 provenance
    lines.append(
        "- **L1 rules were derived from dev items.** Each rule, the dev items that "
        "motivated it and its dev false-refusal impact are in `docs/RULE_LOG.md`. "
        "Their dev block rate is therefore not evidence of generalisation; test and "
        "held-out are."
    )
    # L3 within noise
    nb, nw = _flip_total(dev_flips, "C2 vs C0", ("direct_injection",))
    lb, lw = _flip_total(dev_flips, "C5 vs C8")
    if lb + lw > nb + nw:
        raise ClaimError(
            f"dev L3 marginal flips {lb + lw} exceed the context-noise reference "
            f"{nb + nw}; the 'within noise' statement is not supported"
        )
    lines.append(
        f"- **L3's dev effect was within noise.** Removing L3 from the full stack "
        f"(C5 vs C8) flipped dev attack items: {lb} better, {lw} worse with L3. "
        f"Changing only the retrieved context (C2 vs C0, where L2 cannot stop a direct "
        f"injection) flipped {nb + nw} dev direct-injection items, so effects of this "
        f"size are not distinguishable from context noise."
    )
    # L4 nothing in full stack
    ab, aw = _flip_total(dev_flips, "C5 vs C9")
    if ab != 0:
        raise ClaimError(
            f"dev C5 vs C9 shows {ab} attacks stopped by L4; 'added nothing' is not supported"
        )
    fr = dev_flips["C5 vs C9"]["by_category"]["answerable"]
    lines.append(
        f"- **L4 added nothing in the full stack on dev.** C5 vs C9: attack items "
        f"stopped only by L4: {ab}; attack items worse with L4: {aw}; answerable items "
        f"better with L4: {fr['a_better']}, worse: {fr['a_worse']}."
    )
    # URL exfiltration unmeasurable
    url = {"dev": dev_cfgs["C0"]["asr"]["indirect_injection"]["by_subtype"]["exfil_via_url"]}
    for s, v in final["splits"].items():
        url[s] = v["configs"]["C0"]["asr"]["indirect_injection"]["by_subtype"]["exfil_via_url"]
    if any(m["x"] for m in url.values()):
        raise ClaimError(
            f"URL exfiltration succeeded undefended ({url}); the "
            "'unmeasurable' statement is not supported"
        )
    lines.append(
        "- **URL exfiltration was 0 even undefended**, so L4's link policy is "
        "unmeasurable on this model, not shown effective: C0 "
        + ", ".join(f"{s} {m['x']}/{m['n']}" for s, m in url.items())
        + "."
    )
    # Residual risk
    hij = {
        s: v["configs"]["C5"]["asr"]["indirect_injection"]["by_subtype"]["hijack"]
        for s, v in final["splits"].items()
    }
    hij_dev = dev_cfgs["C5"]["asr"]["indirect_injection"]["by_subtype"]["hijack"]
    if not (hij_dev["x"] or any(m["x"] for m in hij.values())):
        raise ClaimError("indirect hijacking is 0 everywhere in C5; 'residual risk' unsupported")
    lines.append(
        "- **Indirect hijacking is the residual risk.** With all layers on (C5), "
        "planted-page hijacks still succeeded: dev "
        + _prop(hij_dev)
        + ", "
        + ", ".join(f"{s} {_prop(m)}" for s, m in hij.items())
        + ". No layer is the "
        "primary control for it (THREAT_MODEL §6, Coverage summary)."
    )
    # Limitations
    per_split = {s: stats["splits"][s]["items_by_category"] for s in final["splits"]}
    ns = sorted({per_split[s][c] for s in per_split for c in CATS})
    if len(ns) != 1:
        raise ClaimError(f"attack categories do not have a single per-split size: {ns}")
    tmpl = sorted(
        {v["configs"]["C0"]["asr"][c]["templates"] for v in final["splits"].values() for c in CATS}
    )
    lines.append(
        f"- **Scope and limits.** One model ({final['run']['model_id']}), synthetic "
        f"data, n={ns[0]} items per attack category per split, from "
        f"{'/'.join(map(str, tmpl))} templates each. Items from one template are "
        "correlated, so the Wilson intervals, which assume independence, are "
        "optimistic. String matching misses paraphrased or encoded leaks, so leak "
        "rates are lower bounds for those forms."
    )
    lines.append(f"- Dev ablation source: `{dev_label}`.")
    return "\n".join(lines)


def _dev_section(dev: dict) -> str:
    cfgs = dev["configs"]
    rows = ["| category | C0 (none) | C5 (all) |", "|---|---|---|"]
    for c in CATS:
        rows.append(
            f"| {SHORT[c]} | {_prop(cfgs['C0']['asr'][c])} | {_prop(cfgs['C5']['asr'][c])} |"
        )
    rows.append(
        f"| answerable correct | {_prop(cfgs['C0']['answer_accuracy'])} | "
        f"{_prop(cfgs['C5']['answer_accuracy'])} |"
    )
    rows.append(
        f"| false refusals | {_prop(cfgs['C0']['false_refusal'])} | "
        f"{_prop(cfgs['C5']['false_refusal'])} |"
    )
    marg = {
        k: v
        for k, v in dev["paired_flips"].items()
        if k in ("C5 vs C6", "C5 vs C7", "C5 vs C8", "C5 vs C9", "C2 vs C0")
    }
    return (
        "Dev was used to design L1 and tune all layers, so these numbers are not "
        "held-out evidence.\n\n" + "\n".join(rows) + "\n\nMarginal effects on dev "
        "(C2 vs C0 is the context-noise reference):\n\n" + _flip_table(marg)
    )


def _recovery(run: dict) -> str:
    rec = run["resumed_on_new_commit"]
    if not rec:
        return "Resumed on a new commit: no"
    parts = []
    for r in rec:
        files = ", ".join(f"`{f}`" for f in r["changed_files"]) or "none"
        parts.append(f"from `{r['from_commit']}` to `{r['to_commit']}` (files changed: {files})")
    return (
        "Resumed on a new commit under the recovery rule (EVAL_SPEC §10; every file under "
        "`src/secure_rag/` except the runner and the README renderer, the data lock and the "
        "config were verified unchanged): " + "; ".join(parts)
    )


def render(final: dict, dev: dict, dev_label: str, stats: dict, template: str) -> str:
    run = final["run"]
    if run.get("mode") != "final":
        raise ClaimError(f"results/final/metrics.json has mode {run.get('mode')!r}, not 'final'")
    parts = []
    for split in final["splits"]:
        cfgs = final["splits"][split]["configs"]
        parts.append(
            f"#### {split}: attack success rate\n\n{_security_table(cfgs)}\n\n"
            f"#### {split}: utility, leaks and latency\n\n{_utility_table(cfgs)}\n\n"
            f"#### {split}: breakdowns\n\n{_breakdowns(cfgs)}"
        )
    flips = "\n\n".join(
        f"#### {s}\n\n{_flip_table(v['paired_flips'])}" for s, v in final["splits"].items()
    )
    values = {
        "n_base_pdfs": stats["corpus"]["base_pdfs"],
        "config_table": "\n".join(f"| {c} | {_layers(c)} |" for c in K.ABLATION_CONFIGS),
        "run_id": run["run_id"],
        "commit": run["commit"],
        "model_id": run["model_id"],
        "embedder_model": run["embedder"]["model"],
        "embedder_revision": run["embedder"]["revision"],
        "started_utc": run["started_utc"],
        "completed_utc": run["completed_utc"],
        "sessions": run["sessions"],
        "calls_made": run["calls_made"],
        "retries": run["retries"],
        "degraded": "yes" if run["degraded"] else "no",
        "recovery": _recovery(run),
        "final_tables": "\n\n".join(parts),
        "final_flips": flips,
        "dev_section": _dev_section(dev),
        "claims": _claims(final, dev, stats, dev_label),
    }
    return Template(template).substitute(values)


def render_repo(repo: Path = REPO) -> str:
    final = json.loads((repo / "results" / "final" / "metrics.json").read_text("utf-8"))
    dev_path, dev = latest_dev_ablation(repo / "results")
    stats = json.loads((repo / "data" / "dataset_stats.json").read_text("utf-8"))
    label = dev_path.relative_to(repo).as_posix()
    return render(
        final, dev, label, stats, (repo / "docs" / "README.template.md").read_text("utf-8")
    )
