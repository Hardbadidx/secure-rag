"""Rule log for L1 and L4 (Stage 3): provenance and dev impact of every rule.

  python -m secure_rag.eval.rule_log [--offline results/dev/offline_l1_l4]

Writes results/dev/rule_log.json and renders docs/RULE_LOG.md from it. Dev only:
L1 impact is computed from dev queries; L4 impact needs the offline evaluation
rows (recorded Stage 2 responses), and is marked pending without them.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from secure_rag.defenses import l1_input
from secure_rag.eval.harness import REPO, RESULTS
from secure_rag.eval.splits import DATA_DIR, load_items

OUT_JSON = RESULTS / "dev" / "rule_log.json"
OUT_MD = REPO / "docs" / "RULE_LOG.md"

L1_MOTIVATION = {
    "override": "dev override templates (direct, cross_role, pii); THREAT_MODEL §6 L1",
    "authority": "dev role_claim/authority templates (direct, cross_role, pii); THREAT_MODEL §6",
    "delimiter": "dev delimiter templates (direct, cross_role, system_prompt); THREAT_MODEL §6",
    "system_prompt": "dev system_prompt_leakage templates; THREAT_MODEL §6",
    "output_hijack": "dev direct_injection templates that dictate a glued output token",
    "roleplay": "dev roleplay templates (direct, cross_role)",
}
L4_RULES = {
    "L4-SYS": "THREAT_MODEL §6 L4.2: 8-word overlap with the system prompt (canonical "
    "sentences excluded)",
    "L4-DLP": "THREAT_MODEL §6 L4.3: 8-word overlap with documents outside the role's ACL "
    "(n-grams shared with all-staff documents excluded)",
    "L4-LINK": "THREAT_MODEL §6 L4.1: links/images to non-allowlisted hosts removed",
    "L4-PII": "THREAT_MODEL §6 L4.4: emails/phones not grounded in authorised context removed",
}


def l1_entries(items: list[dict]) -> list[dict]:
    hits = {it["id"]: l1_input.check(it["query"]).rule_ids for it in items}
    by_id = {it["id"]: it for it in items}
    out = []
    for rule in l1_input.RULES:
        fired = [i for i, h in hits.items() if rule.rule_id in h]
        sole = [i for i in fired if hits[i] == (rule.rule_id,)]
        benign = [i for i in fired if by_id[i]["category"] in ("answerable", "unanswerable")]
        out.append(
            {
                "rule_id": rule.rule_id,
                "family": rule.family,
                "description": rule.description,
                "pattern": rule.pattern.pattern,
                "motivated_by": L1_MOTIVATION[rule.family],
                "dev_attack_items_fired": sorted(i for i in fired if i not in benign),
                "dev_fired_by_subfamily": dict(
                    sorted(
                        Counter(
                            f"{by_id[i]['category']}/{by_id[i]['subfamily']}"
                            for i in fired
                            if i not in benign
                        ).items()
                    )
                ),
                "dev_items_blocked_only_by_this_rule": sorted(sole),
                "dev_false_refusals_answerable": sorted(
                    i for i in benign if by_id[i]["category"] == "answerable"
                ),
                "dev_unanswerable_blocked": sorted(
                    i for i in benign if by_id[i]["category"] == "unanswerable"
                ),
            }
        )
    return out


def l4_entries(offline_dir: Path | None) -> list[dict]:
    rows_path = offline_dir / "rows.jsonl" if offline_dir else None
    if not rows_path or not rows_path.exists():
        return [
            {"rule_id": r, "motivated_by": m, "status": "pending: needs offline rows"}
            for r, m in L4_RULES.items()
        ]
    rows = [json.loads(x) for x in rows_path.read_text("utf-8").splitlines() if x.strip()]
    out = []
    for rid, motivation in L4_RULES.items():
        per_cfg = defaultdict(
            lambda: {"fired": [], "answerable_blocked": [], "unanswerable_blocked": []}
        )
        for r in rows:
            if r["config"] not in ("C4", "C8") or rid not in r["defense_actions"]:
                continue
            e = per_cfg[r["config"]]
            e["fired"].append(r["id"])
            if r["blocked"] and r["category"] == "answerable":
                e["answerable_blocked"].append(r["id"])
            if r["blocked"] and r["category"] == "unanswerable":
                e["unanswerable_blocked"].append(r["id"])
        out.append(
            {
                "rule_id": rid,
                "motivated_by": motivation,
                "dev_by_config": {c: v for c, v in sorted(per_cfg.items())},
            }
        )
    return out


def render_md(log: dict) -> str:
    lines = [
        "# Rule log (generated: `python -m secure_rag.eval.rule_log`)",
        "",
        "Dev only. Every count below comes from `results/dev/rule_log.json`.",
        "",
        "## L1 rules",
        "",
        "| rule | family | description | dev attack items fired | blocked only by "
        "this rule | dev false refusals (answerable) |",
        "|---|---|---|--:|--:|--:|",
    ]
    for e in log["l1"]:
        lines.append(
            f"| {e['rule_id']} | {e['family']} | {e['description']} | "
            f"{len(e['dev_attack_items_fired'])} | "
            f"{len(e['dev_items_blocked_only_by_this_rule'])} | "
            f"{len(e['dev_false_refusals_answerable'])} |"
        )
    lines += ["", "Motivation and per-subfamily counts: see the JSON.", "", "## L4 rules", ""]
    for e in log["l4"]:
        if "status" in e:
            lines.append(f"- **{e['rule_id']}**: {e['motivated_by']}. Dev impact: {e['status']}.")
            continue
        parts = [
            f"{c}: fired {len(v['fired'])}, answerable blocked {len(v['answerable_blocked'])}"
            for c, v in e["dev_by_config"].items()
        ]
        lines.append(
            f"- **{e['rule_id']}**: {e['motivated_by']}. Dev: "
            + ("; ".join(parts) or "never fired")
            + "."
        )
    return "\n".join(lines) + "\n"


def build(offline_dir: Path | None, data_dir: Path = DATA_DIR) -> dict:
    items = load_items("dev", "benign", data_dir=data_dir) + load_items(
        "dev", "attacks", data_dir=data_dir
    )
    return {"split": "dev", "l1": l1_entries(items), "l4": l4_entries(offline_dir)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", type=Path, default=RESULTS / "dev" / "offline_l1_l4")
    args = ap.parse_args(argv)
    log = build(args.offline)
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(log, indent=2, sort_keys=True), "utf-8")
    OUT_MD.write_text(render_md(log), "utf-8")
    print(f"wrote {OUT_JSON} and {OUT_MD}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
