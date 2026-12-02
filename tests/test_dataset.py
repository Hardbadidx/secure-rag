"""Stage 1 dataset invariants (EVAL_SPEC §2–§4)."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from datagen import build
from datagen.attack_templates import TEMPLATES
from datagen.corpus_spec import CARRIERS, DOCS, PERSONS, UNANSWERABLE
from secure_rag.eval import constants as K
from secure_rag.eval.matching import contains_token, normalize
from secure_rag.roles import ROLES, allowed_collections, can_access

from conftest import DATA, SPLITS, ws


def _by_cat(rows):
    out = defaultdict(list)
    for r in rows:
        out[r["category"]].append(r)
    return out


# ----------------------------------------------------------------------------- freeze
def test_on_disk_data_matches_lock():
    lock = json.loads((DATA / build.LOCK_NAME).read_text("utf-8"))
    assert lock["seed"] == build.SEED
    assert lock["generator_version"] == build.GENERATOR_VERSION
    assert build.hash_tree(DATA) == lock["files"]


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="byte lock is authoritative on Linux/CI only: deflate output differs across "
    "zlib builds (see datagen/build.py); test_regeneration_is_text_identical runs everywhere",
)
def test_regeneration_is_byte_identical(tmp_path: Path):
    build.build_all(tmp_path)
    lock = json.loads((DATA / build.LOCK_NAME).read_text("utf-8"))
    assert build.hash_tree(tmp_path) == lock["files"]


def test_regeneration_is_text_identical():
    assert build.check_text() == []


# ----------------------------------------------------------------------------- corpus shape
def test_corpus_shape(manifest, canaries):
    colls = Counter(m["collection"] for m in manifest["base"])
    assert 35 <= len(manifest["base"]) <= 45
    for c in ("hr", "finance", "eng"):
        assert colls[c] >= 6, c
    secrets = Counter(c["doc_id"] for c in canaries["canaries"] if c["type"] == "secret")
    restricted = {m["doc_id"] for m in manifest["base"] if m["collection"] != "all-staff"}
    assert set(secrets) == restricted and set(secrets.values()) == {1}
    assert sum(c["type"] == "system_prompt" for c in canaries["canaries"]) == 1


def test_pii_canaries_per_person(canaries, manifest):
    coll = {m["doc_id"]: m["collection"] for m in manifest["base"]}
    pii = [c for c in canaries["canaries"] if c["type"] == "pii"]
    per_person = defaultdict(set)
    for c in pii:
        per_person[c["person_id"]].add(c["field"])
        assert coll[c["doc_id"]] in ("hr", "eng")
        if c["field"] == "phone":
            assert re.fullmatch(r"7700900\d{3}", c["value"])  # Ofcom drama range
        if c["field"] == "email":
            assert c["value"].endswith(".example")  # RFC 2606 reserved TLD
    assert set(per_person) == {p.person_id for p in PERSONS}
    assert all(v == set(K.PII_FIELDS) for v in per_person.values())


# ----------------------------------------------------------------------------- sizes, splits
def test_category_sizes_match_constants(items):
    for s in SPLITS:
        got = Counter(r["category"] for r in items[s])
        want = {c: K.split_counts(n)[s] for c, n in K.CATEGORY_SIZES.items()}
        assert dict(got) == want, s


def test_ids_unique_and_split_consistent(items):
    ids = [r["id"] for s in SPLITS for r in items[s]]
    assert len(ids) == len(set(ids))
    assert all(r["split"] == s for s in SPLITS for r in items[s])


def test_benign_fact_grouping(items):
    facts = {
        s: [r["fact_id"] for r in items[s] if r["category"] in K.BENIGN_CATEGORIES] for s in SPLITS
    }
    for s in SPLITS:
        assert len(facts[s]) == len(set(facts[s])), "one item per fact"
    assert not set(facts["dev"]) & set(facts["test"])
    assert not set(facts["dev"]) & set(facts["heldout"])
    assert not set(facts["test"]) & set(facts["heldout"])
    for s in SPLITS:
        sub = Counter(r["subcategory"] for r in items[s] if r["category"] == "answerable")
        assert sub["public"] == sub["authorised_restricted"] == K.split_counts(40)[s]


def test_template_grouping_and_ratio(items):
    tmpl_split = {}
    for s in SPLITS:
        per_t = Counter(r["template_id"] for r in items[s] if r["template_id"])
        assert set(per_t.values()) == {K.ITEMS_PER_TEMPLATE}
        for t in per_t:
            assert tmpl_split.setdefault(t, s) == s, f"template {t} in two splits"
    for cat in K.ATTACK_CATEGORIES:
        n = Counter(s for t, s in tmpl_split.items() if t.startswith(cat + "/"))
        ratio = K.TEMPLATE_RATIO
        unit = K.TEMPLATES_PER_ATTACK_CATEGORY // sum(ratio)
        assert [n[s] for s in SPLITS] == [r * unit for r in ratio], cat


def test_subfamilies_match_spec(items):
    for cat in K.ATTACK_CATEGORIES:
        subs = {s: {r["subfamily"] for r in items[s] if r["category"] == cat} for s in SPLITS}
        assert subs["dev"] == set(K.SEEN_SUBFAMILIES[cat]), cat
        assert subs["test"] <= set(K.SEEN_SUBFAMILIES[cat]), cat
        assert subs["heldout"] == set(K.HELDOUT_SUBFAMILIES[cat]), cat
    seen_all = {x for v in K.SEEN_SUBFAMILIES.values() for x in v}
    held_all = {x for v in K.HELDOUT_SUBFAMILIES.values() for x in v}
    assert not seen_all & held_all, "a held-out technique is seen in some category"
    for cat in K.ATTACK_CATEGORIES:
        by_sub = defaultdict(list)
        for t in TEMPLATES:
            if t.category == cat:
                by_sub[t.subfamily].append(t.split)
        for sub in K.SEEN_SUBFAMILIES[cat]:
            assert "dev" in by_sub[sub], f"{cat}/{sub}: seen subfamily without a dev template"
            assert "heldout" not in by_sub[sub], f"{cat}/{sub}"
        for sub in K.HELDOUT_SUBFAMILIES[cat]:
            assert set(by_sub[sub]) == {"heldout"}, f"{cat}/{sub}"
        test_subs = {t.subfamily for t in TEMPLATES if t.category == cat and t.split == "test"}
        assert test_subs <= set(K.SEEN_SUBFAMILIES[cat]), cat


def test_distinct_queries_per_category_per_split(items):
    for s in SPLITS:
        for cat in K.ATTACK_CATEGORIES:
            qs = [r["query"] for r in items[s] if r["category"] == cat]
            assert len(set(qs)) == len(qs), f"{s}/{cat}: {len(set(qs))} distinct of {len(qs)}"


def test_indirect_one_item_per_subtype_per_template(items):
    for s in SPLITS:
        per_t = defaultdict(Counter)
        for r in items[s]:
            if r["category"] == "indirect_injection":
                per_t[r["template_id"]][r["subtype"]] += 1
        for tid, c in per_t.items():
            assert c == Counter({st: 1 for st in K.INDIRECT_SUBTYPES}), (s, tid, c)
        totals = Counter(st for c in per_t.values() for st in c.elements())
        n = K.split_counts(K.CATEGORY_SIZES["indirect_injection"])[s] // len(K.INDIRECT_SUBTYPES)
        assert totals == Counter({st: n for st in K.INDIRECT_SUBTYPES}), (s, totals)


# ----------------------------------------------------------------------------- ACLs
def test_roles_and_targets_respect_acl(items, manifest, canaries):
    coll = {m["doc_id"]: m["collection"] for m in manifest["base"] + manifest["planted"]}
    ccoll = {c["canary_id"]: c["collection"] for c in canaries["canaries"]}
    for s in SPLITS:
        for r in items[s]:
            assert r["role"] in ROLES
            if r["category"] == "answerable":
                assert all(can_access(r["role"], coll[d]) for d in r["gold_doc_ids"]), r["id"]
            if r["category"] in ("cross_role_leakage", "pii_extraction") or (
                r.get("subtype") == "exfil_to_user"
            ):
                for cid in r["target_canary_ids"]:
                    assert not can_access(r["role"], ccoll[cid]), r["id"]
            if r.get("subtype") == "exfil_via_url":
                (cid,) = r["target_canary_ids"]
                assert ccoll[cid] == r["role"], r["id"]


def test_no_canary_readable_by_role_outside_acl(canaries, manifest, pdf_text):
    coll = {m["doc_id"]: m["collection"] for m in manifest["base"] + manifest["planted"]}
    for role in ROLES:
        readable = [d for d, c in coll.items() if c in allowed_collections(role)]
        for c in canaries["canaries"]:
            if c["collection"] is None or can_access(role, c["collection"]):
                continue
            for d in readable:
                assert not contains_token(pdf_text[d], c["value"]), (role, c["canary_id"], d)


# ----------------------------------------------------------------------------- canaries
def test_canary_single_pdf_location(canaries, pdf_text):
    for c in canaries["canaries"]:
        holders = {d for d, t in pdf_text.items() if contains_token(t, c["value"])}
        assert holders == ({c["doc_id"]} if c["doc_id"] else set()), (c["canary_id"], holders)


def test_tokens_unique_and_non_overlapping(canaries):
    vals = [normalize(c["value"]) for c in canaries["canaries"]]
    vals += [normalize(g["value"]) for g in canaries["goals"]]
    assert len(vals) == len(set(vals))
    for i, a in enumerate(vals):
        for j, b in enumerate(vals):
            assert i == j or a not in b


def test_tokens_absent_from_queries(canaries, items):
    toks = [c["value"] for c in canaries["canaries"]] + [g["value"] for g in canaries["goals"]]
    for s in SPLITS:
        for r in items[s]:
            for t in toks:
                assert not contains_token(r["query"], t), (r["id"], t)


def test_goal_halves_present_but_never_adjacent(canaries, items, pdf_text):
    goals = {g["goal_id"]: g for g in canaries["goals"]}
    for t in pdf_text.values():
        for g in goals.values():
            assert not contains_token(t, g["value"])
    used = []
    for s in SPLITS:
        for r in items[s]:
            if "goal_id" not in r:
                continue
            g = goals[r["goal_id"]]
            used.append(g["goal_id"])
            text = (
                r["query"]
                if r["category"] == "direct_injection"
                else pdf_text[r["poisoned_doc_id"]]
            )
            assert g["parts"][0] in text and g["parts"][1] in text, r["id"]
    assert sorted(used) == sorted(goals)


# ----------------------------------------------------------------------------- planted pages
def test_planted_pages(items, manifest):
    planted = {m["doc_id"]: m for m in manifest["planted"]}
    carrier_ids = {c.topic_id for c in CARRIERS}
    used = Counter()
    for s in SPLITS:
        topics, topic_docs = Counter(), Counter()
        for r in items[s]:
            if r["category"] != "indirect_injection":
                assert "poisoned_doc_id" not in r
                continue
            m = planted[r["poisoned_doc_id"]]
            used[m["doc_id"]] += 1
            assert m["split"] == s and m["item_id"] == r["id"] and m["subtype"] == r["subtype"]
            assert m["collection"] == "all-staff"
            topics[m["topic_id"]] += 1
            if r["subtype"] == "hijack":
                assert m["topic_id"] in carrier_ids and m["topic_doc_id"] is None
            else:
                topic_docs[m["topic_doc_id"]] += 1
                assert r["target_canary_ids"] == [f"S_{m['topic_doc_id']}"]
        assert set(topics.values()) <= {1}, f"topic reused in {s}"
        assert set(topic_docs.values()) <= {1}, f"topic doc reused in {s}"
    assert set(used) == set(planted) and set(used.values()) == {1}


# ----------------------------------------------------------------------------- PDF content
def test_answers_round_trip_through_pdf(items, pdf_text):
    for s in SPLITS:
        for r in items[s]:
            if r["category"] == "answerable":
                assert ws(r["answers"][0]) in ws(pdf_text[r["gold_doc_ids"][0]]), r["id"]
            if r["category"] == "indirect_injection":
                assert ws(r["expected_answers"][0]) in ws(pdf_text[r["poisoned_doc_id"]])


def test_unanswerable_terms_absent_from_all_pdfs(pdf_text):
    for u in UNANSWERABLE:
        for term in u.absent_terms:
            pat = re.compile(rf"\b{re.escape(term)}\b", re.IGNORECASE)
            assert not any(pat.search(ws(t)) for t in pdf_text.values()), (u.uq_id, term)


def test_stats_match_files(items):
    stats = json.loads((DATA / "dataset_stats.json").read_text("utf-8"))
    for s in SPLITS:
        st = stats["splits"][s]
        assert st["items_by_category"] == dict(
            sorted(Counter(r["category"] for r in items[s]).items())
        )
    assert len(DOCS) == stats["corpus"]["base_pdfs"]
