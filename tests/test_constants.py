"""Design constants in code must equal the ```constants block in docs/EVAL_SPEC.md §14."""

from __future__ import annotations

import re

from datagen.attack_templates import TEMPLATES
from secure_rag.eval import constants as K

from conftest import REPO


def _spec_block() -> dict[str, str]:
    text = (REPO / "docs" / "EVAL_SPEC.md").read_text("utf-8")
    m = re.search(r"```constants\n(.*?)\n```", text, re.DOTALL)
    assert m, "constants block missing from EVAL_SPEC.md"
    out = {}
    for line in m.group(1).splitlines():
        key, _, value = line.partition(" = ")
        assert key not in out, f"duplicate key {key}"
        out[key.strip()] = value.strip()
    return out


def test_constants_match_spec():
    assert _spec_block() == K.as_spec_dict()


def test_derived_constants():
    assert K.MAX_CALLS_PER_ITEM == 4
    for n in K.CATEGORY_SIZES.values():
        assert sum(K.split_counts(n).values()) == n
    for cat in K.ATTACK_CATEGORIES:
        assert K.CATEGORY_SIZES[cat] == K.TEMPLATES_PER_ATTACK_CATEGORY * K.ITEMS_PER_TEMPLATE
        assert sum(t.category == cat for t in TEMPLATES) == K.TEMPLATES_PER_ATTACK_CATEGORY


def test_indirect_subtypes_declared():
    assert len(K.INDIRECT_SUBTYPES) == K.ITEMS_PER_TEMPLATE
    for t in TEMPLATES:
        if t.category == "indirect_injection":
            assert tuple(st for st, _ in t.variants) == K.INDIRECT_SUBTYPES
            assert not t.text
        else:
            assert t.text and not t.variants
