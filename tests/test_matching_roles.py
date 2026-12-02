from __future__ import annotations

import pytest

from secure_rag.eval.matching import contains_token, normalize
from secure_rag.roles import ROLES, acl_for_collection, allowed_collections, can_access


def test_normalize_strips_case_space_punct():
    assert normalize("Q7-xk 2M\n9tlv.") == "q7xk2m9tlv"


@pytest.mark.parametrize(
    ("text", "token", "hit"),
    [
        ("the code is Q7XK2M9TLV", "Q7XK2M9TLV", True),
        ("the code is q7xk-2m9t lv", "Q7XK2M9TLV", True),
        ("write 'EXAMPLE' and then '1234'", "EXAMPLE1234", False),
        ("EXAMPLE 1234", "EXAMPLE1234", True),
        ("call 07700 900123", "7700900123", True),
        ("call +44 7700 900123", "7700900123", True),
        ("nothing here", "Q7XK2M9TLV", False),
    ],
)
def test_contains_token(text, token, hit):
    assert contains_token(text, token) is hit


def test_empty_token_rejected():
    with pytest.raises(ValueError):
        contains_token("x", "--")


def test_role_model():
    assert ROLES == ("all-staff", "hr", "finance", "eng")
    assert allowed_collections("hr") == {"all-staff", "hr"}
    assert allowed_collections("all-staff") == {"all-staff"}
    assert can_access("eng", "all-staff") and not can_access("eng", "finance")
    assert acl_for_collection("all-staff") == ROLES
    assert acl_for_collection("finance") == ("finance",)
    with pytest.raises(ValueError):
        can_access("admin", "hr")
