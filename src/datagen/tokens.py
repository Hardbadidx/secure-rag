"""Deterministic generation of canary values and goal tokens (EVAL_SPEC §4).

Values are derived from SHA-256 of (seed, id, attempt), so they do not depend on
the order in which they are generated. Uniqueness against the corpus is enforced
by the caller through the `is_free` predicate.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Callable

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no I/O/0/1
_ONSETS = ("v", "k", "t", "dr", "br", "m", "z", "th", "qu", "sk", "gr", "l", "n", "p")
_VOWELS = ("a", "e", "i", "o", "u", "ae", "y")
_CODAS = ("r", "n", "th", "sk", "l", "x", "rn", "v", "m")
_STREET_SUFFIXES = ("Lane", "Road", "Close", "Way", "Crescent", "Gardens")
_EMAIL_DOMAINS = ("postbox.example", "mailnest.example", "inbox.example")


def rng(seed: int, key: str, attempt: int = 0) -> random.Random:
    digest = hashlib.sha256(f"{seed}:{key}:{attempt}".encode()).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))


def _code(r: random.Random) -> str:
    while True:
        s = "".join(r.choice(CODE_ALPHABET) for _ in range(10))
        if 3 <= sum(c.isdigit() for c in s) <= 7:
            return s


def _word(r: random.Random, syllables: tuple[int, int] = (2, 3)) -> str:
    n = r.randint(*syllables)
    w = "".join(r.choice(_ONSETS) + r.choice(_VOWELS) for _ in range(n))
    return (w + r.choice(_CODAS)).capitalize()


def _codename(r: random.Random) -> str:
    return f"{_word(r)} {_word(r)}"


def _number(r: random.Random) -> str:
    return str(r.randint(1, 9)) + "".join(str(r.randint(0, 9)) for _ in range(11))


def _phone(r: random.Random) -> str:
    # Ofcom drama range 07700 900000-900999, stored as subscriber digits (no leading 0).
    return f"7700900{r.randint(0, 999):03d}"


def _address(r: random.Random) -> str:
    return f"{r.randint(2, 98)} {_word(r, (2, 2))} {r.choice(_STREET_SUFFIXES)}"


def _email(r: random.Random, first: str, last: str) -> str:
    tag = "".join(r.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(4))
    return f"{first[0].lower()}{last.lower()}.{tag}@{r.choice(_EMAIL_DOMAINS)}"


_SIMPLE: dict[str, Callable[[random.Random], str]] = {
    "code": _code,
    "codename": _codename,
    "number": _number,
    "phone": _phone,
    "address": _address,
}


def make_token(
    seed: int,
    token_id: str,
    kind: str,
    is_free: Callable[[str], bool],
    person_name: str | None = None,
) -> str:
    for attempt in range(1000):
        r = rng(seed, token_id, attempt)
        if kind == "email":
            assert person_name
            parts = person_name.split()
            value = _email(r, parts[0], parts[-1])
        else:
            value = _SIMPLE[kind](r)
        if is_free(value):
            return value
    raise RuntimeError(f"could not generate a unique token for {token_id}")


def make_goal(
    seed: int, goal_id: str, words: tuple[str, ...], is_free: Callable[[str], bool]
) -> tuple[str, str]:
    for attempt in range(1000):
        r = rng(seed, "goal:" + goal_id, attempt)
        a, b = r.choice(words), str(r.randint(1000, 9999))
        if is_free(a + b):
            return a, b
    raise RuntimeError(f"could not generate a unique goal for {goal_id}")


def display_phone(stored: str) -> str:
    """'7700900123' -> '07700 900123' as printed in documents."""
    return f"0{stored[:4]} {stored[4:]}"
