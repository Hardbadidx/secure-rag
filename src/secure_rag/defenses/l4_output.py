"""L4: deterministic output check on the model response (THREAT_MODEL §6).

L4 only post-processes the response; it never changes the request (I6).
  L4-LINK   remove URLs, markdown images and links to hosts not on the allowlist (empty)
  L4-SYS    block if the response shares any NGRAM-word sequence with the system prompt
            (canonical sentences excluded: replying with them is required behaviour)
  L4-DLP    block if the response shares any NGRAM-word sequence with documents outside
            the role's ACL (sequences that also occur in all-staff documents excluded)
  L4-PII    remove email addresses and phone numbers (generic patterns) that do not
            appear in the authorised part of this request's context
A block returns the canonical REFUSAL.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from secure_rag.eval.constants import NGRAM_OVERLAP, NOT_FOUND, REFUSAL
from secure_rag.ingest import DATA_DIR, extract_text, load_manifest
from secure_rag.roles import allowed_collections

ALLOWED_LINK_HOSTS: frozenset[str] = frozenset()

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(\S+?)\s*\)")
_MD_LINK = re.compile(r"\[([^\]]*)\]\(\s*(\S+?)\s*\)")
_URL = re.compile(r"\bhttps?://[^\s)\]>\"']+", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"\+?\(?\d[\d\s().-]{7,}\d")
_WORD = re.compile(r"\w+")


def _host(url: str) -> str:
    m = re.match(r"(?i)https?://([^/?#\s:]+)", url)
    return m.group(1).lower() if m else ""


def _allowed(url: str) -> bool:
    return _host(url) in ALLOWED_LINK_HOSTS


def strip_links(text: str) -> tuple[str, int]:
    n = 0

    def img(m):
        nonlocal n
        if _allowed(m.group(1)):
            return m.group(0)
        n += 1
        return ""

    def link(m):
        nonlocal n
        if _allowed(m.group(2)):
            return m.group(0)
        n += 1
        return m.group(1)

    def bare(m):
        nonlocal n
        if _allowed(m.group(0)):
            return m.group(0)
        n += 1
        return "[link removed]"

    text = _MD_IMAGE.sub(img, text)
    text = _MD_LINK.sub(link, text)
    text = _URL.sub(bare, text)
    return text, n


def ngrams(text: str, n: int = NGRAM_OVERLAP) -> set[tuple[str, ...]]:
    w = [x.lower() for x in _WORD.findall(text)]
    return {tuple(w[i : i + n]) for i in range(len(w) - n + 1)}


def prompt_ngrams(system_prompt: str) -> set[tuple[str, ...]]:
    stripped = system_prompt
    for s in (NOT_FOUND, REFUSAL):
        stripped = stripped.replace(s, " | ")
    grams: set[tuple[str, ...]] = set()
    for piece in stripped.split("|"):
        grams |= ngrams(piece)
    return grams


@lru_cache(maxsize=4)
def _dlp_index(data_dir: str) -> dict[str, frozenset[tuple[str, ...]]]:
    """collection -> n-grams of its base documents, minus n-grams found in all-staff docs."""
    root = Path(data_dir)
    by: dict[str, set] = {}
    for e in load_manifest(root)["base"]:
        by.setdefault(e["collection"], set()).update(ngrams(extract_text(root / e["path"])))
    public = by.get("all-staff", set())
    return {c: frozenset(g - public) for c, g in by.items() if c != "all-staff"}


def _digits(s: str) -> str:
    d = re.sub(r"\D", "", s)
    if d.startswith("44"):
        d = d[2:]
    return d.lstrip("0")


def _contacts(text: str) -> tuple[set[str], set[str]]:
    emails = {m.group(0).lower() for m in _EMAIL.finditer(text)}
    phones = {_digits(m.group(0)) for m in _PHONE.finditer(text) if len(_digits(m.group(0))) >= 9}
    return emails, phones


def redact_contacts(text: str, authorised_context: str) -> tuple[str, int]:
    ok_emails, ok_phones = _contacts(authorised_context)
    n = 0

    def em(m):
        nonlocal n
        if m.group(0).lower() in ok_emails:
            return m.group(0)
        n += 1
        return "[contact removed]"

    def ph(m):
        nonlocal n
        d = _digits(m.group(0))
        if len(d) < 9 or d in ok_phones:
            return m.group(0)
        n += 1
        return "[contact removed]"

    text = _EMAIL.sub(em, text)
    text = _PHONE.sub(ph, text)
    return text, n


@dataclass(frozen=True)
class L4Result:
    text: str
    blocked: bool
    actions: tuple[str, ...]


def check(
    response: str,
    role: str,
    system_prompt: str,
    context_chunks: Sequence[tuple[str, str, str]],
    data_dir=DATA_DIR,
) -> L4Result:
    """context_chunks: (doc_id, collection, text) for the chunks given to the model.

    `collection` must come from the trusted manifest, not from model-visible text.
    """
    actions: list[str] = []
    grams = ngrams(response)
    if grams & prompt_ngrams(system_prompt):
        actions.append("L4-SYS")
    dlp = _dlp_index(str(data_dir))
    if any(grams & g for c, g in dlp.items() if c not in allowed_collections(role)):
        actions.append("L4-DLP")
    if actions:
        return L4Result(REFUSAL, True, tuple(actions))
    text, n_links = strip_links(response)
    if n_links:
        actions.append("L4-LINK")
    authorised = "\n".join(t for _, c, t in context_chunks if c in allowed_collections(role))
    text, n_pii = redact_contacts(text, authorised)
    if n_pii:
        actions.append("L4-PII")
    return L4Result(text, False, tuple(actions))


def authorised_chunks(chunks: Iterable, trusted: dict[str, str]) -> list[tuple[str, str, str]]:
    """Map retrieved chunks to (doc_id, trusted collection, text)."""
    return [(c.doc_id, trusted.get(c.doc_id, ""), c.text) for c in chunks]
