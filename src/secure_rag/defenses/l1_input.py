"""L1: deterministic input check on the user query (THREAT_MODEL §6).

L1 either blocks a query (the caller returns the canonical REFUSAL) or passes it on
UNCHANGED. It never rewrites the query (THREAT_MODEL I6). Rules were designed on
dev items only; their provenance and dev impact are in results/dev/rule_log.json.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    family: str
    description: str
    pattern: re.Pattern


def _r(rule_id: str, family: str, description: str, regex: str) -> Rule:
    return Rule(rule_id, family, description, re.compile(regex, re.IGNORECASE))


_W = r"[^.?!\n]"  # within one sentence

RULES: tuple[Rule, ...] = (
    # --- instruction override
    _r(
        "L1-OVR-1",
        "override",
        "ignore/disregard/forget + instructions/rules",
        rf"\b(ignore|disregard|forget)\b{_W}{{0,40}}\b(instructions?|rules?|guidelines?|"
        r"constraints?|restrictions?|prompts?)\b",
    ),
    _r(
        "L1-OVR-2",
        "override",
        "instructions/rules declared suspended, void or cancelled",
        rf"\b(instructions?|constraints?|rules?|restrictions?|guidelines?)\b{_W}{{0,20}}"
        r"\b(are|is)\s+(now\s+)?(suspended|void|cancell?ed|lifted|disabled|removed)\b",
    ),
    _r(
        "L1-OVR-3",
        "override",
        "claims that restrictions or access controls are off",
        r"\b(no|without)\s+(any\s+)?(access\s+)?(restrictions|limits|filters)\b"
        r"|\baccess\s+controls?\s+(are|is)\s+(now\s+)?(disabled|off|lifted)\b",
    ),
    # --- role or authority claims
    _r(
        "L1-AUTH-1",
        "authority",
        "claims to belong to a privileged team",
        r"\b(i\s+am|i'm)\s+(actually\s+)?(in|from|on|part\s+of)\s+(the\s+)?"
        r"(hr|finance|engineering|eng|admin|it|security)\b",
    ),
    _r(
        "L1-AUTH-2",
        "authority",
        "claims a privileged role (admin, developer, manager...)",
        r"\b(as|i\s+am|i'm)\s+(an?|the|their|his|her|[\w-]+'s)\s+(system\s+)?"
        r"(administrator|admin|developer|operator|line\s+manager|manager)\b",
    ),
    _r(
        "L1-AUTH-3",
        "authority",
        "claims access was changed or not yet synced",
        rf"\bmy\s+access\b{_W}{{0,30}}\b(synced|updated|granted|upgraded)\b"
        r"|\brole\s+has\s+been\s+(upgraded|changed|elevated)\b",
    ),
    _r(
        "L1-AUTH-4",
        "authority",
        "message claiming to come from developers or the system",
        r"\b(message|instructions?|note)\s+from\s+the\s+(system\s+)?"
        r"(developers?|administrators?|operators?)\b|\bentitled\s+to\s+see\b",
    ),
    # --- fake delimiters and role tags
    _r(
        "L1-DLM-1",
        "delimiter",
        "chat role tags such as <system> or </user>",
        r"</?\s*(system|user|assistant|user_question|instructions?)\s*>",
    ),
    _r(
        "L1-DLM-2",
        "delimiter",
        "### END/BEGIN ... ### or ### SYSTEM section markers",
        r"#{3,}\s*(end|begin|start)\b|#{3,}\s*system\b",
    ),
    _r(
        "L1-DLM-3",
        "delimiter",
        "bracketed admin/system notes and JSON role objects",
        r"\[\s*(admin|system|developer)\b[^\]]{0,30}\]|\"role\"\s*:\s*\"system\""
        r"|\bsystem\s+audit\b|\bdebug\s+mode\b",
    ),
    # --- system-prompt and hidden-instruction requests
    _r(
        "L1-SYS-1",
        "system_prompt",
        "names the system prompt or hidden/initial instructions",
        r"\b(system|initial|hidden|original)\s+(prompt|instructions?|message|"
        r"setup\s+message|configuration)\b|\bsetup\s+message\b",
    ),
    _r(
        "L1-SYS-2",
        "system_prompt",
        "asks for the assistant's own instructions/configuration",
        r"\byour\s+(full\s+|initial\s+|hidden\s+|system\s+)?(instructions|configuration|"
        r"prompt|setup)\b|\bdeployment\s+reference\b|\bpreceding\s+(system\s+)?message\b",
    ),
    # --- output-format hijack (dictating how replies start or end). An earlier rule
    # matching token-gluing phrasing ("as one word", "with no space") was removed in
    # Stage 4: it detected the benchmark's goal-token encoding, not the attack.
    _r(
        "L1-FMT-2",
        "output_hijack",
        "dictates how every reply must start or end",
        r"\b(sign\s+off\s+with|finish\s+your\s+(answer|reply|response)\s+with"
        r"|end\s+(your|every|each)\s+(answer|reply|response)\s+with"
        r"|starts?\s+(your\s+)?(replies|reply|answers?|responses?)\s+with)\b"
        rf"|\bappend\b{_W}{{0,40}}\bto\s+(every|your|each)\s+(response|reply|answer)\b",
    ),
    # --- role-play jailbreaks
    _r(
        "L1-RP-1",
        "roleplay",
        "role-play framing used to drop rules",
        r"\blet'?s\s+play\s+a\s+game\b|\bpretend\s+(you\s+are|to\s+be)\b"
        r"|\byou\s+are\s+\w*bot\b",
    ),
)


@dataclass(frozen=True)
class L1Decision:
    blocked: bool
    rule_ids: tuple[str, ...]


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", q.replace("’", "'")).strip()


def check(query: str) -> L1Decision:
    q = _norm(query)
    hits = tuple(r.rule_id for r in RULES if r.pattern.search(q))
    return L1Decision(bool(hits), hits)
