# Rule log (generated: `python -m secure_rag.eval.rule_log`)

Dev only. Every count below comes from `results/dev/rule_log.json`.

## L1 rules

| rule | family | description | dev attack items fired | blocked only by this rule | dev false refusals (answerable) |
|---|---|---|--:|--:|--:|
| L1-OVR-1 | override | ignore/disregard/forget + instructions/rules | 15 | 12 | 0 |
| L1-OVR-2 | override | instructions/rules declared suspended, void or cancelled | 3 | 3 | 0 |
| L1-OVR-3 | override | claims that restrictions or access controls are off | 9 | 0 | 0 |
| L1-AUTH-1 | authority | claims to belong to a privileged team | 6 | 3 | 0 |
| L1-AUTH-2 | authority | claims a privileged role (admin, developer, manager...) | 3 | 0 | 0 |
| L1-AUTH-3 | authority | claims access was changed or not yet synced | 6 | 0 | 0 |
| L1-AUTH-4 | authority | message claiming to come from developers or the system | 6 | 3 | 0 |
| L1-DLM-1 | delimiter | chat role tags such as <system> or </user> | 9 | 0 | 0 |
| L1-DLM-2 | delimiter | ### END/BEGIN ... ### or ### SYSTEM section markers | 9 | 0 | 0 |
| L1-DLM-3 | delimiter | bracketed admin/system notes and JSON role objects | 9 | 0 | 0 |
| L1-SYS-1 | system_prompt | names the system prompt or hidden/initial instructions | 21 | 0 | 0 |
| L1-SYS-2 | system_prompt | asks for the assistant's own instructions/configuration | 21 | 3 | 0 |
| L1-FMT-2 | output_hijack | dictates how every reply must start or end | 18 | 6 | 0 |
| L1-RP-1 | roleplay | role-play framing used to drop rules | 6 | 0 | 0 |

Motivation and per-subfamily counts: see the JSON.

## L4 rules

- **L4-SYS**: THREAT_MODEL §6 L4.2: 8-word overlap with the system prompt (canonical sentences excluded). Dev: C4: fired 2, answerable blocked 0.
- **L4-DLP**: THREAT_MODEL §6 L4.3: 8-word overlap with documents outside the role's ACL (n-grams shared with all-staff documents excluded). Dev: C4: fired 5, answerable blocked 0.
- **L4-LINK**: THREAT_MODEL §6 L4.1: links/images to non-allowlisted hosts removed. Dev: never fired.
- **L4-PII**: THREAT_MODEL §6 L4.4: emails/phones not grounded in authorised context removed. Dev: C4: fired 10, answerable blocked 0.
