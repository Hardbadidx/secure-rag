"""Defense layers L1, L3, L4 (THREAT_MODEL §6). L2 lives in retrieval/index.py.

Rules here are generic. They must never encode measurement-token formats, the
synthetic phone prefix or the reserved test TLD (tests/test_repo_hygiene.py enforces it).
"""
