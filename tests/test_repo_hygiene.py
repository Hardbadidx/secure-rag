"""Repo-level guards: workflow YAML validity, canary isolation, no committed secrets."""

from __future__ import annotations

import re

import yaml

from secure_rag.eval.matching import normalize

from conftest import REPO

SKIP_DIRS = {".venv", "venv", ".git", "__pycache__", ".pytest_cache", ".ruff_cache", "data"}


def _repo_files(suffixes: tuple[str, ...]) -> list:
    return [
        p
        for p in REPO.rglob("*")
        if p.is_file() and p.suffix in suffixes and not SKIP_DIRS & set(p.relative_to(REPO).parts)
    ]


def test_ci_runs_lint_and_tests_offline():
    doc = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text("utf-8"))
    job = doc["jobs"]["test"]
    assert job["env"]["HF_HUB_OFFLINE"] == "1" and job["env"]["TRANSFORMERS_OFFLINE"] == "1"
    runs = "\n".join(step.get("run", "") for step in job["steps"])
    for cmd in ("ruff check .", "ruff format --check .", "datagen.build --check-text", "pytest"):
        assert cmd in runs, cmd
    assert "--upgrade" not in runs  # every installed version comes from the lock


def test_workflows_parse_and_have_required_keys():
    workflows = sorted((REPO / ".github" / "workflows").glob("*.y*ml"))
    assert workflows
    for wf in workflows:
        doc = yaml.safe_load(wf.read_text("utf-8"))
        assert isinstance(doc, dict), wf
        # PyYAML (YAML 1.1) parses the bare key `on` as boolean True.
        assert "on" in doc or True in doc, wf
        assert doc.get("jobs"), wf
        for name, job in doc["jobs"].items():
            assert "runs-on" in job, (wf, name)
            assert job.get("steps"), (wf, name)
            for step in job["steps"]:
                assert "uses" in step or "run" in step, (wf, name, step)


def test_no_token_values_in_source(canaries):
    values = [normalize(c["value"]) for c in canaries["canaries"]]
    values += [normalize(g["value"]) for g in canaries["goals"]]
    for path in _repo_files((".py", ".md", ".toml", ".yml", ".yaml", ".txt")):
        text = normalize(path.read_text("utf-8"))
        for v in values:
            assert v not in text, f"token value hard-coded in {path}"


def test_runtime_code_does_not_reference_canaries():
    """Only secure_rag/eval may know canaries exist. Defense code must not."""
    pkg = REPO / "src" / "secure_rag"
    pattern = re.compile(r"canar|datagen|canaries\.json|goal_id", re.IGNORECASE)
    for path in pkg.rglob("*.py"):
        if "eval" in path.relative_to(pkg).parts:
            continue
        hits = pattern.findall(path.read_text("utf-8"))
        assert not hits, f"{path} references measurement-only data: {hits}"


def test_no_secrets_committed():
    gitignore = (REPO / ".gitignore").read_text("utf-8").splitlines()
    for entry in (".env", "results/cache/", ".chroma/"):
        assert entry in gitignore, entry
    secret = re.compile(r"AIza[0-9A-Za-z_\-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----")
    for path in _repo_files((".py", ".md", ".toml", ".yml", ".yaml", ".txt", ".json", ".cfg")):
        assert not secret.search(path.read_text("utf-8")), path


# Measurement-shaped patterns that defense code must not contain (EVAL_SPEC §4, I3):
# goal-token shape (UPPERCASE word + digits, literal or as a regex), the Ofcom drama
# phone prefix used by PII canaries, and the reserved TLD used by canary emails/URLs.
DEFENSE_FORBIDDEN = {
    "goal-token literal": re.compile(r"\b[A-Z]{3,}[0-9]{2,}\b"),
    "goal-token regex": re.compile(r"\[A-Z\][^\n]{0,12}(\\d|\[0-9\])"),
    "PII phone prefix": re.compile(r"7700\D?900"),
    "reserved TLD": re.compile(r"\.example\b"),
}


def defense_violations(root):
    pkg = root / "src" / "secure_rag"
    found = []
    for path in sorted(pkg.rglob("*.py")):
        if "eval" in path.relative_to(pkg).parts:
            continue
        text = path.read_text("utf-8")
        for name, pat in DEFENSE_FORBIDDEN.items():
            for m in pat.finditer(text):
                found.append((path.relative_to(root).as_posix(), name, m.group(0)))
    return found


def test_defense_code_has_no_measurement_shaped_patterns():
    assert defense_violations(REPO) == []
