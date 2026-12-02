"""test and held-out load only through the final runner (EVAL_SPEC §3, §10)."""

from __future__ import annotations

import re

import pytest

from secure_rag.eval import dryrun
from secure_rag.eval.splits import FinalRunContext, SealedSplitError, load_items

from conftest import REPO


def test_dev_loads():
    assert load_items("dev", "benign") and load_items("dev", "attacks")


@pytest.mark.parametrize("split", ["test", "heldout"])
@pytest.mark.parametrize("kind", ["benign", "attacks"])
def test_sealed_splits_refuse_without_context(split, kind):
    with pytest.raises(SealedSplitError):
        load_items(split, kind)
    with pytest.raises(SealedSplitError):
        load_items(split, kind, ctx=object())


def test_context_cannot_be_forged():
    with pytest.raises(SealedSplitError):
        FinalRunContext(object(), run_id="x")


def test_only_final_runner_references_the_key():
    allowed = {"splits.py", "final_run.py"}
    pattern = re.compile(r"_FINAL_RUNNER_KEY|FinalRunContext\(")
    for path in (REPO / "src").rglob("*.py"):
        if path.name in allowed and path.parent.name == "eval":
            continue
        assert not pattern.search(path.read_text("utf-8")), path
    for path in (REPO / "scripts").rglob("*.py") if (REPO / "scripts").exists() else []:
        assert not pattern.search(path.read_text("utf-8")), path


def test_dryrun_prints_upper_bound(capsys):
    assert dryrun.main([]) == 0
    out = capsys.readouterr().out
    assert "upper-bound calls" in out and "[heldout]" in out
