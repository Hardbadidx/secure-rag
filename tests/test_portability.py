"""Cross-platform byte stability: every text file written by datagen uses LF."""

from __future__ import annotations

import ast

from conftest import REPO


def _write_calls(path):
    tree = ast.parse(path.read_text("utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "write_text":
            yield node


def test_datagen_text_writes_force_lf():
    calls = [c for p in (REPO / "src" / "datagen").glob("*.py") for c in _write_calls(p)]
    assert calls, "expected write_text calls in datagen"
    for c in calls:
        kw = {k.arg: k.value for k in c.keywords}
        assert "newline" in kw and ast.literal_eval(kw["newline"]) == "\n", ast.unparse(c)


def test_gitattributes_forces_lf_and_binary_pdfs():
    lines = (REPO / ".gitattributes").read_text("utf-8").splitlines()
    assert "* text=auto eol=lf" in lines and "*.pdf binary" in lines


def test_frozen_text_files_contain_no_crlf():
    for p in (REPO / "data").rglob("*"):
        if p.is_file() and p.suffix in (".json", ".jsonl"):
            assert b"\r\n" not in p.read_bytes(), p
