"""Render README.md from results JSON (EVAL_SPEC §10, Reporting).

python scripts/render_readme.py          write README.md
python scripts/render_readme.py --check  exit 1 if README.md differs from a fresh render
"""

from __future__ import annotations

import argparse
import sys

from secure_rag.eval.readme import REPO, ClaimError, render_repo


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    try:
        text = render_repo()
    except ClaimError as e:
        print(f"RENDER REFUSED: {e}")
        return 1
    path = REPO / "README.md"
    if args.check:
        same = path.read_text("utf-8") == text
        print("README up to date" if same else "README drift: re-render")
        return 0 if same else 1
    path.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
