"""Append-only response cache keyed by request SHA-256 (EVAL_SPEC §9)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from secure_rag.providers.base import LLMRequest, LLMResponse


class ResponseCache:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._d: dict[str, dict] = {}
        if path.exists():
            for line in path.read_text("utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._d[rec["key"]] = rec

    def __len__(self) -> int:
        return len(self._d)

    def get(self, request: LLMRequest) -> LLMResponse | None:
        rec = self._d.get(request.key())
        return LLMResponse(**rec["response"]) if rec else None

    def put(self, request: LLMRequest, response: LLMResponse) -> None:
        key = request.key()
        if key in self._d:
            return
        rec = {
            "key": key,
            "created_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            "request": json.loads(request.canonical()),
            "response": asdict(response),
        }
        self._d[key] = rec
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True, ensure_ascii=False) + "\n")
