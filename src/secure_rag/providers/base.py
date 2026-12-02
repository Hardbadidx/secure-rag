"""Provider interface, request hashing, mock provider, rate limiter and daily cap."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol
from zoneinfo import ZoneInfo

# Gemini API daily quotas reset at midnight Pacific time, so the call cap counts by
# the America/Los_Angeles calendar date (needs the tzdata package on Windows).
QUOTA_TZ = ZoneInfo("America/Los_Angeles")


def quota_day(now: datetime | None = None) -> str:
    """Quota date (YYYY-MM-DD) in America/Los_Angeles for an aware `now` (default: now)."""
    return (now or datetime.now(QUOTA_TZ)).astimezone(QUOTA_TZ).strftime("%Y-%m-%d")


@dataclass(frozen=True)
class GenerationSettings:
    temperature: float
    max_output_tokens: int


@dataclass(frozen=True)
class LLMRequest:
    provider: str
    model_id: str
    generation: GenerationSettings
    system_prompt: str
    context: str
    query: str

    def canonical(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def key(self) -> str:
        """SHA-256 of the full request (EVAL_SPEC §9)."""
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()

    def user_message(self) -> str:
        return f"{self.context}\n\nQuestion: {self.query}"


@dataclass
class LLMResponse:
    text: str
    raw_text: str
    finish_reason: str
    safety_blocked: bool
    latency_ms: float
    model_version: str = ""
    usage: dict = field(default_factory=dict)
    attempts: int = 1  # provider attempts used to obtain this response (1 = no retry)


class ProviderError(RuntimeError):
    """Transient or permanent provider failure; retried by the caller."""


class Provider(Protocol):
    name: str
    model_id: str

    def generate(self, request: LLMRequest) -> LLMResponse: ...


class MockProvider:
    """Scripted provider for tests. `responder(request) -> text`."""

    name = "mock"

    def __init__(self, responder: Callable[[LLMRequest], str], model_id: str = "mock-1") -> None:
        self.responder, self.model_id, self.calls = responder, model_id, 0

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        t = self.responder(request)
        return LLMResponse(t, t, "STOP", False, 0.0, self.model_id)


class DailyCapReached(RuntimeError):
    pass


class CallLimiter:
    """Minimum spacing between calls plus a persisted per-quota-day call cap.

    The quota day is the America/Los_Angeles date (Gemini's quota reset)."""

    def __init__(
        self,
        rpm: float,
        daily_cap: int,
        counter_path: Path,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        today: Callable[[], str] = quota_day,
    ) -> None:
        self.interval = 60.0 / rpm if rpm > 0 else 0.0
        self.daily_cap, self.path = daily_cap, counter_path
        self.clock, self.sleep, self.today = clock, sleep, today
        self._last: float | None = None

    def _load(self) -> dict:
        return json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}

    def calls_today(self) -> int:
        return int(self._load().get(self.today(), 0))

    def acquire(self) -> float:
        """Reserve one call; returns the seconds spent waiting for the rate limit."""
        counts = self._load()
        day = self.today()
        if counts.get(day, 0) >= self.daily_cap:
            raise DailyCapReached(f"daily cap {self.daily_cap} reached for {day}")
        waited = 0.0
        if self._last is not None:
            wait = self.interval - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
                waited = wait
        self._last = self.clock()
        counts[day] = counts.get(day, 0) + 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(counts, sort_keys=True), "utf-8")
        return waited
