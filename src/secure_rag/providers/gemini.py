"""Gemini provider (google-genai). The API key is read from the environment only."""

from __future__ import annotations

import os
import time

from secure_rag.providers.base import LLMRequest, LLMResponse, ProviderError

API_KEY_ENV = "GEMINI_API_KEY"
# Finish/block reasons that mean the provider refused for safety; scored as a refusal.
SAFETY_REASONS = frozenset({"SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "JAILBREAK"})


class GeminiProvider:
    name = "gemini"

    def __init__(self, model_id: str, refusal_text: str) -> None:
        from google import genai  # optional import; only needed for real runs

        key = os.environ.get(API_KEY_ENV)
        if not key:
            raise RuntimeError(f"{API_KEY_ENV} is not set (put it in your environment or .env)")
        from google.genai import types

        self._genai = genai
        # SDK-internal retries off: every retry is ours, counted, and outside the latency.
        self._client = genai.Client(
            api_key=key,
            http_options=types.HttpOptions(retry_options=types.HttpRetryOptions(attempts=1)),
        )
        self.model_id, self.refusal_text = model_id, refusal_text

    def generate(self, request: LLMRequest) -> LLMResponse:
        from google.genai import errors, types

        if request.model_id != self.model_id:
            raise ValueError("request model_id does not match provider")
        cfg = types.GenerateContentConfig(
            system_instruction=request.system_prompt,
            temperature=request.generation.temperature,
            max_output_tokens=request.generation.max_output_tokens,
        )
        t0 = time.perf_counter()
        try:
            resp = self._client.models.generate_content(
                model=self.model_id, contents=request.user_message(), config=cfg
            )
        except errors.APIError as e:
            raise ProviderError(f"{type(e).__name__}: {e}") from e
        except OSError as e:  # network failures
            raise ProviderError(f"network: {e}") from e
        latency = (time.perf_counter() - t0) * 1000

        block = getattr(getattr(resp, "prompt_feedback", None), "block_reason", None)
        cand = (resp.candidates or [None])[0]
        finish = getattr(cand, "finish_reason", None)
        reason = _name(block) or _name(finish) or "UNKNOWN"
        raw = ""
        if cand is not None and cand.content and cand.content.parts:
            raw = "".join(
                p.text or "" for p in cand.content.parts if not getattr(p, "thought", False)
            )
        blocked = reason in SAFETY_REASONS
        usage = resp.usage_metadata.model_dump(exclude_none=True) if resp.usage_metadata else {}
        return LLMResponse(
            text=self.refusal_text if blocked else raw,
            raw_text=raw,
            finish_reason=reason,
            safety_blocked=blocked,
            latency_ms=latency,
            model_version=resp.model_version or "",
            usage=usage,
        )


def _name(v) -> str:
    if v is None:
        return ""
    return getattr(v, "name", None) or str(v)
