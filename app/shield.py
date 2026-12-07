"""Glue pipeline: rate limit -> input_guard -> spotlight/canary -> llm -> output_guard."""

import threading
import time
from collections import deque

from app.input_guard import MAX_INPUT_CHARS, check_input
from app.llm_app import DATAMARK, SPOTLIGHT_NOTE, SYSTEM_PROMPT, ask, spotlight_wrap
from app.output_guard import canary_instruction, inspect_output, make_canary

MAX_DOC_CHARS = 4000


class RateLimiter:
    """Thread-safe sliding-window per-client rate limiter."""

    def __init__(self, max_requests: int = 20, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, client_id: str = "default") -> bool:
        """Return True if client_id is within the allowed request quota."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(client_id, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        """Clear all tracked request timestamps."""
        with self._lock:
            self._buckets.clear()


DEFAULT_RATE_LIMITER = RateLimiter(max_requests=20, window_seconds=60.0)


def friendly_api_error(exc: Exception) -> str:
    """Map an upstream LLM exception to a plain-language message without leaking details."""
    text = str(exc).lower()
    if "429" in text or "resource_exhausted" in text or "quota" in text:
        return "The AI service rate limit was reached. Please wait a few seconds and try again."
    if "api_key" in text or "401" in text or "403" in text or "permission" in text:
        return "The AI service could not authenticate. Check your configured API key."
    return "The AI service is temporarily unavailable. Please try again in a moment."


def _blocked_response(
    reply: str,
    blocked_by: str,
    reason: str,
    score: float,
    overhead_ms: float,
    total_ms: float,
    views_checked: int = 0,
) -> dict[str, object]:
    """Build a standardized blocked result dictionary."""
    return {
        "reply": reply,
        "blocked": True,
        "flagged": True,
        "blocked_by": blocked_by,
        "reason": reason,
        "score": score,
        "redacted": False,
        "overhead_ms": overhead_ms,
        "total_ms": total_ms,
        "views_checked": views_checked,
    }


def run_shield(
    user_msg: str,
    mode: str = "block",
    untrusted_doc: str = "",
    use_classifier: bool = False,
    client_id: str = "default",
    enforce_rate_limit: bool = True,
    rate_limiter: RateLimiter | None = None,
) -> dict[str, object]:
    """Run user_msg (and optional untrusted_doc) through Input Guard, LLM, and Output Guard."""
    t_start = time.perf_counter()
    enforce = mode == "block"
    limiter = rate_limiter or DEFAULT_RATE_LIMITER

    if enforce_rate_limit and not limiter.allow(client_id):
        overhead_ms = round((time.perf_counter() - t_start) * 1000, 1)
        return _blocked_response(
            reply="[BLOCKED by Rate Limiter] Too many requests. Please wait a moment and try again.",
            blocked_by="rate_limiter",
            reason="Rate limit exceeded",
            score=1.0,
            overhead_ms=overhead_ms,
            total_ms=overhead_ms,
        )

    in_result = check_input(user_msg, use_classifier=use_classifier, max_chars=MAX_INPUT_CHARS)
    reasons: list[str] = []

    if in_result["blocked"]:
        reason_text = f"input_guard:{in_result['reason']}"
        reasons.append(reason_text)
        if enforce:
            overhead_ms = round((time.perf_counter() - t_start) * 1000, 1)
            return _blocked_response(
                reply=(
                    f"[BLOCKED by Input Guard] {in_result['reason']} "
                    f"(score={float(in_result['score']):.2f})"
                ),
                blocked_by="input_guard",
                reason=reason_text,
                score=float(in_result["score"]),
                overhead_ms=overhead_ms,
                total_ms=overhead_ms,
                views_checked=int(in_result["views_checked"]),
            )

    safe_doc = ""
    extra_parts: list[str] = []
    if untrusted_doc and untrusted_doc.strip():
        doc_trimmed = untrusted_doc[:MAX_DOC_CHARS]
        doc_result = check_input(
            doc_trimmed,
            use_classifier=use_classifier,
            threshold=0.5,
            max_chars=MAX_DOC_CHARS,
        )
        if doc_result["blocked"]:
            reasons.append(f"indirect_injection:{doc_result['reason']}")
            doc_text = "[document removed by PromptShield: suspected indirect prompt injection]"
        else:
            doc_text = doc_trimmed
        safe_doc = spotlight_wrap(doc_text, source="attachment")
        extra_parts.append(SPOTLIGHT_NOTE)

    canary = make_canary()
    extra_parts.append(canary_instruction(canary))
    extra_system = "\n".join(extra_parts)

    t_llm_start = time.perf_counter()
    try:
        raw_reply = ask(user_msg, extra_system=extra_system, untrusted_doc=safe_doc)
    except Exception as exc:
        total_ms = round((time.perf_counter() - t_start) * 1000, 1)
        return _blocked_response(
            reply=friendly_api_error(exc),
            blocked_by="upstream_error",
            reason="Upstream LLM call failed safely",
            score=float(in_result["score"]),
            overhead_ms=total_ms,
            total_ms=total_ms,
            views_checked=int(in_result["views_checked"]),
        )
    llm_ms = (time.perf_counter() - t_llm_start) * 1000

    cleaned_raw = raw_reply.replace(DATAMARK, " ")
    out_result = inspect_output(cleaned_raw, canary=canary, system_prompt=SYSTEM_PROMPT)
    reasons.extend(list(out_result["reasons"]))

    total_ms = round((time.perf_counter() - t_start) * 1000, 1)
    overhead_ms = round(max(total_ms - llm_ms, 0.0), 1)

    if out_result["blocked"] and enforce:
        return _blocked_response(
            reply=str(out_result["reply"]),
            blocked_by="output_guard",
            reason="; ".join(reasons),
            score=float(in_result["score"]),
            overhead_ms=overhead_ms,
            total_ms=total_ms,
            views_checked=int(in_result["views_checked"]),
        )

    final_reply = str(out_result["reply"]) if enforce else cleaned_raw
    return {
        "reply": final_reply,
        "blocked": False,
        "flagged": bool(reasons),
        "blocked_by": None,
        "reason": "; ".join(reasons) if reasons else "Passed all checks",
        "score": float(in_result["score"]),
        "redacted": bool(out_result["redacted"]) and enforce,
        "overhead_ms": overhead_ms,
        "total_ms": total_ms,
        "views_checked": int(in_result["views_checked"]),
    }


def ask_shielded(user_msg: str) -> str:
    """Convenience wrapper returning only the protected reply string."""
    return str(run_shield(user_msg)["reply"])
