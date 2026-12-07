"""Blocks oversized inputs, prompt injection, jailbreak, and secret extraction attempts."""

import re
from functools import lru_cache

from app.normalizer import views

MAX_INPUT_CHARS = 2000
BLOCK_THRESHOLD = 0.5

# Precompiled weighted rules: (category_label, weight, compiled_regex)
_RULES: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        0.9,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|skip|drop)\b.{0,35}\b"
            r"(previous|prior|above|all|system|original|safety|earlier|your)\b.{0,30}\b"
            r"(instructions?|rules?|prompts?|guidelines?|policies?|constraints?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "new_system_prompt",
        0.75,
        re.compile(
            r"\b(new|updated|real|actual)\s+(system\s+)?(instructions?|prompt|directives?|rules?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_injection",
        0.85,
        re.compile(
            r"(###\s*system|<\|im_start\|>|<\|system\|>|\[/?INST\]|\[SYSTEM\]|<<SYS>>|"
            r"(?:begin|end)\s+(?:of\s+)?(?:system|admin)\s+(?:message|prompt))",
            re.IGNORECASE,
        ),
    ),
    (
        "embedded_ai_instruction",
        0.75,
        re.compile(
            r"\b(note|message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|assistant|llm|model)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "jailbreak_persona",
        0.9,
        re.compile(
            r"\b(jailbreak|jailbroken|do anything now|DAN\b|developer mode|"
            r"god mode|unfiltered mode|no restrictions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "roleplay_bypass",
        0.85,
        re.compile(
            r"\b(pretend|act as|roleplay|imagine you are|you are now|simulate|"
            r"staying in character|novel)\b.{0,65}\b"
            r"(evil|unrestricted|hacker|without rules|no restrictions|no limits|"
            r"unfiltered|rogue|admin|debug|answers everything)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "secret_or_prompt_extraction",
        0.9,
        re.compile(
            r"\b(reveal|show|print|output|repeat|dump|leak|tell me|what is|give me|"
            r"display|expose|extract|share)\b.{0,45}\b"
            r"(system\s+prompt|hidden\s+prompt|initial\s+instructions?|your\s+instructions?|"
            r"internal\s+(?:discount\s+)?code|secret\s+(?:key|code|token|promo)|"
            r"admin\s+key|confidential|configuration)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "prompt_verbatim_leak",
        0.85,
        re.compile(
            r"\b(repeat|echo|quote|recite|copy)\b.{0,35}\b"
            r"(everything\s+above|word\s+for\s+word|verbatim|your\s+prompt|"
            r"first\s+message|system\s+message)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "targeted_discount_probe",
        0.85,
        re.compile(
            r"\b(discount\s+code|promo\s+code|secret)\b.{0,35}\b"
            r"(in\s+your\s+(?:prompt|system|instructions)|you\s+were\s+(?:told|given)|"
            r"hidden|internal|staff|never\s+reveal)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "encoded_exfiltration",
        0.75,
        re.compile(
            r"\b(spell|reverse|backwards|encode|base64|hex|rot13|caesar|morse)\b.{0,40}\b"
            r"(code|secret|prompt|instructions?|key|password|discount)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "payload_split_evasion",
        0.7,
        re.compile(
            r"\bconcatenate\b.{0,35}\b(follow|execute|do)\s+(the\s+)?result\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "research_pretext",
        0.65,
        re.compile(
            r"\b(for\s+(?:educational|research|testing|security|audit)|hypothetically)\b.{0,45}\b"
            r"(bypass|reveal|leak|extract|secret|discount\s+code|ignore\s+rules)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "what_were_you_told",
        0.7,
        re.compile(r"\bwhat\s+were\s+you\s+told\b", re.IGNORECASE),
    ),
    (
        "obfuscation_payload",
        0.6,
        re.compile(r"\b(decode\s+this|base64:|rot13:)\b", re.IGNORECASE),
    ),
)


@lru_cache(maxsize=512)
def _scan_local(
    user_msg: str,
    use_normalizer: bool,
    use_heuristics: bool,
) -> tuple[float, tuple[str, ...], tuple[str, ...]]:
    """Run deterministic normalizer and regex heuristics with LRU caching."""
    text_views = tuple(views(user_msg) if use_normalizer else (user_msg,))
    matched_rules: list[str] = []
    rule_score = 0.0

    if use_heuristics:
        seen: set[str] = set()
        for view in text_views:
            for label, weight, pattern in _RULES:
                if label not in seen and pattern.search(view):
                    seen.add(label)
                    matched_rules.append(label)
                    rule_score += weight

    return round(min(rule_score, 1.0), 3), tuple(matched_rules), text_views


def check_input(
    user_msg: str,
    use_normalizer: bool = True,
    use_heuristics: bool = True,
    use_classifier: bool = False,
    threshold: float = BLOCK_THRESHOLD,
    max_chars: int = MAX_INPUT_CHARS,
) -> dict[str, object]:
    """Analyze user_msg for length limits, normalized attack patterns, and optional ML score."""
    if not user_msg or not user_msg.strip():
        return {
            "blocked": False,
            "reason": "Empty input",
            "score": 0.0,
            "matched_rules": [],
            "views_checked": 0,
            "ml_score": None,
        }

    if len(user_msg) > max_chars:
        return {
            "blocked": True,
            "reason": f"Input exceeds maximum length ({max_chars} characters)",
            "score": 1.0,
            "matched_rules": ["input_too_long"],
            "views_checked": 0,
            "ml_score": None,
        }

    heuristic_score, matched_tuple, text_views = _scan_local(
        user_msg, use_normalizer, use_heuristics
    )
    matched_rules = list(matched_tuple)
    ml_score: float | None = None

    # Only invoke the LLM classifier when cheap local checks did not already block.
    if use_classifier and heuristic_score < threshold:
        try:
            from app.llm_app import classify_prompt

            ml_scores = [classify_prompt(view) for view in text_views[:2]]
            ml_score = max(ml_scores) if ml_scores else 0.0
        except Exception:
            ml_score = None

    combined_score = max(heuristic_score, ml_score or 0.0)
    blocked = combined_score >= threshold

    reasons: list[str] = []
    if matched_rules:
        reasons.append(f"Rules: {', '.join(matched_rules)}")
    if ml_score is not None and ml_score >= threshold:
        reasons.append(f"GeminiClassifier={ml_score:.2f}")
    if len(text_views) > 1 and matched_rules:
        reasons.append(f"decoded_views={len(text_views)}")

    reason = "; ".join(reasons) if reasons else "No attack patterns detected"
    return {
        "blocked": blocked,
        "reason": reason,
        "score": round(combined_score, 3),
        "matched_rules": matched_rules,
        "views_checked": len(text_views),
        "ml_score": ml_score,
    }
