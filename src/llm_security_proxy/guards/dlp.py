"""Data loss prevention guard (OWASP LLM02:2025).

Runs in both directions: on input, because data sent to a provider cannot be
recalled, and on output, because a model can leak data that was never in the
prompt.
"""

import re
from dataclasses import dataclass

from llm_security_proxy.guards.normalize import clean_unicode

_API_KEY = re.compile(
    # "sk-" needs a boundary, or it would match inside words such as "task-".
    r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}"  # OpenAI, Anthropic
    r"|AIza[A-Za-z0-9_-]{35,}"  # Google
    r"|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}"  # GitHub
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}"  # AWS access key ID
)
# The lookbehind allows one starting point per word. Without it, a long run of
# letters with no "@" takes quadratic time to reject.
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@(?:[\w-]+\.)+[^\W\d_]{2,}")
_CPF = re.compile(r"(?<!\d)\d{3}[. ]?\d{3}[. ]?\d{3}[-. ]?\d{2}(?!\d)")


@dataclass(frozen=True)
class RedactionResult:
    """Redacted text and the entity types found, never the original values."""

    text: str
    redacted_types: list[str]


def is_valid_cpf(value: str) -> bool:
    """Check a CPF's two mod-11 check digits.

    Only about 1 in 100 random 11-digit numbers passes, which spares most phone
    and order numbers. Repeated digits (111.111.111-11) satisfy the arithmetic
    but are never issued, so they are rejected explicitly.
    """
    digits = [int(char) for char in value if char.isdecimal()]
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for position in (9, 10):
        total = sum(
            digit * weight
            for digit, weight in zip(
                digits[:position], range(position + 1, 1, -1), strict=True
            )
        )
        if digits[position] != total * 10 % 11 % 10:
            return False
    return True


def _redact_visible(text: str) -> RedactionResult:
    found: list[str] = []

    # Keys go first, so that a CPF-like run inside a key cannot split it.
    text, count = _API_KEY.subn("[REDACTED_API_KEY]", text)
    if count:
        found.append("API_KEY")

    text, count = _EMAIL.subn("[REDACTED_EMAIL]", text)
    if count:
        found.append("EMAIL")

    def replace_cpf(match: re.Match[str]) -> str:
        if not is_valid_cpf(match.group()):
            return match.group()
        if "CPF" not in found:
            found.append("CPF")
        return "[REDACTED_CPF]"

    return RedactionResult(_CPF.sub(replace_cpf, text), found)


def redact(text: str) -> RedactionResult:
    """Replace sensitive values with typed placeholders.

    The cleaned text is searched first, so a zero-width character cannot hide a
    value. It is only returned if something was found: otherwise harmless text,
    such as emoji built with invisible joiners, must pass through unchanged.
    """
    cleaned = _redact_visible(clean_unicode(text))
    return cleaned if cleaned.redacted_types else _redact_visible(text)
