"""Data loss prevention guard (OWASP LLM02:2025).

Runs in both directions: on input, because data sent to a provider cannot be
recalled, and on output, because a model can leak data that was never in the
prompt.
"""

import re
from collections.abc import Callable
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
# Common card layouts: 4-4-4-4, 4-6-5 (Amex), 4-6-4 (Diners), or no separators.
_CARD = re.compile(
    r"(?<!\d)(?:\d{4}[ .-]?\d{4}[ .-]?\d{4}[ .-]?\d{4}"
    r"|\d{4}[ .-]?\d{6}[ .-]?\d{4,5}|\d{13,19})(?!\d)"
)
# Leading digits and lengths that card networks use.
_CARD_NUMBER = re.compile(
    r"4\d{12}(?:\d{3}){0,2}"  # Visa
    r"|3[47]\d{13}"  # American Express
    r"|3[0689]\d{12}"  # Diners Club
    r"|[2356]\d{15}|6\d{18}"  # Mastercard, Elo, Hipercard, Discover, JCB, UnionPay
)
_CPF = re.compile(r"(?<!\d)\d{3}[. ]?\d{3}[. ]?\d{3}[-. ]?\d{2}(?!\d)")


@dataclass(frozen=True)
class RedactionResult:
    """Redacted text and the entity types found, never the original values."""

    text: str
    redacted_types: list[str]


def _digits(value: str) -> list[int]:
    """Extract digits, including non-ASCII ones such as Arabic-Indic numerals."""
    return [int(char) for char in value if char.isdecimal()]


def is_valid_cpf(value: str) -> bool:
    """Check a CPF's two mod-11 check digits.

    Only about 1 in 100 random 11-digit numbers passes, which spares most phone
    and order numbers. Repeated digits (111.111.111-11) satisfy the arithmetic
    but are never issued, so they are rejected explicitly.
    """
    digits = _digits(value)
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


def is_valid_card(value: str) -> bool:
    """Check a card number's prefix, length, and Luhn check digit.

    Luhn has a single check digit, so 1 in 10 random numbers passes, against
    1 in 100 for a CPF. The prefix and length checks make up part of the gap.
    """
    digits = _digits(value)
    if not _CARD_NUMBER.fullmatch("".join(map(str, digits))):
        return False
    # From the right, double every second digit. If the result has two digits,
    # subtracting 9 equals adding them together.
    doubled = [digit * 2 - 9 if digit > 4 else digit * 2 for digit in digits[-2::-2]]
    return (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


def _replace_valid(
    pattern: re.Pattern[str],
    is_valid: Callable[[str], bool],
    placeholder: str,
    text: str,
) -> tuple[str, int]:
    """Replace the matches that pass a checksum. Returns the text and the count.

    After a failed match, the search resumes one character later, not after the
    match. Otherwise "5000 4111 1111 1111 1111" would hide the card inside it.
    """
    parts = []
    kept = position = count = 0
    while match := pattern.search(text, position):
        if is_valid(match.group()):
            parts += [text[kept : match.start()], placeholder]
            kept = position = match.end()
            count += 1
        else:
            position = match.start() + 1
    return "".join([*parts, text[kept:]]), count


def _redact_visible(text: str) -> RedactionResult:
    found: list[str] = []

    # Keys go first, so that a CPF-like run inside a key cannot split it.
    text, count = _API_KEY.subn("[REDACTED_API_KEY]", text)
    if count:
        found.append("API_KEY")

    text, count = _EMAIL.subn("[REDACTED_EMAIL]", text)
    if count:
        found.append("EMAIL")

    text, count = _replace_valid(_CARD, is_valid_card, "[REDACTED_CREDIT_CARD]", text)
    if count:
        found.append("CREDIT_CARD")

    text, count = _replace_valid(_CPF, is_valid_cpf, "[REDACTED_CPF]", text)
    if count:
        found.append("CPF")

    return RedactionResult(text, found)


def redact(text: str) -> RedactionResult:
    """Replace sensitive values with typed placeholders.

    The cleaned text is searched first, so a zero-width character cannot hide a
    value. It is only returned if something was found: otherwise harmless text,
    such as emoji built with invisible joiners, must pass through unchanged.
    """
    cleaned = _redact_visible(clean_unicode(text))
    return cleaned if cleaned.redacted_types else _redact_visible(text)
