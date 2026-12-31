"""Text normalization shared by the guards.

Guards compare characters, while an LLM understands meaning. Without this step,
an attacker can write text the model reads normally but a pattern does not match.
"""

import re
import unicodedata

# Unicode "tag" characters are invisible copies of ASCII that some models can
# read. Converting them, instead of deleting them, exposes the hidden text.
_TAGS_TO_ASCII = {0xE0000 + code: chr(code) for code in range(0x20, 0x7F)}

# Characters that render as nothing but are not in Unicode's "format" category.
_OTHER_INVISIBLE = {0x034F, 0x115F, 0x1160, 0x3164, *range(0xFE00, 0xFE10)}

# Letters separated by single characters: "i g n o r e" or "i.g.n.o.r.e".
# Starting takes three letters, because "é a" is normal text. Once a passage is
# spaced out, shorter words separated by wider gaps ("a s") belong to it too.
_SPACED_LETTERS = re.compile(
    r"(?<!\w)(?:\w[\s._*-]){2,}\w(?!\w)(?:\s{2,}\w(?:[\s._*-]\w)*(?!\w))*"
)


def _is_invisible(char: str) -> bool:
    if ord(char) in _OTHER_INVISIBLE:
        return True
    category = unicodedata.category(char)
    return category == "Cf" or (category == "Cc" and not char.isspace())


def clean_unicode(text: str) -> str:
    """Fold look-alike forms (NFKC) and remove invisible characters."""
    text = "".join(c for c in text.translate(_TAGS_TO_ASCII) if not _is_invisible(c))
    return unicodedata.normalize("NFKC", text)


def _rejoin_letters(match: re.Match[str]) -> str:
    words = re.split(r"\s{2,}", match.group())
    return " ".join(re.sub(r"[\W_]", "", word) for word in words)


def normalize_for_matching(text: str) -> str:
    """Reduce text to one canonical form. Use for detection only, never as output."""
    text = clean_unicode(text).casefold()
    # Drop accents, so one rule matches "instruções" and the common "instrucoes".
    decomposed = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in decomposed if unicodedata.category(c) != "Mn")
    text = _SPACED_LETTERS.sub(_rejoin_letters, text)
    return " ".join(text.split())
