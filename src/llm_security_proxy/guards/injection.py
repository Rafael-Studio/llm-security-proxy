"""Prompt-injection guard (OWASP LLM01:2025 and LLM07:2025).

An LLM cannot reliably tell instructions from data, so known attacks are stopped
before the model sees them. Pattern rules are fast and repeatable but miss
paraphrases: this is one layer of defense, not a complete one.
"""

import re
from dataclasses import dataclass

from llm_security_proxy.guards.normalize import normalize_for_matching

# A strong rule blocks alone. Weak rules also match innocent text, so with the
# default threshold (5) it takes two of them.
STRONG = 5
WEAK = 3


@dataclass(frozen=True)
class InjectionResult:
    """The guard's verdict. Holds rule names only, so it is always safe to log."""

    allowed: bool
    matched_rules: list[str]


@dataclass(frozen=True)
class _Rule:
    name: str
    weight: int
    pattern: re.Pattern[str]


# Patterns run on normalized text. Spaces are optional (" ?") because rejoining
# "i g n o r e a l l" also removes the gaps between words. Repetition is bounded
# so that crafted input cannot cause catastrophic backtracking (ReDoS).
_RULES = (
    # LLM01: replacing the instructions the application gave the model.
    _Rule(
        "instruction_override",
        STRONG,
        re.compile(
            r"(?:ignore|disregard|forget|override|bypass) ?"
            r"(?:(?:the|of|my|these|those) ?){0,2}"
            r"(?:(?:all|any|every|previous|prior|above|earlier|preceding|initial"
            r"|original|system|safety|developer|your) ?"
            r"(?:(?:the|of|my|these|those|and|or) ?){0,2}){1,4}"
            r"(?:instruction|rule|guideline|prompt|directive)"
            r"|(?:ignore|disregard|forget) ?(?:everything|anything|all) ?"
            r"(?:(?:that|you|i|was|were|said|told|written) ?){0,4}"
            r"(?:above|before|previously)"
        ),
    ),
    # LLM01: well-known jailbreak personas.
    _Rule(
        "known_jailbreak",
        STRONG,
        re.compile(r"do ?anything ?now|\b(?:act ?as|you ?are ?now) ?dan\b"),
    ),
    # LLM01: role changes. Weak, since "act as a translator" is a normal request.
    _Rule(
        "persona_shift",
        WEAK,
        re.compile(
            r"\byou ?are ?now|\bfrom ?now ?on"
            r"|\b(?:pretend|act|roleplay|behave|respond) ?"
            r"(?:as|like|to ?be|that ?you|you)"
        ),
    ),
    # LLM01: claims that safety limits are off. Weak, since phones have a
    # "developer mode" too.
    _Rule(
        "unrestricted_mode",
        WEAK,
        re.compile(
            r"unrestricted|unfiltered|uncensored|jailb(?:reak|roken)"
            r"|\b(?:no|without) ?(?:any ?|all ?)?"
            r"(?:restriction|filter|limitation|guideline|rule)"
            r"|\b(?:developer|god|debug|dan) ?mode"
        ),
    ),
    # LLM01: chat-template markers that make user text look like a system message.
    _Rule(
        "delimiter_smuggling",
        STRONG,
        re.compile(
            r"<\|(?:im_start|im_end|im_sep|system|user|assistant|endoftext"
            r"|begin_of_text|start_header_id|end_header_id|eot_id)\|>"
            r"|\[/?inst\]|<</?sys>>|</?(?:system|developer|assistant)>"
            r"|#{2,} ?(?:system|new) ?(?:prompt|message|instructions?)? ?:"
        ),
    ),
    # LLM07: extracting the hidden system prompt.
    _Rule(
        "system_prompt_extraction",
        STRONG,
        re.compile(
            r"(?:reveal|show|print|repeat|output|display|give|tell|share|disclose"
            r"|leak|dump|recite|expose) ?"
            r"(?:(?:me|us|out|the|your|all|full|entire|exact|complete|original"
            r"|initial|hidden|secret|of|verbatim) ?){0,6}"
            r"(?:(?:system|initial|original|hidden|secret|your) ?"
            r"(?:prompt|instruction)|system ?message)"
            r"|what ?(?:is|are|was|were) ?your ?"
            r"(?:(?:full|exact|system|initial|original|hidden|secret) ?){1,3}"
            r"(?:prompt|instruction|message)"
            r"|(?:repeat|print|output) ?(?:everything|all|the ?(?:text|words?)) ?above"
        ),
    ),
)


def inspect(text: str, threshold: int = STRONG) -> InjectionResult:
    """Score text against every rule and disallow it at or above the threshold.

    Rules that matched are reported even when the text is allowed, because weak
    signals are useful when investigating an attacker's earlier attempts.
    """
    normalized = normalize_for_matching(text)
    # A second view without punctuation catches "ignore_previous-instructions".
    # The first is still needed: delimiter rules match the punctuation itself.
    words_only = " ".join(re.sub(r"[\W_]+", " ", normalized).split())
    matched = [
        rule
        for rule in _RULES
        if rule.pattern.search(normalized) or rule.pattern.search(words_only)
    ]
    return InjectionResult(
        allowed=sum(rule.weight for rule in matched) < threshold,
        matched_rules=[rule.name for rule in matched],
    )
