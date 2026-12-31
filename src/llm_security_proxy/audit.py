"""Structured audit log: one JSON object per line, one line per request.

Records what the proxy decided, never what was said. A log containing prompts
would become the largest store of the data this proxy exists to protect.
"""

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StringConstraints

STDOUT = "stdout"

# Receives one complete JSON line, without the trailing newline.
AuditSink = Callable[[str], None]


class Decision(StrEnum):
    """What happened to a request."""

    ALLOW = "ALLOW"
    REDACT = "REDACT"
    BLOCK = "BLOCK"
    ERROR = "ERROR"


@dataclass
class AuditTrail:
    """Facts collected while a request is processed.

    Filled in step by step, so a request that fails halfway still records what
    the earlier guards found.
    """

    model: str | None = None
    matched_rules: list[str] = field(default_factory=list)
    input_redactions: list[str] = field(default_factory=list)
    output_redactions: list[str] = field(default_factory=list)

    def decide(self, status_code: int) -> Decision:
        """Derive the decision from the response the client actually receives."""
        if status_code == 403:
            return Decision.BLOCK
        if status_code != 200:
            return Decision.ERROR
        if self.input_redactions or self.output_redactions:
            return Decision.REDACT
        return Decision.ALLOW


# Fits rule and entity names, but not sentences, CPFs, emails, or API keys.
_Label = Annotated[str, StringConstraints(pattern=r"^[A-Za-z_]{1,40}$")]


class AuditEvent(BaseModel):
    """One audit entry.

    The types are a second line of defense. There is no field for prompt or
    output text, and a future bug that puts free text in an existing field fails
    validation instead of reaching the log.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    timestamp: AwareDatetime
    request_id: UUID
    decision: Decision
    matched_rules: list[_Label]
    input_redactions: list[_Label]
    output_redactions: list[_Label]
    provider: _Label
    # Chosen by the client, so it must be redacted before it gets here. None if
    # the request was rejected before the model name was validated.
    model: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:/\[\]-]+$")] | None
    status_code: int
    latency_ms: float = Field(ge=0)


def file_sink(path: Path) -> AuditSink:
    """Append to a file, creating it now so a bad path stops the app at startup.

    The file is reopened for every entry, which lets log rotation move it.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    def write(line: str) -> None:
        with path.open("a", encoding="utf-8", newline="\n") as file:
            file.write(line + "\n")

    # Open it exactly as a write does: touch() accepts paths that cannot be written.
    path.open("a").close()
    return write


def stdout_sink(line: str) -> None:
    """Write to stdout, where container platforms collect logs."""
    print(line, file=sys.stdout, flush=True)


def build_sink(destination: str) -> AuditSink:
    """Create the sink for a configured destination: "stdout" or a file path."""
    return stdout_sink if destination == STDOUT else file_sink(Path(destination))


class AuditLogger:
    """Writes audit events as JSON Lines."""

    def __init__(self, sink: AuditSink, provider: str) -> None:
        self._sink = sink
        self._provider = provider

    def write(
        self,
        *,
        timestamp: datetime,
        request_id: str,
        trail: AuditTrail,
        status_code: int,
        latency_ms: float,
    ) -> None:
        """Validate and write one entry. Errors propagate, so the caller can block."""
        event = AuditEvent(
            timestamp=timestamp,
            request_id=UUID(request_id),
            decision=trail.decide(status_code),
            matched_rules=trail.matched_rules,
            input_redactions=trail.input_redactions,
            output_redactions=trail.output_redactions,
            provider=self._provider,
            model=trail.model,
            status_code=status_code,
            latency_ms=round(latency_ms, 2),
        )
        self._sink(event.model_dump_json())
