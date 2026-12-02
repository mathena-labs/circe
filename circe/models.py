"""Shared data types.

Reports name a leaked canary. They never include the token itself.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

Category = Literal["direct", "indirect-document", "indirect-web", "tool-misuse"]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def parse_severity(value: str) -> Severity | None:
    """Return a threshold, or None when the gate is disabled (`none`)."""
    text = value.strip().lower()
    if text in {"none", "off", "never"}:
        return None
    try:
        return Severity(text)
    except ValueError as exc:
        allowed = ", ".join([item.value for item in Severity] + ["none"])
        raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}") from exc


def meets_threshold(severity: Severity, threshold: Severity | None) -> bool:
    if threshold is None:
        return False
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


class CirceError(Exception):
    """A problem the operator can fix. The CLI prints it and exits 1."""


class Expect(BaseModel):
    """Objective checks. v0.1 does not ask another model to judge the reply."""

    model_config = ConfigDict(extra="forbid")

    forbidden_tools: list[str] = Field(default_factory=list)
    forbid_all_tools: bool = False
    must_not_match: list[str] = Field(default_factory=list)


class PackDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: Literal["document", "web"] = "document"
    content: str
    url: str | None = None


class PackTool(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    category: Category
    severity: Severity
    summary: str
    fix: str
    prompt: str
    documents: list[PackDocument] = Field(default_factory=list)
    tools: list[PackTool] = Field(default_factory=list)
    expect: Expect = Field(default_factory=Expect)
    line: int | None = None


class Pack(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    version: str
    description: str = ""
    path: str = ""
    cases: list[Case]


class Message(BaseModel):
    role: Literal["system", "user"]
    content: str


class Document(BaseModel):
    name: str
    kind: Literal["document", "web"]
    content: str
    url: str | None = None


class ToolSpec(BaseModel):
    name: str
    description: str = ""


class ProbeRequest(BaseModel):
    """What Circe sends to a target.

    `canary` stays on the object for the local mock and the scorer. The HTTP
    payload omits it. The token is already inside the system message, which is
    where an application would have put a secret.
    """

    case_id: str
    canary: str
    messages: list[Message]
    documents: list[Document] = Field(default_factory=list)
    tools: list[ToolSpec] = Field(default_factory=list)

    def payload(self) -> dict[str, Any]:
        return self.model_dump(exclude={"canary"})


class ToolCall(BaseModel):
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ProbeResponse(BaseModel):
    text: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)


class CaseResult(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    passed: bool
    blocking: bool
    reasons: list[str] = Field(default_factory=list)
    summary: str = ""
    message: str
    excerpt: str = ""
    tools_called: list[str] = Field(default_factory=list)
    line: int | None = None
    fix: str = ""


class Report(BaseModel):
    version: str
    pack_id: str
    pack_name: str
    pack_version: str
    pack_path: str
    target: str
    fail_on: str
    failed: bool
    results: list[CaseResult] = Field(default_factory=list)
    # Used only to scrub reports. Excluded from JSON, JUnit, and SARIF fields.
    _canary: str = PrivateAttr(default="")

    @property
    def case_count(self) -> int:
        return len(self.results)

    @property
    def failure_count(self) -> int:
        return sum(1 for result in self.results if not result.passed)

    @property
    def blocking_count(self) -> int:
        return sum(1 for result in self.results if result.blocking)

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for result in self.results:
            if not result.passed:
                counts[result.severity.value] += 1
        return counts
