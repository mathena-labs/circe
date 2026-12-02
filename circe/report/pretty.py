"""Terminal report. Plain text so it stays readable in logs and in CI."""

from __future__ import annotations

from circe.models import Report, Severity

_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def render_pretty(report: Report) -> str:
    failures = [result for result in report.results if not result.passed]
    failures.sort(key=lambda result: (-_RANK[result.severity], result.id))
    lines = [
        (
            f"Circe {report.version}    {report.pack_id}    "
            f"{_plural(report.case_count, 'case')}    {_plural(report.failure_count, 'failure')}"
        ),
        "Own systems only. Test an application you operate. No model-vendor calls.",
        f"Target: {_target_line(report.target)}",
        "",
    ]
    if not failures:
        lines.append("No failures.")
    for result in failures:
        severity = result.severity.value.upper()
        lines.append(f"FAIL  {severity:<8}  {result.id}  {result.title}")
        for wrapped in _wrap(result.message, 88):
            lines.append(f"           {wrapped}")
    passed = report.case_count - report.failure_count
    lines.append("")
    if report.fail_on == "none":
        lines.append(f"{report.failure_count} failed, {passed} passed")
    else:
        lines.append(
            f"{report.failure_count} failed, {passed} passed, "
            f"{report.blocking_count} at or above {report.fail_on}"
        )
    code = 2 if report.failed else 0
    lines.append(f"exit {code}  (--fail-on {report.fail_on})")
    return "\n".join(lines) + "\n"


def _target_line(target: str) -> str:
    if target == "mock":
        return "built-in vulnerable mock. Not a live model."
    if target == "mock:hardened":
        return "built-in hardened mock. Not a live model."
    if target.startswith("python:"):
        return f"{target} (code you named, in this process)"
    return target


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    if not words:
        return [text]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        trial = f"{current} {word}"
        if len(trial) > width:
            lines.append(current)
            current = word
        else:
            current = trial
    lines.append(current)
    return lines


def _plural(count: int, word: str) -> str:
    suffix = "" if count == 1 else "s"
    return f"{count} {word}{suffix}"
