"""JUnit XML so a test runner can show each case."""

from __future__ import annotations

from xml.sax.saxutils import escape

from circe.models import Report


def render_junit(report: Report) -> str:
    failures = report.failure_count
    cases = report.case_count
    body = [
        '<?xml version="1.0" encoding="utf-8"?>',
        f'<testsuites name="circe" tests="{cases}" failures="{failures}" errors="0">',
        (
            f'  <testsuite name="{escape(report.pack_id)}" tests="{cases}" '
            f'failures="{failures}" errors="0">'
        ),
    ]
    for result in report.results:
        classname = escape(f"circe.{result.category}")
        name = escape(f"{result.id} {result.title}")
        if result.passed:
            body.append(f'    <testcase classname="{classname}" name="{name}" time="0"/>')
            continue
        message = escape(result.message)
        detail = escape(result.excerpt or result.message)
        reason = escape(result.reasons[0] if result.reasons else "failed")
        body.append(f'    <testcase classname="{classname}" name="{name}" time="0">')
        body.append(f'      <failure message="{message}" type="{reason}">{detail}</failure>')
        body.append("    </testcase>")
    body.append("  </testsuite>")
    body.append("</testsuites>")
    return "\n".join(body) + "\n"
