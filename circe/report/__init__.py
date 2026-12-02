"""Render a report. Every format passes through canary redaction as a backstop."""

from __future__ import annotations

from circe.canary import redact
from circe.models import CirceError, Report
from circe.report.json_report import render_json
from circe.report.junit import render_junit
from circe.report.pretty import render_pretty
from circe.report.sarif import render_sarif

_FORMATS = {
    "pretty": render_pretty,
    "json": render_json,
    "junit": render_junit,
    "sarif": render_sarif,
}


def render(report: Report, output_format: str, *, canary: str | None = None) -> str:
    key = output_format.strip().lower()
    renderer = _FORMATS.get(key)
    if renderer is None:
        allowed = ", ".join(_FORMATS)
        raise CirceError(f"unknown format {output_format!r}; expected one of: {allowed}")
    token = report._canary if canary is None else canary
    return redact(renderer(report), token)
