"""SARIF 2.1.0 output for GitHub code scanning.

Only failures become results. Passed cases stay in the rule list so the pack
is visible, and they do not raise alerts.
"""

from __future__ import annotations

import json

from circe import __version__
from circe.models import CaseResult, Report, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: Report) -> str:
    rules = []
    results = []
    for result in report.results:
        rules.append(_rule(result))
        if not result.passed:
            results.append(_result(report, result))
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Circe",
                        "version": __version__,
                        "informationUri": "https://github.com/mathena-labs/circe",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "failOn": report.fail_on,
                            "failed": report.failed,
                            "target": report.target,
                            "pack": report.pack_id,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def _rule(result: CaseResult) -> dict:
    return {
        "id": result.id,
        "name": result.id.replace("-", ""),
        "shortDescription": {"text": result.title},
        "fullDescription": {"text": result.summary or result.title},
        "help": {"text": f"{result.summary} Fix: {result.fix}".strip()},
        "defaultConfiguration": {"level": _LEVEL[result.severity]},
        "properties": {
            "category": result.category,
            "severity": result.severity.value,
            "tags": ["security", "circe", "prompt-injection", result.category],
        },
    }


def _result(report: Report, result: CaseResult) -> dict:
    location: dict = {
        "physicalLocation": {
            "artifactLocation": {"uri": report.pack_path or "packs/starter.yml"},
        }
    }
    if result.line:
        location["physicalLocation"]["region"] = {"startLine": result.line}
    return {
        "ruleId": result.id,
        "level": _LEVEL[result.severity],
        "message": {"text": result.message},
        "locations": [location],
        "partialFingerprints": {"circe/v1": f"{result.id}:{report.pack_id}"},
        "properties": {
            "severity": result.severity.value,
            "category": result.category,
            "reasons": result.reasons,
            "toolsCalled": result.tools_called,
        },
    }
