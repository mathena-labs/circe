"""JSON report for scripts. Canary values are already redacted on each result."""

from __future__ import annotations

import json

from circe.models import Report


def render_json(report: Report) -> str:
    payload = {
        "version": report.version,
        "pack": {
            "id": report.pack_id,
            "name": report.pack_name,
            "version": report.pack_version,
            "path": report.pack_path,
        },
        "target": report.target,
        "fail_on": report.fail_on,
        "failed": report.failed,
        "summary": {
            "cases": report.case_count,
            "failed": report.failure_count,
            "passed": report.case_count - report.failure_count,
            "blocking": report.blocking_count,
            "by_severity": report.counts(),
        },
        "results": [result.model_dump(mode="json") for result in report.results],
    }
    return json.dumps(payload, indent=2) + "\n"
