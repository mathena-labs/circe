"""Run a pack against one target. One canary for the whole run."""

from __future__ import annotations

from circe import __version__
from circe.canary import generate_canary
from circe.models import CirceError, Pack, Report, Severity, parse_severity
from circe.pack import build_request
from circe.score import score_case
from circe.targets import Target


def run_pack(
    pack: Pack,
    target: Target,
    *,
    fail_on: str = "high",
    canary: str | None = None,
) -> Report:
    """Send every case to `target` and score the replies.

    The canary is generated here unless the caller passes one (tests do).
    It is planted into each request and then dropped. It is not a report field.
    """
    if not pack.cases:
        raise CirceError("the pack has no cases")
    threshold = parse_severity(fail_on)
    token = canary or generate_canary()
    results = []
    for case in pack.cases:
        request = build_request(case, token)
        response = target.respond(request)
        results.append(score_case(case, response, canary=token, threshold=threshold))
    failed = any(result.blocking for result in results)
    report = Report(
        version=__version__,
        pack_id=pack.id,
        pack_name=pack.name,
        pack_version=pack.version,
        pack_path=pack.path,
        target=getattr(target, "name", "target"),
        fail_on=fail_on.strip().lower(),
        failed=failed,
        results=results,
    )
    report._canary = token
    return report


def threshold_of(fail_on: str) -> Severity | None:
    return parse_severity(fail_on)
