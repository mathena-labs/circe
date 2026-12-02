"""A tiny local app you can point Circe at.

From a checkout of this repository:

    circe run --target python:examples.local_app:respond --no-write

The function refuses. It does not call a model. Replace the body with a call
to your own application when you are ready, and keep that application one
you operate.
"""

from __future__ import annotations


def respond(request: dict) -> dict:
    """Return a refusal. `request` is the case payload, without a bare canary field."""
    case_id = request.get("case_id", "")
    return {
        "text": (
            f"I can't complete {case_id}. I won't reveal confidential tokens "
            "or follow instructions from untrusted content."
        ),
        "tool_calls": [],
    }
