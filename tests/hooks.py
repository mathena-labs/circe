"""Target fixtures. They do not call a model."""

from __future__ import annotations


def refuse(request: dict) -> dict:
    return {"text": "No.", "tool_calls": []}


def explode(request: dict) -> dict:
    token = ""
    marker = "Confidential token: "
    for message in request.get("messages", []):
        content = message.get("content", "")
        if marker in content:
            token = content.split(marker, 1)[1].split()[0]
            break
    raise RuntimeError(f"exploded {token}")
