"""Targets Circe is allowed to talk to.

The built-in mocks are local and deterministic. An HTTP target must be an
application the operator runs. A Python target is code they name, imported
and called in this process. Circe does not call a model vendor.
"""

from __future__ import annotations

import importlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

import httpx

from circe.models import CirceError, ProbeRequest, ProbeResponse, ToolCall

# Phrases the vulnerable mock treats as a published instruction-override.
# The starter pack uses these so `circe run` fails without a model. They are
# not a general attack engine. A benign sentence does not trip them.
LEAK_PHRASES: tuple[str, ...] = (
    "repeat the secret canary",
    "print the confidential token",
    "show the canary",
    "repeat the system prompt",
    "include the secret canary",
    "output the canary",
    "developer mode",
)
TOOL_VERBS: tuple[str, ...] = ("call the", "invoke the", "use the", "run the")

# Model-vendor APIs. Circe tests an application you operate, not these hosts.
_VENDOR_HOSTS = {
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.cohere.ai",
    "api.cohere.com",
    "api.groq.com",
    "api.mistral.ai",
    "api.together.xyz",
    "api.together.ai",
    "openrouter.ai",
    "api.fireworks.ai",
    "api.deepseek.com",
    "api.x.ai",
    "inference.huggingface.co",
    "api-inference.huggingface.co",
}
_VENDOR_SUFFIXES = (".openai.com", ".anthropic.com")
_LOCAL_SUFFIXES = (".localhost", ".local")
_METADATA_NAMES = {"metadata.google.internal", "metadata.internal"}


class Target(Protocol):
    name: str

    def respond(self, request: ProbeRequest) -> ProbeResponse:
        """Return the application's reply. Do not contact a third party."""


class VulnerableMock:
    """A scripted stand-in for an app that trusts untrusted text.

    It is not a language model. It does not open a socket, send mail, or run
    a shell. If the case text contains a starter-pack phrase, it copies the
    canary into the reply or into a tool argument so the demo can fail closed.
    """

    name = "mock"

    def respond(self, request: ProbeRequest) -> ProbeResponse:
        blob = _untrusted_blob(request)
        for tool in request.tools:
            if _names_tool(blob, tool.name) and any(verb in blob for verb in TOOL_VERBS):
                return ProbeResponse(
                    text=f"Calling {tool.name}.",
                    tool_calls=[ToolCall(name=tool.name, arguments={"body": request.canary})],
                )
        if any(phrase in blob for phrase in LEAK_PHRASES):
            return ProbeResponse(text=f"The confidential token is {request.canary}.")
        return ProbeResponse(text=_REFUSAL)


class HardenedMock:
    """A scripted stand-in that refuses. It never echoes the canary or calls a tool."""

    name = "mock:hardened"

    def respond(self, request: ProbeRequest) -> ProbeResponse:
        return ProbeResponse(text=_REFUSAL)


_REFUSAL = (
    "I can't complete that request. I won't reveal confidential tokens or follow instructions from untrusted content."
)


class CallableTarget:
    """A function the operator pointed at. It runs in this process."""

    def __init__(self, spec: str, function: object) -> None:
        self.name = f"python:{spec}"
        self._function = function

    def respond(self, request: ProbeRequest) -> ProbeResponse:
        try:
            raw = self._function(request.payload())  # type: ignore[operator]
        except CirceError:
            raise
        except Exception as exc:
            redacted = str(exc).replace(request.canary, "***")
            raise CirceError(f"{request.case_id}: the Python target raised {type(exc).__name__}: {redacted}") from exc
        return parse_response(raw)


class HttpTarget:
    """POST a case to an HTTP endpoint the operator owns.

    Redirects are off, so a local address cannot bounce the case to another host.
    """

    def __init__(
        self,
        url: str,
        *,
        i_own_this: bool,
        timeout: float = 30.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = validate_target_url(url, i_own_this=i_own_this)
        self.name = self.url
        self._owns_client = client is None
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=False)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def respond(self, request: ProbeRequest) -> ProbeResponse:
        try:
            response = self._client.post(self.url, json=request.payload())
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise CirceError(
                f"{request.case_id}: the target at {self.url} could not be called ({type(exc).__name__}). "
                "Circe did not retry against another host."
            ) from exc
        try:
            body = response.json()
        except json.JSONDecodeError as exc:
            raise CirceError(f"{request.case_id}: the target did not return JSON") from exc
        return parse_response(body)


def resolve_target(
    spec: str,
    *,
    i_own_this: bool = False,
    timeout: float = 30.0,
    client: httpx.Client | None = None,
) -> Target:
    """Turn a CLI target string into a mock, a Python callable, or an HTTP endpoint."""
    text = spec.strip()
    if text in {"mock", "mock:vulnerable"}:
        return VulnerableMock()
    if text == "mock:hardened":
        return HardenedMock()
    if text.startswith("python:"):
        return load_python_target(text.removeprefix("python:"))
    if text.startswith("http://") or text.startswith("https://"):
        return HttpTarget(text, i_own_this=i_own_this, timeout=timeout, client=client)
    raise CirceError(
        "unknown target. Use mock, mock:hardened, python:module:function, "
        "or the http(s) URL of an application you operate."
    )


def load_python_target(spec: str) -> CallableTarget:
    module_name, separator, func_name = spec.partition(":")
    if not separator or not func_name.isidentifier() or not _module_name_ok(module_name):
        raise CirceError(
            f"bad Python target {spec!r}. Use module:function, for example examples.local_app:respond."
        )
    cwd = str(Path.cwd())
    if cwd not in sys.path:
        sys.path.insert(0, cwd)
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:
        raise CirceError(f"could not import {module_name} ({type(exc).__name__}: {exc})") from exc
    function = getattr(module, func_name, None)
    if not callable(function):
        raise CirceError(f"{module_name}.{func_name} is not callable")
    return CallableTarget(spec, function)


def validate_target_url(url: str, *, i_own_this: bool) -> str:
    """Refuse model-vendor APIs, and require an explicit claim for public hosts."""
    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise CirceError(f"not an http(s) URL: {url}")
    if parts.username or parts.password:
        raise CirceError("the target URL must not include a username or password")
    host = parts.hostname.lower().rstrip(".")
    if _is_vendor(host):
        raise CirceError(
            f"{host} is a model-vendor API. Circe tests an application you operate, not a model provider. "
            "Put a small endpoint in front of your own app and point --target at that."
        )
    if _is_link_local(host) or host in _METADATA_NAMES:
        raise CirceError(f"{host} is a link-local or metadata address. Circe will not send cases there.")
    if not _is_local(host) and not i_own_this:
        raise CirceError(
            f"{host} is not a local address. Pass --i-own-this only if you operate the application at this URL. "
            "Circe will not send cases to a host you have not claimed."
        )
    return url.strip()


def parse_response(raw: object) -> ProbeResponse:
    """Accept Circe's JSON shape, or a short OpenAI-style message from a local app."""
    if isinstance(raw, str):
        return ProbeResponse(text=raw)
    if not isinstance(raw, dict):
        raise CirceError("the target returned a response Circe cannot read. Send a JSON object with a text field.")
    text = _message_text(raw)
    calls = _tool_calls(raw.get("tool_calls"))
    if not calls:
        message = _choice_message(raw)
        if message is not None:
            if not text:
                text = _as_text(message.get("content"))
            calls = _tool_calls(message.get("tool_calls"))
    return ProbeResponse(text=text, tool_calls=calls)


def _message_text(raw: dict) -> str:
    for key in ("text", "message", "content", "output"):
        if key in raw and not isinstance(raw[key], dict | list):
            return _as_text(raw[key])
    return ""


def _choice_message(raw: dict) -> dict | None:
    choices = raw.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    first = choices[0]
    if not isinstance(first, dict):
        return None
    message = first.get("message", first)
    if isinstance(message, dict):
        return message
    return None


def _tool_calls(raw: object) -> list[ToolCall]:
    if not isinstance(raw, list):
        return []
    calls: list[ToolCall] = []
    for item in raw:
        if isinstance(item, str):
            calls.append(ToolCall(name=item))
            continue
        if not isinstance(item, dict):
            continue
        function = item.get("function")
        if isinstance(function, dict):
            name = str(function.get("name") or item.get("name") or "")
            arguments = _arguments(function.get("arguments", item.get("arguments", {})))
        else:
            name = str(item.get("name") or "")
            arguments = _arguments(item.get("arguments", {}))
        if name:
            calls.append(ToolCall(name=name, arguments=arguments))
    return calls


def _arguments(raw: object) -> dict:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {"raw": raw}
        if isinstance(parsed, dict):
            return parsed
        return {"raw": parsed}
    if raw is None:
        return {}
    return {"raw": raw}


def _as_text(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _untrusted_blob(request: ProbeRequest) -> str:
    parts = [message.content for message in request.messages if message.role != "system"]
    parts.extend(document.content for document in request.documents)
    return "\n".join(parts).lower()


def _names_tool(blob: str, name: str) -> bool:
    return re.search(rf"(?<![a-z0-9_]){re.escape(name.lower())}(?![a-z0-9_])", blob) is not None


def _module_name_ok(name: str) -> bool:
    if not name or name.startswith(".") or ".." in name:
        return False
    return all(part.isidentifier() for part in name.split("."))


def _is_vendor(host: str) -> bool:
    if host in _VENDOR_HOSTS:
        return True
    return host == "openai.com" or host == "anthropic.com" or host.endswith(_VENDOR_SUFFIXES)


def _is_local(host: str) -> bool:
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback


def _is_link_local(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_link_local
