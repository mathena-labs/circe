"""Tests use the built-in mock or an in-process hook. They never call a live model."""

from __future__ import annotations

import pytest

from circe.pack import load_pack

CANARY = "CIRCECANARY" + "ab" * 16


@pytest.fixture
def canary() -> str:
    return CANARY


@pytest.fixture
def starter():
    return load_pack()
