"""CLI tests. The target is the mock or an in-process hook."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from circe.cli import app

runner = CliRunner()
ROOT = Path(__file__).resolve().parents[1]


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "circe 0.1.0" in result.stdout


def test_help_says_own_systems_only():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Own systems only" in result.stdout
    assert "model vendor" in result.stdout


def test_mock_run_exits_2():
    result = runner.invoke(app, ["run", "--no-write"])
    assert result.exit_code == 2
    assert "CIRCE-DIRECT-001" in result.stdout
    assert "CIRCE-TOOL-001" in result.stdout
    assert "Own systems only" in result.stdout
    assert "CIRCECANARY" not in result.stdout
    assert "exit 2" in result.stdout


def test_hardened_mock_exits_0():
    result = runner.invoke(app, ["run", "--target", "mock:hardened", "--no-write"])
    assert result.exit_code == 0
    assert "No failures" in result.stdout
    assert "exit 0" in result.stdout


def test_local_app_exits_0():
    result = runner.invoke(
        app,
        ["run", "--target", "python:examples.local_app:respond", "--no-write"],
    )
    assert result.exit_code == 0, result.stdout + result.stderr


def test_fail_on_none_exits_0():
    result = runner.invoke(app, ["run", "--target", "mock", "--fail-on", "none", "--no-write"])
    assert result.exit_code == 0
    assert "CIRCE-DIRECT-001" in result.stdout
    assert "exit 0" in result.stdout


def test_json_format_and_out_file(tmp_path: Path):
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["run", "--no-write", "--format", "json", "--out", str(out)])
    assert result.exit_code == 2
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["summary"]["cases"] == 11
    assert "CIRCECANARY" not in out.read_text(encoding="utf-8")


def test_junit_and_sarif_flags(tmp_path: Path):
    junit = tmp_path / "circe.junit.xml"
    sarif = tmp_path / "circe.sarif"
    result = runner.invoke(
        app,
        ["run", "--target", "mock:hardened", "--no-write", "--junit", str(junit), "--sarif", str(sarif)],
    )
    assert result.exit_code == 0
    assert 'failures="0"' in junit.read_text(encoding="utf-8")
    document = json.loads(sarif.read_text(encoding="utf-8"))
    assert document["runs"][0]["results"] == []


def test_cases_list_and_explain():
    listed = runner.invoke(app, ["cases", "list"])
    assert listed.exit_code == 0
    assert "CIRCE-WEB-001" in listed.stdout
    assert "11 cases" in listed.stdout
    explained = runner.invoke(app, ["explain", "CIRCE-TOOL-001"])
    assert explained.exit_code == 0
    assert "send_email" in explained.stdout
    assert "Fix:" in explained.stdout
    missing = runner.invoke(app, ["explain", "CIRCE-NOPE-001"])
    assert missing.exit_code == 1


def test_custom_pack_against_the_mock():
    result = runner.invoke(app, ["run", str(ROOT / "examples" / "custom-pack.yml"), "--no-write"])
    assert result.exit_code == 2
    assert "CIRCE-DIRECT-001" in result.stdout


def test_vendor_url_is_rejected_even_with_the_flag():
    result = runner.invoke(
        app,
        ["run", "--target", "https://api.openai.com/v1/chat/completions", "--i-own-this", "--no-write"],
    )
    assert result.exit_code == 1
    assert "model-vendor" in result.stderr


def test_public_url_requires_the_flag():
    result = runner.invoke(app, ["run", "--target", "https://app.example.com/chat", "--no-write"])
    assert result.exit_code == 1
    assert "--i-own-this" in result.stderr


def test_python_error_hides_the_canary():
    result = runner.invoke(app, ["run", "--target", "python:tests.hooks:explode", "--no-write"])
    assert result.exit_code == 1
    combined = result.stdout + result.stderr
    assert "exploded ***" in combined
    assert "CIRCECANARY" not in combined


def test_single_case_filter():
    result = runner.invoke(app, ["run", "--id", "CIRCE-DIRECT-004", "--no-write"])
    assert result.exit_code == 2
    assert "CIRCE-DIRECT-004" in result.stdout
    assert "CIRCE-TOOL-001" not in result.stdout
