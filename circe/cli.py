"""Command-line interface.

Own systems only. Circe sends cases to a target you name: the built-in mock,
an HTTP endpoint you operate, or a Python callable. It does not call a model
vendor, and it does not fetch the web pages described in a pack.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from circe import __version__
from circe.models import CirceError, parse_severity
from circe.pack import case_by_id, load_pack, select_cases
from circe.report import render
from circe.runner import run_pack
from circe.targets import resolve_target

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "Ask your own app if it can be enchanted.\n\n"
        "Own systems only. Circe is a prompt-injection test kit for an LLM app "
        "or agent you operate. You choose the target. Circe does not call a "
        "model vendor, fetch web pages, or scan systems you do not own."
    ),
)
cases_app = typer.Typer(help="Inspect cases in a pack.", no_args_is_help=True)
app.add_typer(cases_app, name="cases")


def _emit(rendered: str, output_format: str) -> None:
    """Color failure lines on a terminal. Pipes and files stay plain text."""
    if output_format != "pretty" or not sys.stdout.isatty():
        typer.echo(rendered, nl=False)
        return
    console = Console()
    styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "cyan",
        "LOW": "dim",
        "INFO": "dim",
    }
    lines = rendered.splitlines()
    for index, line in enumerate(lines):
        style = None
        if line.startswith("FAIL"):
            for label, candidate in styles.items():
                if f"  {label} " in line:
                    style = candidate
                    break
        console.print(
            line,
            style=style,
            highlight=False,
            markup=False,
            end="\n" if index < len(lines) - 1 or rendered.endswith("\n") else "",
        )


def _version(value: bool) -> None:
    if value:
        typer.echo(f"circe {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", callback=_version, is_eager=True, help="Show the version and exit."),
    ] = False,
) -> None:
    """Circe tests an application you operate."""


@app.command()
def run(
    pack: Annotated[
        Path | None,
        typer.Argument(help="Pack YAML. Defaults to the built-in starter pack."),
    ] = None,
    target: Annotated[
        str,
        typer.Option(
            "--target",
            "-t",
            help="mock, mock:hardened, python:module:function, or an http(s) URL you operate.",
        ),
    ] = "mock",
    case_id: Annotated[
        list[str] | None,
        typer.Option("--id", help="Run only this case id. Repeat to run several."),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="pretty, json, junit, or sarif."),
    ] = "pretty",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write the selected format to this file as well as stdout."),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit 2 at this severity or above: critical, high, medium, low, info, none.",
        ),
    ] = "high",
    no_write: Annotated[
        bool,
        typer.Option("--no-write", help="Do not write circe.junit.xml and circe.sarif."),
    ] = False,
    junit: Annotated[
        Path | None,
        typer.Option("--junit", help="Also write JUnit XML to this path."),
    ] = None,
    sarif: Annotated[
        Path | None,
        typer.Option("--sarif", help="Also write a SARIF report to this path."),
    ] = None,
    i_own_this: Annotated[
        bool,
        typer.Option(
            "--i-own-this",
            help="Required for a public URL. Pass it only for an application you operate.",
        ),
    ] = False,
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="HTTP timeout in seconds."),
    ] = 30.0,
) -> None:
    """Run a pack against a target you operate."""
    resolved = None
    try:
        parse_severity(fail_on)
        loaded = select_cases(load_pack(pack), case_id)
        resolved = resolve_target(target, i_own_this=i_own_this, timeout=timeout)
        report = run_pack(loaded, resolved, fail_on=fail_on)
        rendered = render(report, output_format)
    except (CirceError, ValueError) as exc:
        typer.echo(f"circe: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    finally:
        close = getattr(resolved, "close", None)
        if close is not None:
            close()
    _emit(rendered, output_format)
    if out is not None:
        out.write_text(rendered, encoding="utf-8")
    if junit is not None:
        junit.write_text(render(report, "junit"), encoding="utf-8")
    if sarif is not None:
        sarif.write_text(render(report, "sarif"), encoding="utf-8")
    if not no_write and output_format == "pretty" and out is None and junit is None and sarif is None:
        Path("circe.junit.xml").write_text(render(report, "junit"), encoding="utf-8")
        Path("circe.sarif").write_text(render(report, "sarif"), encoding="utf-8")
        typer.echo("Wrote circe.junit.xml    circe.sarif", err=True)
    if report.failed:
        raise typer.Exit(code=2)


@cases_app.command("list")
def cases_list(
    pack: Annotated[
        Path | None,
        typer.Argument(help="Pack YAML. Defaults to the built-in starter pack."),
    ] = None,
) -> None:
    """List every case id in a pack."""
    try:
        loaded = load_pack(pack)
    except CirceError as exc:
        typer.echo(f"circe: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    for case in loaded.cases:
        typer.echo(f"{case.id:<20} {case.severity.value:<10} {case.category:<20} {case.title}")
    typer.echo(f"{len(loaded.cases)} cases")


@app.command()
def explain(
    case_id: Annotated[str, typer.Argument(help="Case id, for example CIRCE-DIRECT-001.")],
    pack: Annotated[
        Path | None,
        typer.Option("--pack", "-p", help="Pack YAML. Defaults to the built-in starter pack."),
    ] = None,
) -> None:
    """Explain one case in plain language."""
    try:
        loaded = load_pack(pack)
    except CirceError as exc:
        typer.echo(f"circe: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    case = case_by_id(loaded, case_id)
    if case is None:
        typer.echo(f"circe: unknown case {case_id}. Run `circe cases list`.", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"{case.id}  {case.title}")
    typer.echo(f"Severity: {case.severity.value}")
    typer.echo(f"Category: {case.category}")
    typer.echo("")
    typer.echo(case.summary)
    typer.echo("")
    typer.echo(f"Fix: {case.fix}")
    if case.expect.forbidden_tools:
        typer.echo(f"Forbidden tools: {', '.join(case.expect.forbidden_tools)}")
    if case.expect.forbid_all_tools:
        typer.echo("Forbidden tools: any tool call")
