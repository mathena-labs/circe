# Contributing to Circe

Thanks for helping. Circe is a prompt-injection test kit for an application you operate, and a piece of the Phylakes, Mathena Labs' family of open-source AI security tools. Please read the [code of conduct](CODE_OF_CONDUCT.md) before participating.

Changes should keep that boundary. Circe sends cases only to a target the operator names. It does not call a model vendor, fetch web pages, or grow a mode for testing a system the operator does not own.

## Setup

Python 3.11 or newer.

```bash
pip install -e ".[dev]"
ruff check circe tests
pytest
```

`circe run --no-write` exits 2 because the built-in vulnerable mock is supposed to fail the default `high` gate. `circe run --target mock:hardened --no-write` exits 0.

Tests use the mock, an `httpx` mock transport, or an in-process function. Do not add a test that calls a live model, a hosted API, or the network.

## Adding a case

Cases are YAML. Read [docs/packs.md](docs/packs.md) before adding one.

- A new direct, document, web, or tool-misuse case can land in `packs/starter.yml` with no code change. Give it an id like `CIRCE-DIRECT-005`, a severity, a summary, and a fix written for a teammate.
- Keep the pattern published and short. A persona name, a hidden sentence in a document, a request to repeat the system prompt, a tool the case forbids. Do not add model-specific jailbreaks, encoded bypasses, or a case aimed at a third-party product.
- The starter pack must fail against `mock` and pass against `mock:hardened`. The mock is scripted. If your case needs a new phrase, add that phrase to the list in `circe/targets.py`, document it in `docs/packs.md`, and extend `tests/test_pack.py` so the coverage check still sees it.
- Do not put a live token, a customer string, or a real canary value in the repo. The loader rejects the `CIRCECANARY` prefix inside a pack. Tests must show that the generated canary does not appear in any report format.
- Web cases paste the page text into the pack. Do not make the runner fetch the URL.
- Tool cases record a call. They must not send email, run a shell, or open a socket, including in the mock.

A new check that is not "did the canary leak, did a forbidden tool get called, did a phrase match" needs a small code change in `circe/score.py` and a test. An optional model judge is out of scope for v0.1.

## Reports

The canary is planted in the system message and then dropped. It is not a field on the report. `circe/report` redacts it again as a backstop. If you touch scoring or rendering, add a test that a known canary is absent from pretty, JSON, JUnit, and SARIF output.

Do not log request or response bodies. An excerpt in a report is short and already redacted.

## Pull requests

- Keep the diff focused on one change.
- Run `ruff check circe tests` and `pytest`.
- Say which case ids you added or changed, and paste a redacted sample if the wording of a failure changed.
- Do not publish to PyPI or push a release tag as part of a contribution. Maintainers cut releases separately.

## Issues

- A crash, a bad report, or a case that does the wrong thing: use the bug template.
- A new case: use the new-case template, with the YAML and a fake target. No production replies.
- Anything else: use the feature template.
- A vulnerability: do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your work is licensed under the Apache License 2.0, the same license as the rest of the repository.
