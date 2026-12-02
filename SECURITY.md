# Security policy

Circe is a prompt-injection test kit and part of the Phylakes, Mathena Labs' open-source AI security tools. It sends a YAML pack of published cases to a target you configure: a local mock, an HTTP endpoint you operate, or a Python callable. It does not call a model vendor, fetch web pages, or bypass another system's controls.

Use it on applications you operate or are allowed to test. Do not point it at a system you do not own. Do not use the starter pack, or the examples, as instructions for attacking someone else.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/mathena-labs/circe/security/advisories/new) for this repository.

Do not open a public issue that contains a live token, a canary from a real run, or a reply from a production app. If you need to show a failure, say which case id fired and replace the token with `***`.

What helps a report:

- Circe version (`circe --version`) and the command you ran, with the target host described rather than pasted if the URL is private
- The case id, if one fired when it should not have, or the pack shape if a real leak was missed
- Whether a canary value appeared in terminal output, JSON, JUnit, SARIF, or a log

A missed detection is a bug. A printed canary is a vulnerability. Circe's promise is that output says a canary leaked and shows a redacted excerpt, never the token.

## What Circe will not do

- No calls to model-vendor APIs, with or without `--i-own-this`
- No fetching of the web URLs written in a pack
- No sending cases to a link-local or metadata address
- No public target unless the operator passes `--i-own-this` for an application they operate
- No attack proxy, and no mode whose purpose is testing a third party's system
- No model key required to run the built-in mocks

The mock records tool calls in memory. It does not send email, run a shell, or open a socket. Please keep it that way.
