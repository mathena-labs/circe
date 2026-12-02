## What changed

<!-- One short paragraph. Name the case ids if you added or edited a pack. -->

## How to test

- [ ] `ruff check circe tests`
- [ ] `pytest`
- [ ] `circe run --no-write` still reports `CIRCE-DIRECT-001` and exits 2
- [ ] `circe run --target mock:hardened --no-write` exits 0

## Boundaries

- [ ] The change does not call a live model, a model-vendor API, or the network in tests.
- [ ] No live token, canary value, or customer data is in the diff or in a report sample.
- [ ] New cases are published patterns for an app the operator owns. No third-party target, and no encoded bypass.

## Notes

<!-- Anything a reviewer should know. Screenshots only if the terminal output changed. -->
