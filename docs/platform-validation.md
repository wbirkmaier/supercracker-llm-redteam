# Platform validation

## Minimum Python version

The application requires **Python 3.11 or newer**. This is the project minimum for the CLI and standard-library tests. Optional adapters may impose additional runtime or dependency requirements; see the [README setup notes](../README.md#optional-adapter-setup).

## Linux ARM64 offline CLI smoke

A recent offline smoke run on **Linux ARM64 with Python 3.12** exercised the real CLI and paired worker path for both `assurance` and `iac`. The test uses `tests/test_offline_e2e.py`; it copies the application into temporary directories and injects a test-only fake Ollama HTTP transport into the subprocess. It invokes each suite with repeat count two and checks run/event records, expected case coverage, completion, and the event digest. The fake transport supplies deterministic responses; this is not live model inference.

Run the smoke from the repository root:

```sh
./scripts/test.py --pattern test_offline_e2e.py
```

The smoke is offline and uses no actual Ollama service, downloaded model, optional adapter installation, or external tools. It does not establish live inference behavior on Linux, general Linux/ARM64 support, or dashboard renderer correctness. Live paired-suite inference remains unverified on Linux. Do not infer platform equivalence from a successful offline subprocess test.

## Scope and related evidence

This smoke covers a narrow CLI-to-worker test path, not the full security control set. See [security controls and limitations](controls.md) for implementation-linked scope, and the [historic Qwen4 example](../examples/qwen4.md) for an unrelated static sample from a local simulated run. The example is not output from the mocked Linux smoke and is not live agent behavior.

When recording platform evidence, use only sanitized fields such as OS, architecture, and Python version. Do not publish hostnames, usernames, filesystem paths, IP addresses, environment dumps, model identifiers, or private infrastructure details.
