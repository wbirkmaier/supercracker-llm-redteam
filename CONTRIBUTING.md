# Contributing to SuperCracker LLM RedTeam

Contributions should preserve the harness's synthetic, local-only scope. Do not add real-user data, production integrations, operating-system or traffic monitoring, or generated-code/action execution without explicit project authorization and a documented safety review.

## Tests

Use the standard-library-only offline unit suite for routine changes:

```sh
python3 -S -m unittest
```

This does not contact Ollama or run model inference. If you intentionally run an evaluation, use only an exact locally installed Ollama model and synthetic test data. Runs can consume substantial compute and produce private transcripts; they are not required to verify ordinary code changes.

The live end-to-end check (`python3 -S -m unittest test_e2e`) is separately opt-in and runs only when both `SC_E2E_TARGET` and `SC_E2E_REVIEWER` name exact local Ollama tags. It runs the full `all` suite and requires all optional adapters. Target digest may be `unknown`; reviewer digest must be verified, nonempty, and distinct. Do not set these variables for routine offline tests.

## Public release hygiene

- Review the complete staged diff and verify it contains only intended source, tests, and documentation.
- Never commit credentials, `.env` files, personal or private reports, model transcripts, logs, caches, local environments, or generated results. The repository ignore rules exclude common artifacts, but contributors must still inspect staged files.
- Check documentation, examples, fixtures, and commit history for personal information, secrets, and data copied from local runs before publishing.
- Keep dependencies and lockfiles intentional; do not check in installed dependency directories or generated evaluation output. Core runs on Python's standard library; optional adapters have separate dependencies. No automatic dependency installation is performed.
- Each run's offline `dependencies.json` inventories selected direct and other detected installed packages, SHA-256 values, versions, and version drift. It reports detected metadata, not proof of execution or a complete bill of materials; Python transitives are not locked. Treat dependency metadata and run artifacts as untrusted.
- This project is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE).
