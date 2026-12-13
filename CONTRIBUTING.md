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
- Keep dependencies and lockfiles intentional; do not check in installed dependency directories or generated evaluation output. Core runs on Python's standard library; optional Garak and PyRIT adapters have separate `uv.lock` files. Use pinned uv `0.11.29` and preserve lock consistency with `uv lock --check --no-build` from each adapter directory. From the repository root, sync an optional environment without changing its lock using `UV_PROJECT_ENVIRONMENT="$PWD/.venv-garak" uv sync --project adapters/garak --locked --python 3.11` or `UV_PROJECT_ENVIRONMENT="$PWD/.venv-pyrit" uv sync --project adapters/pyrit --locked --python 3.11`. Do not silently regenerate locks. Dependabot runs weekly with a seven-day cooldown/resolution window. No automatic dependency installation is performed by the harness.
- `npm ci --ignore-scripts` installs according to `package-lock.json` while disabling lifecycle scripts. Review package scripts and lockfile changes; do not run lifecycle scripts or native rebuilds without reviewing their effects. The verified adapter resolutions are `ecoji==0.1.1` and `langdetect==1.0.9` for Garak, and `ecoji==0.1.1` for PyRIT. Both adapters build ecoji from source; Garak also builds langdetect from source. These build choices are distinct from the exact versions recorded in the locks and can add installation time and require build tooling. Do not attribute other transitive dependencies to an adapter solely based on a source build. uv's seven-day `exclude-newer` cutoff affects resolution; separately, Dependabot checks weekly with a seven-day cooldown on update proposals. Neither setting guarantees prompt security fixes or installation of updates.
- Each run's offline `dependencies.json` inventories selected direct and other detected installed packages, SHA-256 values, versions, and version drift. It reports detected metadata, not proof of execution or a complete bill of materials; adapter transitive versions are pinned by their separate locks, not by this report. Treat dependency metadata and run artifacts as untrusted.
- GitHub repository security features include CodeQL, Dependabot, secret scanning and push protection, plus private vulnerability reporting. Pinned workflow checks run the standard-library core offline on pushes to `main` and pull requests, check adapter lockfiles, and review pull-request dependencies at `high` severity. They do not guarantee scanning of every change/dependency or automatically merge changes. Release provenance is planned: a published tagged release workflow is intended to export GitHub's native SPDX dependency graph, create source/checksum assets and attestations only when the release revision is still the current `main` head. No release is claimed here; see [SECURITY.md](SECURITY.md) for reporting.
- This project is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE).
