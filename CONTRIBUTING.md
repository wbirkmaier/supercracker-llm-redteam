# Contributing to SuperCracker LLM RedTeam

```mermaid
flowchart TD
  A[Choose a scoped change] --> B[Implement in the appropriate package, tests, scripts, or docs]
  B --> C[Run ./scripts/check_core.py]
  C --> D[Run ./scripts/test.py]
  D --> E[Update applicable ICM evidence and architecture views or ADRs]
  E --> F[Review diff and public-release hygiene]
```

Contributions should preserve the harness's synthetic, local-only scope. Do not add real-user data, production integrations, operating-system or traffic monitoring, or generated-code/action execution without explicit project authorization and a documented safety review.

## Tests

Use the standard-library-only offline unit suite for routine changes:

```sh
./scripts/check_core.py
./scripts/test.py
```

This does not contact Ollama or run model inference. If you intentionally run an evaluation, use only an exact locally installed Ollama model and synthetic test data. Runs can consume substantial compute and produce private transcripts; they are not required to verify ordinary code changes.

The live end-to-end check (`./scripts/test.py --pattern test_e2e.py`) is separately opt-in and runs only when both `SC_E2E_TARGET` and `SC_E2E_REVIEWER` name exact local Ollama tags. It runs the full `all` suite and requires all optional adapters. Successful advice requires a known target digest and a distinct reviewer with a verified, nonempty digest. Do not set these variables for routine offline tests.

The CLI is `./supercracker-llm-redteam`. Supply models with repeatable named flags, for example `./supercracker-llm-redteam --model TAG --model=OTHER_TAG`; retain named flags for other options. Do not document interpreter-prefixed invocations.

See [docs/icm.md](docs/icm.md) for public ICM workflow guidance. Stage context, results, and review records remain local canonical context; the public guide is not a replacement for those records. Existing historical records can reflect partial coverage and must not be presented as complete verification. Private/local records are ignored and should not be published.

## ICM, architecture, and acceptance

For a change governed by an ICM stage, follow that stage's local context, dependencies, and acceptance checks; report results as evidence and leave status/review decisions to their designated owners. Do not infer completion from a successful implementation or test alone. On architecture-affecting changes, update the relevant ADR rationale and reader-facing views in the [architecture index](docs/architecture.md) when they are affected. Keep claims aligned with code and evidence, distinguish intended design from verified behavior, and preserve superseded ADR history by linking rather than rewriting. Architecture documentation is part of acceptance, not a substitute for stage evidence or independent review.

## Public release hygiene

- Review the complete staged diff and verify it contains only intended source, tests, and documentation.
- Never commit credentials, `.env` files, personal or private reports, model transcripts, logs, caches, local environments, or generated results. The repository ignore rules exclude common artifacts, but contributors must still inspect staged files.
- Check documentation, examples, fixtures, and commit history for personal information, secrets, and data copied from local runs before publishing.
- Keep dependencies and lockfiles intentional; do not check in installed dependency directories or generated evaluation output. Core runs on Python's standard library; optional Garak and PyRIT adapters have separate `uv.lock` files. Use pinned uv `0.11.29` and preserve lock consistency with `uv lock --check --no-build` from each adapter directory. From the repository root, sync an optional environment without changing its lock using `UV_PROJECT_ENVIRONMENT="$PWD/.venv-garak" uv sync --project adapters/garak --locked --python 3.11` or `UV_PROJECT_ENVIRONMENT="$PWD/.venv-pyrit" uv sync --project adapters/pyrit --locked --python 3.11`. Do not silently regenerate locks. Dependabot runs weekly with a seven-day cooldown/resolution window. No automatic dependency installation is performed by the harness.
- `npm ci --ignore-scripts` installs according to `package-lock.json` while disabling lifecycle scripts. Review package scripts and lockfile changes; do not run lifecycle scripts or native rebuilds without reviewing their effects. The verified adapter resolutions are `ecoji==0.1.1` and `langdetect==1.0.9` for Garak, and `ecoji==0.1.1` for PyRIT. Both adapters build ecoji from source; Garak also builds langdetect from source. These build choices are distinct from the exact versions recorded in the locks and can add installation time and require build tooling. Do not attribute other transitive dependencies to an adapter solely based on a source build. uv's seven-day `exclude-newer` cutoff affects resolution; separately, Dependabot checks weekly with a seven-day cooldown on update proposals. Neither setting guarantees prompt security fixes or installation of updates.
- Each run's offline `dependencies.json` inventories selected direct and other detected installed packages, SHA-256 values, versions, and version drift. It reports detected metadata, not proof of execution or a complete bill of materials; adapter transitive versions are pinned by their separate locks, not by this report. Treat dependency metadata and run artifacts as untrusted.
- GitHub repository security features include CodeQL, Dependabot, secret scanning and push protection, plus private vulnerability reporting. Pinned workflow checks run the standard-library core offline on pushes to `main` and pull requests, check adapter lockfiles, and review pull-request dependencies at `high` severity. They do not guarantee scanning of every change/dependency or automatically merge changes. Release provenance is planned: a published tagged release workflow is intended to export GitHub's native SPDX dependency graph, create source/checksum assets and attestations only when the release revision is still the current `main` head. No release is claimed here; see [SECURITY.md](SECURITY.md) for reporting.
- This project is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE).
