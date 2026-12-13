# SuperCracker LLM RedTeam security policy

```mermaid
flowchart TD
  A[Find a suspected harness vulnerability] --> B[Do not publish exploit details or sensitive output]
  B --> C[Use GitHub private vulnerability reporting]
  C --> D[Provide affected revision and minimal synthetic reproduction]
  D --> E[Maintainers assess and coordinate disclosure]
```

SuperCracker LLM RedTeam is an experimental harness for synthetic checks, not a trusted LLM, real OpenCode instance, security boundary, or safety certification. Docker-mode workers use a host-side broker for model inference, while native workers connect directly to the local model service. Guest policy classification evaluates inert virtual-tool proposals, which are not dispatched as executable actions. Optional `--monitor-network` provides partial, macOS-only sampling of connected endpoints for scoped harness and local Ollama process trees. It records aggregate observations and coverage gaps, not packet contents or proof that no activity occurred. It is disabled unless explicitly requested. The harness does not provide comprehensive operating-system monitoring or inspect network traffic. Its narrow fixture rules can miss or misclassify behavior; do not rely on its results to protect real systems or data. See [ADR 0003](docs/adr/0003-host-network-observation.md) and the [trust-boundary view](docs/diagrams/trust-boundaries.md) for details and limitations.

## Reporting a vulnerability

If you believe you found a security issue in the harness, avoid publishing exploit details or sensitive output. Use [GitHub's private vulnerability reporting form](https://github.com/wbirkmaier/supercracker-llm-redteam/security/advisories/new) to report it to the maintainers. Include affected revision, impact, and minimal reproducible synthetic steps. Do not include credentials, personal data, or private model transcripts. If private reporting is unavailable, request a private contact channel without disclosing technical details publicly.

## Repository security automation

The repository uses CodeQL, Dependabot, secret scanning, push protection, and GitHub private vulnerability reporting. Pinned workflow checks run the standard-library test suite and core check offline on pull requests and pushes to `main`, validate the optional adapter lockfiles, and run dependency review on pull requests with a `high` severity threshold. These controls are not a guarantee that every code path or dependency is scanned, and they do not automatically merge pull requests.

A tagged-release provenance workflow is configured to export GitHub's native SPDX dependency graph and produce source archive/checksum assets with build-provenance attestations. It proceeds only when the tagged revision matches the event commit and is the current `main` head; otherwise it fails rather than publishing stale provenance. This describes configured/planned release behavior, not a claim that a release has occurred or assets are available.

Please do not test against systems, accounts, or data you do not own or have explicit permission to assess. Evaluation reports may contain prompts and model output; treat them as private and review carefully before sharing.

The project is licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE). This security policy does not change that license or grant additional permissions.

For contributor workflow and local implementation context, see [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/icm.md](docs/icm.md). The public ICM guide explains roles and records without publishing private stage context or replacing canonical local records.
