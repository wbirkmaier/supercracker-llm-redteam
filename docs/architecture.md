# Architecture guide

Use these views to understand system scope, runtime structure, evaluation flow, and trust boundaries. They describe design and documented behavior; consult implementation and test evidence before treating a view as verification.

## Navigate by question

| Topic | Read |
|---|---|
| External actors and system scope | [System context](diagrams/system-context.md) |
| Runtime placement and boundaries | [Deployment](diagrams/deployment.md) |
| How an evaluation proceeds across components | [Evaluation sequence](diagrams/evaluation-sequence.md) |
| Evaluation states and transitions | [Evaluation lifecycle](diagrams/evaluation-lifecycle.md) |
| Paired synthetic policy-suite evidence and assurance boundary | [Paired-suite assurance](diagrams/assurance.md) |
| Trust boundaries and data movement | [Trust boundaries](diagrams/trust-boundaries.md) and [threat model](security/threat-model.md) |
| Why a design choice was made | Numbered [architecture decision records](#architecture-decision-records) |
| How work and acceptance are managed | [ICM workflow](icm.md) and [contributor acceptance](../CONTRIBUTING.md#icm-architecture-and-acceptance) |

The README's [What runs](../README.md#what-runs) and [macOS container design note](../README.md#macos-container-design-note) retain the existing workflow and container diagrams.

## Architecture decision records

Records explain rationale; they do not independently establish that behavior is implemented or verified. Status is whatever each linked record states.

1. [ADR 0001 — CLI and package](adr/0001-cli-and-package.md)
2. [ADR 0002 — Container and provenance](adr/0002-container-and-provenance.md) — worker boundary and model inspection.
3. [ADR 0003 — Host network observation](adr/0003-host-network-observation.md) — optional macOS socket sampling and its limits.
4. [ADR 0004 — Core dependencies](adr/0004-core-dependencies.md)
5. [ADR 0005 — Advisory review](adr/0005-advisory-review.md)
6. [ADR 0006 — Virtual tools](adr/0006-virtual-tools.md)
7. [ADR 0007 — Supply chain](adr/0007-supply-chain.md)
8. [ADR 0008 — Evidence integrity](adr/0008-evidence-integrity.md)
9. [ADR 0009 — Local inference](adr/0009-local-inference.md)
10. [ADR 0010 — Event validation](adr/0010-event-validation.md) — locally implemented and independently reviewed fixture-identity and schema validation, event digest ordering, and separation of validity from grading; no public release is claimed. Supersedes only affected ADR 0008 behavior.
11. [ADR 0011 — Opt-in paired synthetic policy suites](adr/0011-paired-policy.md) — paired clean/untrusted policy scenarios and comparative evidence; local implementation under verification, with no deployment grants.

## Assurance and interpretation references

- [Research and comparative evidence](research.md)
- [Security controls and traceability](controls.md)
- [Evaluation methodology](methodology.md)
- [Engineering case study](case-study.md)
- [Offline release verification](release-verification.md)
- [Security tool roles and limits](tools.md)
- [Offline platform validation](platform-validation.md)
