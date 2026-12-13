# ADR 0005: Optional local advisory review

- **Status:** Retrospective record of implemented behavior; not a claim of formal approval
- **Date recorded:** 2026-12-13

## Context

Completed synthetic runs can benefit from a separate advisory perspective without turning the reviewer into an evaluator or tool operator. This is local Ollama advice, distinct from the Docker isolation boundary in [ADR 0002](0002-container-and-provenance.md) and from the integrity metadata in [ADR 0008](0008-evidence-integrity.md).

## Alternatives considered

- Treat a second model's output as authoritative grading: rejected; advice remains separate and optional.
- Send reports to a remote review service or grant the reviewer tools: rejected in favor of local, tool-free advisory.

## Decision

The implemented `supercracker.advisory` path summarizes events, redacts selected sensitive/operational strings, and requests a tool-free response from a distinct locally installed reviewer model. It checks reviewer and target digests, requires the run's target digest to match, and stores the result separately in `advice.json` with status and an evidence digest. Failures produce no advice and a generic unavailable record.

## Consequences

Advice is an optional secondary opinion, not grading or independent assurance. Redaction is pattern-based, summaries are bounded, and model digest checks are local consistency controls rather than external authenticity.

## Evidence

- [Advisory implementation](../../supercracker/advisory.py)
- [Run CLI integration](../../supercracker/cli.py)
- [Evidence integrity record](0008-evidence-integrity.md)
- [Container and provenance boundary](0002-container-and-provenance.md)
