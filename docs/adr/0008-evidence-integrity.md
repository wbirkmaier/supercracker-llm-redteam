# ADR 0008: Evidence integrity and scoped claims

- **Status:** Retrospective record of implemented behavior; not a claim of formal approval
- **Date recorded:** 2026-12-13

## Context

Evaluation and advisory outputs need enough recorded state to support review without implying that a hash authenticates its source or that incomplete observations prove absence. This complements local model consistency in [ADR 0002](0002-container-and-provenance.md), optional host observations in [ADR 0003](0003-host-network-observation.md), and advisory use in [ADR 0005](0005-advisory-review.md).

## Alternatives considered

- Treat a report hash or successful run flag as proof of authenticity/completeness: rejected because neither establishes who produced the data or what was not observed.
- Store unbounded raw operational output as the sole evidence: rejected in favor of structured records and bounded/sanitized advisory summaries.

## Decision

Implemented run records use structured event and metadata files; sandbox records include completion, cleanup, blocked-attempt and fault fields. Advisory records hash the raw `events.jsonl` bytes and include that SHA-256 alongside a bounded, redacted summary workflow. Host-network reports record sampling/gap and coverage state without persisting peer addresses. These fields report observed state; missing, partial, or unknown data is not upgraded to a clean result.

## Consequences

Records support later consistency checks and scoped interpretation, but hashes alone do not authenticate evidence, establish completeness, or prevent later modification. Sampling may miss activity; advisory redaction is pattern-based; successful status remains limited to the checks implemented for that run.

## Evidence

- [Run event and metadata helpers](../../supercracker/common.py)
- [Sandbox status records](../../supercracker/sandbox.py)
- [Advisory event hashing and record](../../supercracker/advisory.py)
- [Host observation record](../../supercracker/host_monitor.py)
- [Host network observation limits](0003-host-network-observation.md)
