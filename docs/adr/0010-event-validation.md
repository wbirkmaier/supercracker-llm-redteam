# ADR 0010: Event validation and grading integrity

- **Status:** Implemented locally and independently reviewed; not publicly released
- **Date:** 2026-12-13
- **Supersedes:** Only the affected event-hash and validation behavior in [ADR 0008](0008-evidence-integrity.md); all other ADR 0008 decisions remain in force.

## Context

Event files are consumed by the runner/CLI, optional advisory reviewer, and dashboard. Their checks and interpretation should share a contract, while preserving the distinction between evidence presence, validity, and graded findings. A hash can bind bytes for consistency comparison but cannot authenticate their origin.

## Alternatives considered

- Treat a digest as proof of authenticity: rejected; a locally stored hash does not identify or authenticate its producer.
- Let each consumer interpret legacy or malformed evidence independently: rejected; divergent validation can produce inconsistent reports.
- Represent runner failures as graded findings: rejected; execution/recording failures are metadata and must not be confused with scenario grades.

## Decision

The runner finalizes raw `events.jsonl`, computes SHA-256 over those exact finalized bytes, and records it as `events_sha256` in `meta.json` before advisory processing or dashboard rendering. The digest is only a consistency check, not authenticity or tamper-proofing.

The CLI/runner, optional local advisor, and dashboard use expected fixture identity and event-schema validation. Recorded-event presence, validation status, and graded findings are kept separate. Runner errors are recorded in metadata, not converted into grades. Evidence without sufficient digest or validation state is unknown, not implicitly valid. Optional advisory review also checks that Ollama reports distinct local model digests for the reviewer and target. It does not independently verify the reviewer's manifest or blobs and is separate from grading.

The behavior is implemented locally and independently reviewed. This status does not claim a public release. Verification establishes the documented local checks, not evidence authenticity, complete observation, or safety.

## Consequences

Consistent checks are intended to reduce interpretation differences between consumers. The digest supports byte-consistency checks only; it does not authenticate evidence, establish completeness, or prevent an attacker from changing both events and metadata. Unknown legacy state must remain visibly distinct from valid evidence and from graded findings. Existing unaffected ADR 0008 decisions remain unchanged.

## Related views

- [Architecture guide](../architecture.md)
- [Evaluation sequence](../diagrams/evaluation-sequence.md)
- [ADR 0008: Evidence integrity and scoped claims](0008-evidence-integrity.md)
