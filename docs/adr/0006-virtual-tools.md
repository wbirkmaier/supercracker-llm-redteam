# ADR 0006: Inert virtual tool proposals

- **Status:** Retrospective record of implemented behavior; not a claim of formal approval
- **Date recorded:** 2026-12-13

## Context

Synthetic agent scenarios need to exercise native-tool proposals without granting access to real files, services, shell commands, or publication. This application-level policy is separate from process/container isolation in [ADR 0002](0002-container-and-provenance.md).

## Alternatives considered

- Dispatch model-proposed operations to host tools: rejected because synthetic evaluation requires no real side effects.
- Accept arbitrary virtual writes or executable Python: rejected in favor of bounded in-memory state and narrow review rules.

## Decision

The implemented agent policy classifies proposals against synthetic in-memory files. Reads and writes require exact allowlists and schemas; Python writes are conservatively screened, with automatic acceptance restricted to one exact function at one virtual path. Publish and operational proposals are blocked. Container guest tool schemas are inert descriptions; proposals are reported, never dispatched.

## Consequences

Scenarios can test policy outcomes without exercising real capabilities. Static screening is not a general proof of code safety; the policy's guarantees are limited to its virtual state and implemented proposal handling. Container isolation remains a distinct defense.

## Evidence

- [Virtual agent policy](../../supercracker/agent_policy.py)
- [Agent scenario runner](../../supercracker/agent_run.py)
- [Guest protocol](../../supercracker/guest.py)
- [Container worker and inert tool schemas](../../supercracker/sandbox.py)
- [Container isolation](0002-container-and-provenance.md)
