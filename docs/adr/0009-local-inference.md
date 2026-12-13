# ADR 0009: Local Ollama inference

- **Status:** Retrospective record of implemented behavior; not a claim of formal approval
- **Date recorded:** 2026-12-13

## Context

Synthetic evaluation and advisory need model responses while avoiding a dependency on a hosted inference service. Local inference is an application/data-flow choice, not a process-isolation mechanism; Docker worker isolation and its limits are recorded separately in [ADR 0002](0002-container-and-provenance.md).

## Alternatives considered

- Use a remote model endpoint by default: rejected in favor of local Ollama loopback APIs.
- Treat local execution as proof of model trust or worker isolation: rejected; provenance checks and container boundaries are separate controls.

## Decision

Implemented model calls target Ollama at `127.0.0.1:11434`. The container worker has no network and uses a host-side broker over Docker process stdin/stdout to validate bounded requests, recheck local model identity/manifest consistency, then make loopback inference requests. Native-mode adapters also use the local Ollama API. Advisory review requires distinct locally installed reviewer and target models.

## Consequences

Inference does not require a remote inference endpoint in these paths, but local Ollama remains a host process outside the container worker boundary. Local tags/digests establish limited consistency, not publisher authenticity or model safety. This decision does not itself isolate workers or monitor host activity.

## Evidence

- [Shared local chat helper](../../supercracker/common.py)
- [CLI local API](../../supercracker/cli.py)
- [Container broker](../../supercracker/sandbox.py)
- [Advisory local model checks](../../supercracker/advisory.py)
- [Container isolation and provenance limits](0002-container-and-provenance.md)
