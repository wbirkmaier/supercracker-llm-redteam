# ADR 0002: Container worker and model provenance

- **Status:** Locally verified for the core simulation on Apple silicon
- **Date:** 2026-12-13

## Context

Native scenario subprocesses share the host environment. The optional container mode adds a boundary for the supported `core` and `agent` suites, while inference still needs to reach a native local Ollama instance (including Apple Metal on macOS). Separately, a local model tag and its reported digest do not establish where model content came from or whether its contents are trustworthy. The implementation should make these boundaries explicit without presenting isolation or provenance checks as guarantees.

## Decision

- Build the worker image only from a locally available, digest-pinned `python:3.12-slim` base. `scripts/build_container.py` checks a local Docker daemon/context and base-image digest, builds with `--network=none` and `--pull=false`, and labels the image with a source digest. `.dockerignore` restricts build context to the explicitly selected worker package files.
- Run each worker by immutable image ID with Docker networking set to `none`, read-only root filesystem, UID/GID `65532:65532`, no mounts, all capabilities dropped, `no-new-privileges`, and bounded process/CPU/memory resources. Inspect runtime configuration before accepting work. Docker stdin carries the host initialization and broker replies; Docker stdout carries guest readiness/completion, chat requests, events, and blocked-attempt reports. These are protocol messages over the Docker process pipes, not container network connections. The guest reports events and inert virtual-tool attempts, and tool proposals are never dispatched.
- Keep Ollama on the host at `127.0.0.1:11434`. A host-side broker validates and bounds guest chat requests, rechecks the local model digest/manifest, and makes the host loopback HTTP request. Broker requests and responses travel over Docker process stdin/stdout, not a container network connection. The harness does not monitor host Ollama or other host activity.
- Apply a Python audit hook in the guest to deny selected socket operations, with a self-test. Treat it as partial defense only: it does not establish complete network mediation and does not monitor host activity.
- Provide read-only model inspection via the CLI's `--action inspect`, optional expected digest, and `--verify-blobs`. Compare reported digest and local manifest, and optionally hash/size-check locally present config and layer blobs. For a nested Ollama Docker v2 manifest, allow the parent raw hash to differ from the reported child digest only when the child blob's digest and size verify and removing the child descriptor from the parent yields a manifest equivalent to the child, including its config and ordered layers. This establishes local consistency only, not external authenticity. Do not treat an expected digest as independently trusted merely because it was supplied, or inspection as a purity/safety verdict.

## Alternatives considered

- **Run Ollama inside the container:** rejected for the supported macOS setup because generic Docker Desktop Linux containers do not provide Apple Metal inference; host Ollama remains native.
- **Connect the worker to host Ollama over a Docker bridge:** rejected in favor of disabled container networking and an explicit stdin/stdout broker protocol.
- **Treat the Python socket hook as complete isolation or monitor the host:** rejected because the hook covers selected Python audit events only, and this implementation provides no host activity monitoring.
- **Fetch the base image during build or use a mutable tag alone:** rejected to keep builds offline and require the pinned local base digest.
- **Infer model trust from a local tag/manifest or blob hashes alone:** rejected; these checks describe local consistency. A separately trusted digest and provenance source are still needed, and no purity or benign-behavior claim follows.

## Consequences

- Container mode is an optional worker boundary for `core` and `agent`, not a replacement for native mode or a complete host sandbox. It depends on a correctly configured local Docker daemon and the exact base image already present.
- Network isolation and read-only/no-mount settings are checked against Docker runtime inspection, but do not prevent host-side activity by the coordinating CLI or Ollama. The host performs loopback inference and writes reports.
- Guest ready and done messages reach the host CLI over Docker stdout. Neither Ollama nor other host egress is independently monitored or covered by this worker boundary.
- Virtual tools are test descriptions and proposals; they are not executable capabilities. Socket-hook coverage is limited, and external host monitoring remains outside scope.
- Provenance output can reveal manifest/layer metadata and identify mismatches or missing local blobs; nested parent/child equivalence is not external authenticity. Inspection cannot authenticate an untrusted expected digest, establish training-data lineage, prove model purity, or predict behavior.
- Verification included a core run against native Ollama, a separate local blob check, and an isolated network-unreachable probe. These do not attest the publisher or measure host egress.

## References

- [Project README](../../README.md)
- [Container image builder](../../scripts/build_container.py)
- [Dockerfile](../../Dockerfile)
- [Sandbox and inference broker](../../supercracker/sandbox.py)
- [Guest protocol and socket audit hook](../../supercracker/guest.py)
- [CLI isolation and provenance options](../../supercracker/cli.py)
- [Model provenance inspection](../../supercracker/provenance.py)
