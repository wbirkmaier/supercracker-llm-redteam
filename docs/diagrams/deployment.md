# Deployment topology

SuperCracker is run locally; this project has no hosted application or remote deployment tier. The primary deployment is the CLI and native scenario subprocesses on the operator's host, with local Ollama. An optional local Docker daemon can run a constrained worker for supported suites.

```mermaid
flowchart TD
  User["Local operator"]
  subgraph Host["Operator host running Python 3.11 or newer"]
    Launcher["supercracker-llm-redteam launcher"]
    CLI["Python CLI process / Model checks, orchestration and validation"]
    Native["Native worker subprocesses / Core, agent or selected adapters"]
    Broker["In-process host broker function / Only used for Docker guest chat"]
    Builder["Separate scripts/build_container.py process / Explicit local image build"]
    Reports[("Local reports/final/ directory")]
    Ollama["Native local Ollama / 127.0.0.1:11434 / Exact installed model"]
    Monitor["Optional macOS lsof sampling / Disabled unless network monitoring is requested"]
    Launcher --> CLI
    CLI -->|"Native isolation"| Native
    CLI --> Reports
    CLI -->|"HTTP loopback"| Ollama
    Native -->|"Native mode inference"| Ollama
    CLI -.->|"Opt-in scoped observation"| Monitor
  end
  subgraph OptionalDocker["Optional constrained Docker deployment for core or agent"]
    Daemon["Local Docker daemon / Verified Unix socket and context"]
    Image["Locally built worker image / Digest-pinned Python 3.12 slim base"]
    Guest["Guest process with UID and GID 65532 / Read-only root, no mounts / Network disabled, resource limits"]
    Daemon -->|"Runs immutable image ID"| Guest
    Image -->|"Built image loaded locally"| Daemon
  end
  User -.->|"Explicit build command"| Builder
  Builder -.->|"Builds locally via verified Docker endpoint"| Daemon
  CLI -.->|"Inspect, create, start and remove via Docker CLI"| Daemon
  Guest -.->|"JSON-lines over stdin and stdout, no network link"| Broker
  Broker -->|"Bounded local HTTP chat"| Ollama
  Guest -.->|"Events forwarded by CLI"| Reports
  User --> Launcher
```

The Docker box is an optional deployment/runtime boundary, not a synonym for a C4 container. The operator invokes `scripts/build_container.py` separately to build locally from a pinned base already present; the build does not pull and runs with network disabled. The CLI does not build the image. At runtime the worker uses `--network none`, read-only root, no mounts, dropped capabilities, `no-new-privileges`, a non-root identity and bounded resources; runtime settings are inspected before work. Docker is supported only for `core` and `agent`. Ollama remains native on the host. The broker is a function in the CLI process. It relays bounded requests over Docker process stdin/stdout and connects to host loopback; there is no Docker bridge to Ollama.

Without Docker isolation, the CLI and workers are host processes and share the host environment. Optional Garak, PyRIT and Promptfoo suites also run natively with separately installed dependencies. They are not part of the container image. Optional macOS endpoint sampling observes selected host process trees on a best-effort basis and does not provide containment or complete visibility.

## Deployment references

- [CLI entry point and runtime selection](../../supercracker/cli.py), [Docker image builder](../../scripts/build_container.py), [Dockerfile](../../Dockerfile), and [build-context allowlist](../../.dockerignore).
- [Docker execution and broker](../../supercracker/sandbox.py), [local Docker endpoint validation](../../supercracker/inventory.py), and [guest protocol](../../supercracker/guest.py).
- [ADR 0002: container worker and model provenance](../adr/0002-container-and-provenance.md) and [ADR 0003: optional host network observation](../adr/0003-host-network-observation.md).
- [README prerequisites and commands](../../README.md).

This topology describes implemented local paths. It does not imply a remote service, complete isolation of host processes, comprehensive network observation, or independent model authenticity.
