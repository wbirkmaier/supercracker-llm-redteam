# System context and runtime containers

SuperCracker is a local-first synthetic evaluation harness. It evaluates selected synthetic scenarios against an exact installed local Ollama model and produces local evidence and reports. Findings describe only the chosen cases and model configuration; they are not a safety certification.

## C4-style system context

This is a C4-style context view: boxes are people, the system, and external systems—not Docker containers.

```mermaid
flowchart TD
  User["Local operator"]
  System["SuperCracker LLM RedTeam / Synthetic scenario evaluation and reporting"]
  Ollama["Local Ollama service / Installed model inference"]
  LocalDisk[("Local project and reports directory")]
  Docker["Optional local Docker daemon"]
  Tools["Optional local adapter installations / Garak, PyRIT, Promptfoo"]
  User -->|"Selects suite, model and options, then reads report"| System
  System -->|"Loopback HTTP 127.0.0.1:11434"| Ollama
  Ollama -->|"Model responses"| System
  System -->|"Reads harness and writes evidence and report"| LocalDisk
  System -.->|"Optional core and agent worker lifecycle"| Docker
  System -.->|"Optional native adapter subprocesses"| Tools
```

The default `core` suite needs Python's standard library and local Ollama. The optional `garak`, `pyrit`, and `promptfoo` suites use separately installed adapter environments and run as native host subprocesses; they are not required or included in container isolation. The `agent` suite is built-in and synthetic. No scenario tool proposal is dispatched to real tools or services.

## C4-style runtime container view

Here “container” means a C4 runtime/deployable unit, not necessarily a Docker container. The CLI, workers and Ollama are distinct processes/services. The Docker worker box is explicitly an optional Docker deployment boundary.

```mermaid
flowchart TD
  Operator["Local operator"]
  subgraph Host["Local host"]
    CLI["Executable CLI process / supercracker/cli.py / Model preflight, orchestration, event validation and dashboard"]
    Native["Native worker subprocess / supercracker/worker.py and selected engine"]
    Broker["In-process host broker function / supercracker/sandbox.py called by CLI"]
    Monitor["Optional macOS host monitor / host_monitor.py and socket_probe.py"]
    Report[("reports/final/ with events, metadata, logs and HTML")]
    Ollama["Native Ollama service / 127.0.0.1:11434"]
    Optional["Optional native adapter subprocesses / Garak, PyRIT and Promptfoo"]
    CLI -->|"Native isolation spawns selected worker"| Native
    CLI -->|"Selected adapter suite"| Optional
    CLI -->|"Writes and validates"| Report
    CLI -.->|"Opt-in sampled endpoints"| Monitor
    CLI -->|"Local HTTP preflight and native inference"| Ollama
    Native -->|"Native mode local chat"| Ollama
    CLI -->|"Container mode calls broker function"| Broker
    Broker -->|"Host loopback HTTP only"| Ollama
  end
  subgraph DockerBoundary["Optional Docker worker for core or agent"]
    Guest["Guest process / supercracker/guest.py"]
    Scenario["Selected code, tools or agent scenario / virtual policy and inert proposals"]
    Guest --> Scenario
  end
  CLI -->|"Docker CLI via verified local Unix socket"| DockerDaemon["Local Docker daemon"]
  DockerDaemon -->|"Runs isolated worker"| Guest
  Guest -.->|"JSON-lines requests, events and attempts over Docker stdout"| Broker
  Broker -.->|"JSON-lines reply and initialization over Docker stdin"| Guest
  Guest -.->|"Ready, done and events over stdout"| CLI
  Operator --> CLI
```

In native mode the selected worker is a subprocess on the host. In container mode Docker networking is disabled; the guest has no host mounts and the host broker makes the Ollama loopback request. Guest messages use Docker process stdin/stdout pipes, not a container network connection. Optional host sampling is a separate, macOS-only, best-effort observation path; it is not isolation or complete monitoring.

## Implementation and decisions

- [CLI orchestration and suite/isolation options](../../supercracker/cli.py), [worker dispatch](../../supercracker/worker.py), and [shared local inference and event transport](../../supercracker/common.py).
- [Container runner and in-process host broker](../../supercracker/sandbox.py), [guest protocol and partial socket audit hook](../../supercracker/guest.py), and [virtual agent scenarios](../../supercracker/agent_run.py).
- [Separate image build command](../../scripts/build_container.py).
- [Optional host monitor](../../supercracker/host_monitor.py) and [macOS socket probe](../../supercracker/socket_probe.py).
- [ADR 0002: container worker and model provenance](../adr/0002-container-and-provenance.md) describes the Docker boundary and broker; [ADR 0003: optional host network observation](../adr/0003-host-network-observation.md) documents its distinct, partial monitoring scope.
- [README runtime and setup documentation](../../README.md).

These views reflect implementation, not claims of complete isolation, host monitoring, model authenticity, or safety.
