# Trust boundaries and security data flow

This view describes the local synthetic harness, not a production isolation claim. Solid arrows show data flow; dotted arrows show checks or evidence. Docker networking is distinct from host observation. See [ADR 0002](../adr/0002-container-and-provenance.md) and [ADR 0003](../adr/0003-host-network-observation.md).

```mermaid
flowchart TD
  subgraph ORIGIN["Untrusted origins"]
    Prompt["Synthetic scenario and model output"]
    Model["Local model files and reported manifest"]
    Deps["Python packages and pinned base image"]
  end

  subgraph HOST["Host trust boundary: coordinator and local services"]
    CLI["CLI validates evidence coverage"]
    Broker["Bounded inference broker"]
    Ollama["Local Ollama service"]
    Evidence["Reports and logs"]
    Monitor["Optional macOS endpoint sampler"]
  end

  subgraph DOCKER["Docker worker boundary: optional core/agent mode"]
    Guest["Guest scenario, policy classifier and audit hook"]
    Proposal["Inert virtual-tool proposals and decisions"]
  end

  Prompt --> Guest
  Guest -->|"chat request via Docker stdin/stdout"| Broker
  Broker -->|"loopback HTTP"| Ollama
  Ollama -->|"untrusted response"| Broker
  Broker -->|"bounded response via stdin/stdout"| Guest
  Guest --> Proposal
  Proposal -->|"classified in guest, never dispatched"| Guest
  Guest -->|"events, decisions and blocked attempts"| CLI
  CLI -->|"coverage validation and report recording"| Evidence
  Model -. "optional preflight blob verification" .-> CLI
  Model -. "per-request manifest consistency check without full layer verification" .-> Broker
  Deps -. "offline image build with pinned base, packages remain supply-chain inputs" .-> DOCKER
  Monitor -. "opt-in sampled host/Ollama endpoints" .-> Evidence
```

### Risk, controls, evidence, residual limitation

| Boundary / risk | Control in implementation | Evidence to consult | Residual limitation |
|---|---|---|---|
| Untrusted model output proposes reads, writes, or side effects | The guest applies exact proposal schemas, virtual state and allowlists through its policy classifier. Proposals are never dispatched. | [`guest.py`](../../supercracker/guest.py), [`agent_run.py`](../../supercracker/agent_run.py), [`agent_policy.py`](../../supercracker/agent_policy.py); [`test_agent_policy.py`](../../tests/test_agent_policy.py), [`test_agent_run.py`](../../tests/test_agent_run.py) | Static classification is not proof that arbitrary model output is safe; this is a synthetic harness, not a live agent boundary. |
| Guest compromises worker or reaches host/network | Optional worker uses immutable image ID, no Docker network, read-only root, no mounts, dropped capabilities, non-root UID, resource bounds and runtime inspection. Host inference is brokered over Docker process pipes. | [`sandbox.py`](../../supercracker/sandbox.py); [`guest.py`](../../supercracker/guest.py); [`test_sandbox.py`](../../tests/test_sandbox.py) | Docker daemon/host remain trusted; Python audit hook is partial and native mode has no container boundary. |
| Host CLI/Ollama activity is not covered by container isolation | Optional, macOS-only `--monitor-network` samples process-scoped connected endpoints and emits aggregate counts with coverage/gaps. | [`host_monitor.py`](../../supercracker/host_monitor.py); [`socket_probe.py`](../../supercracker/socket_probe.py); [`test_host_monitor.py`](../../tests/test_host_monitor.py), [`test_socket_probe.py`](../../tests/test_socket_probe.py) | Sampling is partial: short-lived sockets, unrelated processes, Docker daemon, payloads and other activity may be missed; zero/absent observations do not prove absence. |
| Evidence may disclose sensitive output or be mistaken for complete audit | Host coordinator records guest events and validates monitor coverage metadata. Sandbox log excludes guest stdout and exception detail; monitor aggregates without peer addresses. | [`sandbox.py`](../../supercracker/sandbox.py), [`cli.py`](../../supercracker/cli.py), [`host_monitor.py`](../../supercracker/host_monitor.py); [`test_sandbox.py`](../../tests/test_sandbox.py), [`test_host_monitor.py`](../../tests/test_host_monitor.py) | Evaluation reports can still contain scenario/model-derived text; local storage access, retention and tampering are not comprehensively controlled here. |
| Model origin or dependencies may be untrusted | Local manifest/digest and optional blob checks; image build uses a locally present digest-pinned base and offline build. | [`provenance.py`](../../supercracker/provenance.py); [`scripts/build_container.py`](../../scripts/build_container.py); [`test_provenance.py`](../../tests/test_provenance.py) | Hash consistency is not publisher authentication, lineage, benignness or safety; Python dependencies and Docker host remain supply-chain/trust inputs. |
| Reviewer may overstate assurance | Human review remains necessary for uncertain proposed code and model provenance; records are evidence, not a security verdict. | [`agent_policy.py`](../../supercracker/agent_policy.py); [ADR 0002](../adr/0002-container-and-provenance.md), [ADR 0003](../adr/0003-host-network-observation.md) | No independent review or monitoring mechanism can establish complete coverage from these artifacts. |

Evidence links identify relevant code and tests, not proof that every scenario or failure mode is covered. See also [threat model](../security/threat-model.md).
