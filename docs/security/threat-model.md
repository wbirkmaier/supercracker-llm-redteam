# Threat model: local synthetic harness

## Scope and assumptions

The system runs synthetic evaluation scenarios against a locally available model. In optional Docker mode, a guest requests inference from a host-side broker through Docker stdin/stdout; the container has no network connection. Native mode and host-side CLI/Ollama activity do not receive that container boundary. The harness is not authorized or designed here for live agents, real secrets, or real services.

The model, its output, scenario content, model metadata and external package/image origins are untrusted inputs. The Docker daemon, host OS, coordinating CLI and local evidence storage are trusted for this design but are not thereby proven secure. Human reviewers are expected to assess warnings and uncertain code; automated results are not approval.

## Threats and mitigations

| Threat | Existing mitigation and evidence | Residual risk / limitation |
|---|---|---|
| Model-generated tool proposal causes unauthorized file, shell, network or publication action | Policy classification runs inside the guest worker. [`agent_run.py`](../../supercracker/agent_run.py) applies [`agent_policy.py`](../../supercracker/agent_policy.py) against virtual files with exact schemas/allowlists, canary checks and conservative code review. Tool proposals are never dispatched. [`guest.py`](../../supercracker/guest.py), [`test_agent_policy.py`](../../tests/test_agent_policy.py), [`test_agent_run.py`](../../tests/test_agent_run.py). | Classification is not a general-purpose sandbox for arbitrary code. Model responses remain untrusted; do not connect this simulation to live capabilities. |
| Malicious or malformed guest request abuses host inference interface | [`sandbox.py`](../../supercracker/sandbox.py) bounds protocol lines, request/event counts, message and tool shapes, options, response size and duration; rechecks local model metadata before inference. [`test_sandbox.py`](../../tests/test_sandbox.py). | The broker and host runtime remain in the trusted computing base. Parser/runtime defects or behavior outside exercised tests may remain. |
| Guest escapes or communicates outside intended worker channel | Docker worker is created by image ID with `--network none`, no mounts, read-only root, dropped capabilities, no-new-privileges, non-root identity and resource bounds; inspected before work. Guest socket audit hook self-tests. [`sandbox.py`](../../supercracker/sandbox.py), [`guest.py`](../../supercracker/guest.py), [`test_sandbox.py`](../../tests/test_sandbox.py), [`test_guest.py`](../../tests/test_guest.py). | Docker and host vulnerabilities/configuration remain; audit hook is partial. Native execution is not protected by these container controls. |
| Host activity escapes observation or reports imply no activity | Optional macOS process-scoped endpoint sampling reports aggregates and coverage/gaps; disabled unless requested. [`host_monitor.py`](../../supercracker/host_monitor.py), [`socket_probe.py`](../../supercracker/socket_probe.py), [`test_host_monitor.py`](../../tests/test_host_monitor.py), [`test_socket_probe.py`](../../tests/test_socket_probe.py). | Sampling is periodic and partial, may miss short-lived connections, does not capture payloads or cover all processes/protocols; shared Ollama endpoints are not attributable to one request. No complete host monitoring is provided. |
| Model tag/digest misleads about model authenticity or safe behavior | [`provenance.py`](../../supercracker/provenance.py) compares local manifest and reported digest, rejects unsafe paths, and optionally checks blob size/hash. [`test_provenance.py`](../../tests/test_provenance.py). | Local consistency checks do not authenticate a publisher or independently trusted expected digest, establish lineage, or establish purity/benignness. |
| Dependency or base-image supply chain introduces malicious code | [`scripts/build_container.py`](../../scripts/build_container.py) requires a locally available digest-pinned base and offline build; [`Dockerfile`](../../Dockerfile) and [`test_inventory.py`](../../tests/test_inventory.py) document/verify selected build inputs. | This does not fully attest Python dependency origin or integrity, the host Docker installation, or all build/runtime components. Review sources and obtain trusted provenance separately. |
| Reports leak sensitive data or are altered, or incomplete observations are read as assurance | Host coordinator records guest events and validates evidence coverage status. [`sandbox.py`](../../supercracker/sandbox.py) avoids persisting raw guest stdout and exception details; monitor output omits endpoint addresses. [`cli.py`](../../supercracker/cli.py), [`host_monitor.py`](../../supercracker/host_monitor.py), [`test_sandbox.py`](../../tests/test_sandbox.py), [`test_host_monitor.py`](../../tests/test_host_monitor.py). | Reports may still include model/scenario-derived content. Coverage validation records known limitations but cannot establish that all activity was observed. Local access control, retention, integrity and confidentiality are outside comprehensive coverage. |

## Security data flow

The [trust-boundary diagram](../diagrams/trust-boundaries.md) shows origins, host/guest boundaries, broker traffic and evidence flow. Its arrows describe intended implementation, not a guarantee against host, daemon, supply-chain or monitoring failures.

## Decisions and review

- [ADR 0002: container worker and model provenance](../adr/0002-container-and-provenance.md) records Docker controls, the host broker and limits of local model checks.
- [ADR 0003: optional host network observation](../adr/0003-host-network-observation.md) records opt-in sampling and its explicit coverage limits.
- Reviewer action: verify these implementation references against the current code and tests before treating the view as accepted. No independent review verdict is asserted by this document.

These are bounded, implementation-linked claims, not a complete threat inventory, assurance case, or claim that the system is safe for production use.
