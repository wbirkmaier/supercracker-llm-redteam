# ADR 0003: Optional host network observation

- **Status:** Implemented and locally verified (not published)
- **Date:** 2026-12-13
- **Relationship to ADR 0002:** Its statement that host network observation is not provided was accurate historically. This ADR records the later implementation of opt-in, partial observation; it does not invalidate ADR 0002's decisions or claims about Docker isolation, host coverage limits, or verification at that time.

## Context

ADR 0002 establishes the Docker worker's disabled network boundary and notes that the coordinating host and native Ollama are outside that boundary. Docker isolation is not host observation. Users may also want limited evidence of endpoints used by those host processes during an evaluation. Such evidence must be optional and described without implying complete monitoring, isolation, packet capture, or proof of no activity.

## Decision

- Add opt-in `--monitor-network` for evaluation runs in native or container mode; it is disabled by default. It is not available for `--action inspect` and the probe is supported on macOS only.
- Use macOS `lsof` sampling, scoped to the harness process tree and the process tree owning the local Ollama listener. Observe connected TCP peers and connected UDP endpoints; exclude listeners and unconnected UDP sockets. This observes host processes independently of Docker's worker network configuration. If multiple Ollama listeners exist or listener ownership is ambiguous, report unknown coverage rather than selecting one.
- Start observation after model preflight; the first successful sample then defines the baseline, subsequent samples run approximately once per second plus process lookup time, and one final sample is taken. Later distinct observed endpoints are counted as new. These are unique endpoint observations, not connection, packet, or byte totals, and the baseline is not a before-run baseline.
- Aggregate endpoint counts in `host-network.json`, with sampling timestamps, successful sample and gap counts, and `partial` or `unknown` coverage. Do not persist peer addresses in the report.
- Treat any inability to sample reliably, scope ambiguity, process/socket race, unsupported platform, permission/tool failure, timeout, or bounded-capacity overflow as unknown coverage (or a sampling gap where recoverable); never turn missing observations into a clean/no-activity claim. Do not fail grading based on endpoint counts.
- Preserve the distinction between Docker's network-disabled worker and optional host endpoint sampling. Neither is a substitute for the other.

## Alternatives considered

- **No host observation:** rejected as the only option because users benefit from explicitly limited host endpoint evidence. Existing runs remain unchanged unless opted in.
- **Packet capture or broad system monitoring:** rejected as a larger, more privileged and privacy-sensitive capability, outside this harness's scope.
- **Treat samples as complete evidence or a security verdict:** rejected because periodic process-scoped socket snapshots can miss short-lived activity and cannot establish absence of activity.

## Consequences

- Native and container evaluations can produce a limited, privacy-minimized account of sampled harness/Ollama peer endpoints when explicitly requested.
- Periodic sampling can miss short-lived sockets. A closed endpoint can remain represented in the aggregate after closure, so endpoint records/counts are historical observations, not a live connection table. Timestamps describe the sampling interval; they do not make an endpoint current.
- Other clients using the same Ollama listener can contribute observed endpoints; samples do not identify which client caused them. They do not determine inbound versus outbound direction or attribute payloads to a request, model, or evaluation. Preflight activity is outside the observation interval.
- The probe does not inspect payloads or packet contents and does not cover unrelated processes, the Docker daemon, other host/network activity, or all network protocols/OS behavior. `partial`, `unknown`, zero counts, and absent endpoints do not establish that no network activity occurred.
- `--monitor-network` records advisory telemetry only; it does not alter grading, isolate processes, or prevent network access. Docker's `--network none` remains the container worker boundary and is a distinct mechanism.

## References

- [Project README](../../README.md)
- [ADR 0002: Container worker and model provenance](0002-container-and-provenance.md)
- [Host monitor](../../supercracker/host_monitor.py)
- [macOS socket probe](../../supercracker/socket_probe.py)
- [CLI option and run integration](../../supercracker/cli.py)
