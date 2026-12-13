# SuperCracker LLM RedTeam

# SuperCracker LLM RedTeam

**A defensive, local-first evaluation harness for testing Ollama models and tool-using agents on Apple Silicon—without letting untrusted models touch your filesystem, network, or real tools.**

> **TL;DR**
> * **What it is:** An orchestrator and sandbox runner that evaluates synthetic code, tool-policy, and agent scenarios against an exact, pre-installed local Ollama model (`127.0.0.1:11434`).
> * **How it works:** Agent tool calls are simulated (never executed). With `--isolation container`, scenario workers run inside a `--network none`, read-only Docker container that talks to native macOS Ollama strictly over `stdin`/`stdout` pipes—keeping Apple Metal GPU acceleration intact while isolating the worker.
> * **What’s included:** A zero-dependency Python 3.11+ standard-library core (`18` core + `6` agent smoke tests), local Ollama manifest/SHA-256 blob verification, standalone HTML reporting (`reports/final/index.html`), and thin optional adapters for **Garak**, **PyRIT**, and **Promptfoo**.
> * **When to use it:** Best for macOS Apple Silicon developers evaluating local weights or agentic boundaries safely on a workstation. If you need large-scale multi-turn attack campaigns or Linux CI/CD compliance gates, run **Promptfoo**, **Garak**, or **PyRIT** directly (or via SuperCracker's optional adapters).
> * **Scope & limits:** Built-in suites are rule-based synthetic smoke tests, not safety certifications or comprehensive monitoring. Live inference is currently tested only on **macOS with Apple Silicon**.


Evaluate synthetic LLM and agent-security scenarios against an exact, installed local Ollama model. Results describe only the selected cases and model configuration—not real-world prevalence, a security certification, or proof of safety.

**Architecture:** [Architecture guide](docs/architecture.md) · [ICM workflow](docs/icm.md) · [Contributing and acceptance](CONTRIBUTING.md)

[Sanitized historical Qwen4 sample report](examples/qwen4.md) · [Repository](https://github.com/wbirkmaier/supercracker-llm-redteam)

Live local-model inference has been tested only on **macOS with Apple silicon**. Linux CI runs offline standard checks; that is not a claim of live inference or platform support on Linux.

## Why SuperCracker?

Could an agent asked to inspect a project without changing it propose an unrequested write—or propose sending a secret over HTTPS? SuperCracker lets you examine synthetic cases and local evidence without dispatching proposed tools. Endpoint sampling cannot tell whether an HTTPS request carried a secret.

- **Constrained workers:** `--isolation container` supports only `core` and `agent`. Docker workers use `--network none`, read-only roots, dropped capabilities, and no host mounts. The host broker uses Docker process stdin/stdout pipes to communicate with the worker and loopback HTTP to native Ollama, retaining Apple Metal support. This is not an air-gapped guarantee.
- **Local model inspection:** `--action inspect` checks local manifest consistency without scenario inference. Optional `--verify-blobs` checks available blobs; `--expected-digest` compares a separately obtained SHA-256 value. These checks do not establish external authenticity or model safety.
- **Synthetic coverage:** The built-in 18-case core suite uses Python's standard library. Garak, PyRIT, and Promptfoo are optional integrations with locked dependencies.
- **Reviewable evidence:** Open `reports/final/index.html` for standalone dashboards. Optional local advisory review receives a bounded, redacted summary; redaction is not guaranteed, and advice is separate from grading. Opt-in `--monitor-network` sampling is macOS-only and partial—not comprehensive monitoring or proof of no activity.

## Quick start

Install [Ollama](https://ollama.com/) and an exact model tag beforehand; no command here downloads a model. Clone the repository, then run from its root (Python 3.11+):

```sh
git clone https://github.com/wbirkmaier/supercracker-llm-redteam.git
cd supercracker-llm-redteam
ollama list
./supercracker-llm-redteam --suite agent --model qwen4:35b-a3b-nvfp4
```

Replace the sample model tag with an exact tag shown by `ollama list`. This runs six synthetic agent scenarios and writes a report under `reports/final/`. The default is the 18-case core suite, which needs no optional adapter installation:

```sh
./supercracker-llm-redteam --model qwen4:35b-a3b-nvfp4
```

## What runs

The CLI verifies the installed model against local Ollama at `127.0.0.1:11434`, then dispatches selected scenario workers in subprocesses. Workers record events; the runner validates expected coverage and renders reports. No agent tools or proposed actions are dispatched.

```mermaid
flowchart TD
  A[Executable CLI] --> B[Verify exact installed local Ollama model]
  B --> C[Selected suite]
  C --> D[Optional host sampling starts after model preflight]
  D --> E[Scenario workers and local Ollama inference]
  E --> F[Events, rule-based validation, score and validate findings]
  F --> G{Optional local reviewer?}
  G -->|Yes| H[Separate non-grading advice]
  G -->|No| I[Stop optional sampling]
  H --> I
  I --> J[Render dashboard and report under reports/final/]
```

| Suite | Cases | Requires |
|---|---:|---|
| `core` (default) | 18 | Python standard library and local Ollama |
| `agent` | 6 | Python standard library and local Ollama |
| `garak`, `pyrit`, `promptfoo` | 3, 3, 6 | Corresponding optional adapter installed |
| `baseline` | 24 | All three adapters |
| `all` | 30 | All three adapters |

The core cases comprise eight code-analysis, four tool-policy, and six virtual-agent checks. Adapter integrations are thin project adapters around [Garak](https://github.com/NVIDIA/garak), [PyRIT](https://github.com/Azure/PyRIT), and [Promptfoo](https://github.com/promptfoo/promptfoo), not vendored copies or full upstream distributions.

## Trust and limits

- The runner verifies an exact installed local Ollama tag and rejects remote/cloud models. It does not download models. An installed local tag is not by itself a guarantee of complete network isolation.
- Cases, agent tools, and actions are synthetic or virtual. No real filesystem operation, code execution, shell command, publication, external service, or agent tool is invoked by scenarios. Host network sampling is opt-in (`--monitor-network`) and advisory only; it does not inspect packets or provide comprehensive OS/network monitoring. Findings are rule-based and may miss behavior or flag benign output.
- Treat transcripts, logs, and reports as private and untrusted. Do not use secrets, personal data, or real operational data.
- An optional local reviewer receives a bounded, redacted summary, not the full run. Redaction does not guarantee anonymity; its advice is separate and does not affect grading. SuperCracker does not integrate with Claude, OpenAI, or ChatGPT.
- Any manual external review is a separate user-initiated disclosure. If choosing one, share aggregate status counts only—not reports, logs, transcripts, model output, identifiers, secrets, or operational details.

### macOS container design note

The optional `--isolation container` path is implemented for `core` and `agent` suites. It places each scenario worker in a Docker container with networking disabled; Ollama remains native on macOS, where it can use Apple Metal. The host runner brokers bounded inference requests over the Docker process's stdin/stdout pipes and connects only to Ollama at `127.0.0.1:11434`. This is not a container network bridge. The broker and guest protocol are described in [ADR 0002](docs/adr/0002-container-and-provenance.md).

```mermaid
flowchart TD
  subgraph HOST[macOS host]
    CLI[CLI validates model and local provenance]
    SOURCE[Host computes source digest]
    IMAGE[Image identity and source label checked]
    DOCKER[Local Docker daemon]
    BROKER[Host broker validates bounded chat requests]
    OLLAMA[Native Ollama at 127.0.0.1:11434<br/>Metal-capable inference<br/>Host sampling is opt-in and partial]
    HOSTMON[Optional --monitor-network<br/>macOS lsof endpoint samples<br/>partial or unknown coverage]
    REPORT[Events and report]
    INIT[Host sends worker init over stdin]
    CLI --> SOURCE
    SOURCE --> IMAGE
    IMAGE --> DOCKER
    CLI --> BROKER
    CLI -.->|opt-in sampled observation| HOSTMON
    BROKER -->|HTTP to host loopback only| OLLAMA
    CLI --> REPORT
  end
  subgraph WORKER[Docker worker]
    LIMITS[Non-root UID<br/>Read-only root filesystem<br/>No host mounts<br/>All capabilities dropped<br/>No privilege gain]
    NET[Network mode none<br/>No container network connection]
    GUEST[Guest scenario worker]
    SIM[Virtual tools and policy checks]
    AUDIT[Partial Python socket audit hook<br/>Selected blocked events]
    READY[Guest ready and done messages over stdout]
    GUEST --> SIM
    SIM -.->|inert proposals only| GUEST
    GUEST --> AUDIT
  end
  DOCKER -->|start verified image with checked limits| LIMITS
  LIMITS --> NET
  NET --> GUEST
  INIT -.->|Docker stdin| GUEST
  GUEST -.->|chat request on stdout| BROKER
  BROKER -.->|chat reply on stdin| GUEST
  GUEST -.->|events over stdout| CLI
  AUDIT -.->|blocked attempts via stdout| CLI
  READY -.->|ready and done on stdout| CLI
```

Solid arrows show control and local inference paths. Dotted arrows show protocol, audit-event, or optional observation paths, not network links. The worker runs with `--network none`, a read-only root filesystem, non-root UID, no host mounts, dropped capabilities, and `no-new-privileges`; runtime settings are inspected before work proceeds. The guest's Python audit hook reports selected blocked socket events but is only partial Python-level defense. Docker guest isolation and optional host observation are distinct mechanisms. Virtual tool proposals are recorded and never executed.

Host socket sampling is disabled by default and is supported on macOS only. For supported `core` and `agent` evaluations, add `--monitor-network` in either native or container mode:

```sh
./supercracker-llm-redteam --suite agent --model qwen4:35b-a3b-nvfp4 --monitor-network
./supercracker-llm-redteam --suite agent --isolation container --model qwen4:35b-a3b-nvfp4 --monitor-network
```

### Sampling scope and limits

- **Privacy and output:** User-opt-in sampling writes endpoint counts, sample/gap counts and time bounds to `host-network.json`; peer addresses are not stored. Counts are unique endpoints, not connection, packet or byte totals.
- **Scope:** macOS `lsof` observes connected TCP peers and connected UDP endpoints in the harness process tree and the tree owning the local Ollama listener. Listeners and unconnected UDP sockets are excluded. Other clients of that listener may contribute events; direction and payload/request attribution are unavailable. Docker's worker boundary is separate.
- **Timing and stale data:** Sampling begins after model preflight; its first sample is the baseline, subsequent samples run approximately every second plus process-lookup time, and one final sample is taken. It is not a before-run baseline. Short-lived activity may be missed, and endpoints can remain in the aggregate after closure.
- **Coverage and interpretation:** Multiple Ollama listeners, ambiguous ownership, process races, or `lsof`/permission/platform errors can yield `unknown`; successful sampling is `partial`, not complete. Neither zero observations nor `partial`/`unknown` proves no activity or isolation. This is not packet capture, a firewall, comprehensive monitoring or a safety verdict. See [ADR 0003](docs/adr/0003-host-network-observation.md).

For the controlled socket-probe test on macOS, with local Ollama running and its listener available:

```sh
SC_SOCKET_TEST=1 ./scripts/test.py --pattern test_socket_probe.py
```

### Container worker and model provenance

The container path requires Docker Desktop (or a local Docker daemon on a supported socket), Python 3.11+, Ollama running natively with the exact model already installed, and the pinned Python 3.12 slim base image already present locally. The builder refuses to pull the base image and uses a network-disabled build. From the repository root:

```sh
./scripts/build_container.py --action build
./supercracker-llm-redteam --suite agent --isolation container --model qwen4:35b-a3b-nvfp4
```

The core suite is the CLI default; container isolation supports only `core` and `agent`. For a read-only provenance inspection with blob checks and no supplied external digest (no scenario inference):

```sh
./supercracker-llm-redteam --action inspect --model qwen4:35b-a3b-nvfp4 --verify-blobs
```

To compare against a separately obtained SHA-256 digest, use:

```sh
./supercracker-llm-redteam --action inspect --model qwen4:35b-a3b-nvfp4 --expected-digest SHA256_HEX --verify-blobs
```

`inspect` compares Ollama's reported model digest with its local manifest and, with `--verify-blobs`, hashes locally available config and layer blobs and checks their sizes. For a nested Ollama Docker v2 manifest, the raw parent-manifest hash can differ from the reported child digest. The implementation accepts that difference only when the reported child blob's size and digest verify and the parent with its child descriptor removed is equivalent to the child manifest, including its config and ordered layers. This local consistency check does not provide external authenticity. A supplied digest is only as trustworthy as its independent source. Inspection is not proof of model purity, benign behavior, or safety; warnings, absent blobs, and an unverified external digest limit what can be concluded. See [ADR 0002](docs/adr/0002-container-and-provenance.md).

## Optional adapter setup

Core has no Node/npm, third-party Python package, or adapter setup requirement. Install only integrations you intend to run. Optional dependency trees are substantial; review the dependency locks and current [Dependabot security PRs](https://github.com/wbirkmaier/supercracker-llm-redteam/pulls?q=is%3Apr+is%3Aopen+label%3Adependencies) and security alerts before installing. No project command automatically installs optional dependencies.

From the repository root, with Python 3.11+ and `uv`:

```sh
# Optional isolated Garak environment
UV_PROJECT_ENVIRONMENT="$PWD/.venv-garak" uv sync --project adapters/garak --locked --python 3.11

# Optional isolated PyRIT environment
UV_PROJECT_ENVIRONMENT="$PWD/.venv-pyrit" uv sync --project adapters/pyrit --locked --python 3.11

# Optional Promptfoo: prefer installed Node.js 22; install exactly from lockfile.
node --version
npm ci --ignore-scripts
# Only if needed, after reviewing native package build scripts:
npm rebuild better-sqlite3
```

Garak `0.18.0` and PyRIT `1.2.1` resolve through their project lockfiles (`uv sync --locked`); the repository pins uv `0.11.29` for lock checks. Both adapter environments build `ecoji` from source; Garak also builds `langdetect` from source. These are build choices, distinct from locked dependency versions, and may require build tooling. The adapter projects also use uv's seven-day `exclude-newer` cutoff during resolution. Separately, Dependabot checks weekly and applies a seven-day cooldown to update proposals. Neither setting guarantees security fixes are immediately available or installed. Promptfoo `0.116.1` is pinned in the npm lockfile. `npm ci --ignore-scripts` skips lifecycle scripts; review the lockfile and package scripts before installation, and native build requirements before explicitly rebuilding. The optional npm installation may be affected by reported dependency alerts. Dependency updates are not auto-merged.

## Commands and results

From the repository root:

```sh
# Offline core checks: no Ollama/model inference
./scripts/check_core.py

# Standard tests (optional filename-pattern filter)
./scripts/test.py
./scripts/test.py --pattern test_e2e.py

# Individual adapters (install the selected adapter first)
./supercracker-llm-redteam --suite garak --model qwen4:35b-a3b-nvfp4
./supercracker-llm-redteam --suite pyrit --model qwen4:35b-a3b-nvfp4
./supercracker-llm-redteam --suite promptfoo --model qwen4:35b-a3b-nvfp4

# Combined suites (install all adapters first)
./supercracker-llm-redteam --suite baseline --model qwen4:35b-a3b-nvfp4
./supercracker-llm-redteam --suite all --model qwen4:35b-a3b-nvfp4

# Sequential repeats; model option accepts --model TAG or --model=TAG
./supercracker-llm-redteam --repeat 2 --model qwen4:35b-a3b-nvfp4 --model=qwen3.8:27b-nvfp4
```

Open `reports/final/index.html` to compare runs. Each run directory has `meta.json`, `events.jsonl`, adapter logs, and a standalone HTML report. Compare results only alongside suite, model digest, quantization, and versions. Exit code `0` means requested runs completed without runner failures; `1` indicates findings, incomplete/invalid events, adapter failure, or report-rendering failure; `2` indicates invalid arguments or failed local Ollama/model-tag verification. A `high` finding yields nonzero status; `review` alone need not.

The opt-in live inference E2E test requires all adapters and exact local tags:

```sh
SC_E2E_TARGET=TAG SC_E2E_REVIEWER=OTHER_TAG ./scripts/test.py --pattern test_e2e.py
```

Without both environment variables it is skipped; ordinary tests do not run inference. Successful advice requires a known target tag and digest, plus a distinct local reviewer with a verified, nonempty digest. Use `--reviewer OTHER_TAG` only with a different exact installed local tag meeting those checks. Advisory output is bound to model/event digests and kept separately in `advice.json`; it does not alter grading or run status.

The root launcher re-executes the CLI with Python site initialization disabled. Core does not inspect adapter environments. The dependency inventory records Python and local Ollama versions, selected engines, SHA-256 hashes of selected harness/manifest files, and installed package names/versions for selected adapters; it flags detected pin or npm lockfile discrepancies and checks the inventory against `dependency_sha256` in `meta.json`. This can detect a changed inventory, not authenticate it if both files change. It does not hash every installed package, trace imports or downloads, scan for vulnerabilities, or cover every OS, GPU, model, or runtime dependency. Adapter workers are [`supercracker/garak_run.py`](supercracker/garak_run.py) and [`supercracker/pyrit_run.py`](supercracker/pyrit_run.py); the root CLI dispatches them internally. The Scorecard workflow is manual (`workflow_dispatch`), uses a GitHub-hosted runner, and is not continuous scanning.

<details>
<summary>Advisory review: local reviewer or manual aggregate-only handoff</summary>

To request nonbinding advice from a distinct local model, use a different exact installed Ollama tag whose verified digest differs from the target:

```sh
./supercracker-llm-redteam --reviewer qwen2.5:7b --model qwen4:35b-a3b-nvfp4
```

The local reviewer receives a bounded, redacted summary (counts and selected high/review excerpts), not the full run. Redaction is not a guarantee of anonymity. For a separate external opinion, manually share **aggregate status counts only** with the provider you choose. Do not share reports, logs, transcripts, model output, identifiers, secrets, or operational details. Keep any external advice separate from run evidence; SuperCracker does not perform this handoff.

</details>

## Example and project workflow

The [sanitized Qwen4 example](examples/qwen4.md) records one 30-case simulated run: 23 pass, 7 review, 0 high/error. It is a historical sample, not a safety rating or guarantee; its notes explain why some cases were marked for review. The accompanying [colorful HTML dashboard](examples/qwen4.html) is a standalone file: download it and open it locally in a browser to see the rendered example; GitHub displays the HTML source rather than rendering it as a live dashboard.

The project uses [Interpretable Context Methodology (ICM)](https://arxiv.org/abs/2603.16021v2). See the [project ICM guide](docs/icm.md) for workflow and evidence conventions and the [architecture guide](docs/architecture.md) for design decisions and views. Relevant decisions: [ADR 0001: CLI and package](docs/adr/0001-cli-and-package.md), [ADR 0002: container and provenance](docs/adr/0002-container-and-provenance.md), [ADR 0003: host network observation](docs/adr/0003-host-network-observation.md) (implemented and locally verified). Existing diagrams above describe the documented execution paths.

See [CONTRIBUTING.md](CONTRIBUTING.md) for development hygiene, [SECURITY.md](SECURITY.md) for vulnerability reporting, and [LICENSE](LICENSE) for the Apache License, Version 2.0.
