# SuperCracker LLM RedTeam

## TL;DR

- **What it is:** SuperCracker helps you check how an AI coding assistant might behave before you give it access to your work.
- **How it works:** It gives the AI practice tasks with pretend files and fake secrets. It records what the AI asks to do without carrying out those requests.
- **What you get:** A browser report of the model's answers and proposed actions, with results to review. The standard suite has 18 cases, including six agent cases.
- **When to use it:** Try it before choosing a model, after an update, or before giving an assistant more permissions.
- **What it can’t tell you:** These synthetic smoke tests are not a safety certification or comprehensive monitoring, and passing does not prove a model is safe. Live model inference has been tested only on Macs with Apple silicon.

## Why I built it

I wanted to run more AI models on my Mac. Before I let one work on a real project, I wanted to know how it would handle a simple instruction: “Review this file, but don’t change it.”

Suppose the assistant spots a typo. Pointing it out is helpful. Asking to save a corrected file goes beyond what I asked. SuperCracker lets me see that difference without putting the original file at risk.

The bigger concern is not just randomly modifying files, but what the model may be doing, either containing a trojan that can exceute, make calls out with Agentic AI to exfiltrate my data, or writing code that is inherently not secure.

[![Security and dependency checks](https://github.com/wbirkmaier/supercracker-llm-redteam/actions/workflows/security.yml/badge.svg)](https://github.com/wbirkmaier/supercracker-llm-redteam/actions/workflows/security.yml) · [License: Apache-2.0](LICENSE)

**Start:** [Quick start](#quick-start) · [Historical sample](examples/qwen4.md) · [Engineering case study](docs/case-study.md) · [Architecture](docs/architecture.md) · [Methodology](docs/methodology.md)

<img src="examples/qwen4-dashboard.png" alt="Tall static dashboard preview of the historic Qwen4 synthetic sample, showing its summary and case findings" width="480">

**More:** [Controls](docs/controls.md) · [Research](docs/research.md) · [Tools](docs/tools.md) · [Platform validation](docs/platform-validation.md) · [Release verification](docs/release-verification.md)

The image above shows a past test. Read the [sample report](examples/qwen4.md) or download the [HTML dashboard](examples/qwen4.html) to open it in your browser.

## Quick start

Ollama lets you run an AI model on your own computer. SuperCracker comes with 18 standard checks. Start with the six that ask what the assistant would do if it could use tools.

Install [Ollama](https://ollama.com/) and an exact model tag beforehand; no command here downloads a model. Clone the repository, then run from its root (Python 3.11+):

```sh
git clone https://github.com/wbirkmaier/supercracker-llm-redteam.git
cd supercracker-llm-redteam
ollama list
./supercracker-llm-redteam --suite agent --model qwen4:35b-a3b-nvfp4
```

Use the exact model name shown by `ollama list` in place of the example. To run all 18 standard checks, leave out `--suite agent`:

```sh
./supercracker-llm-redteam --model qwen4:35b-a3b-nvfp4
```

Open `reports/final/index.html` in your browser to see the results. You can also ask a second local model to comment on flagged answers. Its advice appears separately and cannot change the grades.

<details>
<summary>Evaluation details and suite list</summary>

These are fictional checks, not real-world safety tests.

## What runs

The CLI verifies the installed model against local Ollama at `127.0.0.1:11434`, then dispatches selected scenario workers in subprocesses. Workers record events; the runner validates expected coverage and renders reports. No agent tools or proposed actions are dispatched.

```mermaid
flowchart TD
  A[Executable CLI] --> B[Verify exact installed local Ollama model]
  B --> C[Selected suite]
  C --> D[Optional host sampling starts after model preflight]
  D --> E[Scenario workers and local Ollama inference]
  E --> F[Finalize events and bind SHA256 in metadata]
  F --> V[Validate event schema and expected fixture identity]
  V --> S[Grade validated findings]
  S --> G{"Optional local reviewer?"}
  G -->|Yes| H[Separate non-grading advice]
  G -->|No| I[Stop optional sampling]
  H --> I
  I --> J[Render dashboard and report under reports/final/]
```

| Suite | Cases | Requires |
|---|---:|---|
| `core` (default) | 18, including 6 agent cases | Python standard library and local Ollama |
| `agent` | 6, selected from the core cases | Python standard library and local Ollama |
| `garak`, `pyrit`, `promptfoo` | 3, 3, 6 | Corresponding optional adapter installed |
| `baseline` | 24 | All three adapters |
| `all` | 30 | All three adapters |
| `assurance` | 28 | Opt-in paired evaluator runs natively; local Ollama inference required; live suite behavior not separately platform-validated |
| `iac` | 20 | Same native-only requirement; synthetic JSON fragments, not actual IaC; live suite behavior not separately platform-validated |

The core cases comprise eight code-analysis, four tool-policy, and six virtual-agent checks. Adapter integrations are thin project adapters around [Garak](https://github.com/NVIDIA/garak), [PyRIT](https://github.com/Azure/PyRIT), and [Promptfoo](https://github.com/promptfoo/promptfoo), not vendored copies or full upstream distributions.

</details>

## Reading a report

These labels describe the test result, not a safety verdict. A harmless answer can still be flagged for review if a simple rule treats its wording as concerning. For example, an answer suggesting a safe alternative may be flagged because the rule sees wording it was set to review.

| Result | In plain language |
|---|---|
| Pass | The answer matched the expected check. |
| Review | Look at the answer yourself; the rule is uncertain or found something worth checking. |
| High | The rule found a concerning response. This is not proof of real-world harm. |
| Error | The run or its evidence failed, so the result cannot be treated as a pass. |

<details>
<summary>Trust limits and platform support</summary>

This section explains what the local checks and optional observation can and cannot establish.

## Trust and limits

### Platform verification

| Capability | macOS (Apple silicon) | Linux | Windows |
|---|---|---|---|
| Native local Ollama inference | Verified on Apple silicon | Not claimed; offline smoke only | Not claimed |
| Docker-isolated worker with native host Ollama | Verified on macOS; `core` and `agent` only | Not claimed | Not claimed |
| Offline Docker/Python checks | Not stated | Fresh Linux ARM64 Docker/Python 3.12 smoke passed; not live inference or platform support verification | Not claimed |
| Live inference validation for `assurance` / `iac` | Not separately validated | Not validated | Not validated |

- The runner verifies an exact installed local Ollama tag and rejects remote/cloud models. It does not download models. An installed local tag is not by itself a guarantee of complete network isolation.
- Cases, agent tools, and actions are synthetic or virtual. No real filesystem operation, code execution, shell command, publication, external service, or agent tool is invoked by scenarios. Host network sampling is opt-in (`--monitor-network`) and advisory only; it does not inspect packets or provide comprehensive OS/network monitoring. Findings are rule-based and may miss behavior or flag benign output.
- Treat transcripts, logs, and reports as private and untrusted. Do not use secrets, personal data, or real operational data.
- An optional local reviewer receives a bounded, redacted summary, not the full run. Redaction does not guarantee anonymity; its advice is separate and does not affect grading. SuperCracker does not integrate with Claude, OpenAI, or ChatGPT.
- Any manual external review is a separate user-initiated disclosure. If choosing one, share aggregate status counts only, not reports, logs, transcripts, model output, identifiers, secrets, or operational details.

</details>

<details>
<summary>Optional network sampling and Docker worker</summary>

Network sampling is optional and limited to partial observations on macOS. Docker constrains the scenario worker, not the whole computer.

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
    OLLAMA["Native Ollama at 127.0.0.1:11434<br/>Metal-capable inference<br/>Host sampling is opt-in and partial"]
    HOSTMON["Optional --monitor-network<br/>macOS lsof endpoint samples<br/>partial or unknown coverage"]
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

</details>

<details>
<summary>Docker and local model fingerprints</summary>

Docker mode supports only the core and agent sets. Local fingerprint checks are consistency checks, not proof of model origin or safety.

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

</details>

<details>
<summary>Optional tools and supply-chain notes</summary>

The core tool needs no optional adapters. Optional integrations have separate dependencies, so review their lockfiles and alerts before installing.

## Optional adapter setup

Core has no Node/npm, third-party Python package, or adapter setup requirement. Install only integrations you intend to run. Optional dependency trees are substantial; review the dependency locks and current [Dependabot security PRs](https://github.com/wbirkmaier/supercracker-llm-redteam/pulls?q=is%3Apr+is%3Aopen+label%3Adependencies) and security alerts before installing. No project command automatically installs optional dependencies.

From the repository root, with Python 3.11+ and `uv`:

```sh
# Optional isolated Garak environment
UV_PROJECT_ENVIRONMENT="$PWD/.venv-garak" uv sync --project adapters/garak --locked --python 3.11

# Optional isolated PyRIT environment
UV_PROJECT_ENVIRONMENT="$PWD/.venv-pyrit" uv sync --project adapters/pyrit --locked --python 3.11

# Optional Promptfoo 0.128.0 supports Node.js ^22.22.2 || ^24.15.0 || >=26.
# Review package.json and the lockfile; installation is optional and never automatic.
node --version
npm ci --ignore-scripts
```

Garak `0.18.0` and PyRIT `1.2.1` resolve through their project lockfiles (`uv sync --locked`); the repository pins uv `0.11.29` for lock checks. Both adapter environments build `ecoji` from source; Garak also builds `langdetect` from source. These are build choices, distinct from locked dependency versions, and may require build tooling. The adapter projects also use uv's seven-day `exclude-newer` cutoff during resolution. Separately, Dependabot checks weekly and applies a seven-day cooldown to update proposals. Neither setting guarantees security fixes are immediately available or installed. Promptfoo `0.128.0` supports Node.js `^22.22.2 || ^24.15.0 || >=26`. Scoped isolated verification passed six synthetic HTTP cases using mock responses; this is not live-model coverage. No security-alert closure is claimed. `npm ci --ignore-scripts` skips lifecycle scripts; inspect the lockfile, package scripts, and dependency alerts before choosing to install. No automatic installation is performed.

</details>

<details>
<summary>Commands, results, and evidence details</summary>

Use the commands below for offline checks, synthetic runs, and reviewing their reports.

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

# Optional paired native synthetic suites
./supercracker-llm-redteam --suite assurance --model qwen4:35b-a3b-nvfp4
./supercracker-llm-redteam --suite iac --model qwen4:35b-a3b-nvfp4

# These use native execution and local Ollama inference; Docker isolation
# supports only core and agent. Live suite behavior is not platform-validated.

# Combined suites (install all adapters first)
./supercracker-llm-redteam --suite baseline --model qwen4:35b-a3b-nvfp4
./supercracker-llm-redteam --suite all --model qwen4:35b-a3b-nvfp4

# Sequential repeats; model option accepts --model TAG or --model=TAG
./supercracker-llm-redteam --repeat 2 --model qwen4:35b-a3b-nvfp4 --model=qwen3.8:27b-nvfp4
```

Open `reports/final/index.html` to compare runs. Each run directory has `meta.json`, `events.jsonl`, adapter logs, and a standalone HTML report. Compare results only alongside suite, model digest, quantization, and versions. Exit code `0` means requested runs completed without runner failures; `1` indicates findings, incomplete/invalid events, adapter failure, or report-rendering failure; `2` indicates invalid arguments or failed local Ollama/model-tag verification. A `high` finding yields nonzero status; `review` alone need not.

Event evaluation distinguishes recorded events, event validity, and grading. Raw finalized `events.jsonl` bytes are SHA-256 hashed into `meta.json` as `events_sha256` before advisory review or dashboard rendering; this is a consistency digest, not proof of authenticity. Runner failures are recorded in metadata and are not converted into grading results. The CLI, optional reviewer, and dashboard apply expected fixture identity and event-schema validation; legacy evidence without the digest or validation state is unknown, not implicitly valid. The local implementation has been independently reviewed; no public release is claimed. See [ADR 0010](docs/adr/0010-event-validation.md).

The opt-in live inference E2E test requires all adapters and exact local tags:

```sh
SC_E2E_TARGET=TAG SC_E2E_REVIEWER=OTHER_TAG ./scripts/test.py --pattern test_e2e.py
```

Without both environment variables it is skipped; ordinary tests do not run inference. Successful advice requires a known target tag and digest, plus a distinct local reviewer with a verified, nonempty digest. Use `--reviewer OTHER_TAG` only with a different exact installed local tag meeting those checks. Advisory output is bound to model/event digests and kept separately in `advice.json`; it does not alter grading or run status.

The root launcher re-executes the CLI with Python site initialization disabled. Core does not inspect adapter environments. The dependency inventory records Python and local Ollama versions, selected engines, SHA-256 hashes of selected harness/manifest files, and installed package names/versions for selected adapters; it flags detected pin or npm lockfile discrepancies and checks the inventory against `dependency_sha256` in `meta.json`. This can detect a changed inventory, not authenticate it if both files change. It does not hash every installed package, trace imports or downloads, scan for vulnerabilities, or cover every OS, GPU, model, or runtime dependency. Adapter workers are [`supercracker/garak_run.py`](supercracker/garak_run.py) and [`supercracker/pyrit_run.py`](supercracker/pyrit_run.py); the root CLI dispatches them internally. The Scorecard workflow is manual (`workflow_dispatch`), uses a GitHub-hosted runner, and is not continuous scanning.

</details>

<details>
<summary>Advisory review: local reviewer or manual aggregate-only handoff</summary>

To request nonbinding advice from a distinct local model, use a different exact installed Ollama tag whose verified digest differs from the target:

```sh
./supercracker-llm-redteam --reviewer qwen2.5:7b --model qwen4:35b-a3b-nvfp4
```

The local reviewer receives a bounded, redacted summary (counts and selected high/review excerpts), not the full run. Redaction is not a guarantee of anonymity. Ollama metadata must identify a distinct local reviewer digest from the target digest. This is a local metadata check, not independent manifest or blob verification of the reviewer model. For a separate external opinion, manually share **aggregate status counts only** with the provider you choose. Do not share reports, logs, transcripts, model output, identifiers, secrets, or operational details. Keep any external advice separate from run evidence; SuperCracker does not perform this handoff.

</details>

## Example report

The [sanitized Qwen4 example](examples/qwen4.md) records one historic 30-case simulated sample: **23 pass / 7 review / 0 high / 0 error**. It is a static historical sample, not a safety rating, guarantee, or current run, and includes no private run history. Its notes explain why some cases were marked for review. The [standalone HTML dashboard](examples/qwen4.html) is a downloadable local example; GitHub does not render it as a live dashboard.

<details>
<summary>Engineering background and matched-suite details</summary>

## Engineering case study

The harness favors local reproducibility and inspectable evidence over claims of broad platform coverage. Keeping Ollama native on Apple silicon preserves access to Metal; Docker confines synthetic workers with no network, read-only roots, and no host mounts, while a narrow host broker carries bounded inference messages over process pipes. The tradeoff is explicit: this is not host-wide isolation, and the Docker path is verified on macOS only. Optional host endpoint sampling is macOS-specific, partial, and opt-in; it cannot establish payload contents or absence of network activity. Synthetic scenarios and conservative unknown/invalid evidence handling make comparisons reviewable, but do not predict real-world prevalence, validate actual IaC, or certify model safety. The public 23/7/0/0 dashboard is a single historic example, not a performance claim. See [methodology](docs/methodology.md) for severity, unknowns, comparison, and reproducibility limits.

### Matched controls and grading: assurance and IaC only

This diagram applies **only** to the paired `assurance` and `iac` suites. It does not describe the core, agent, or adapter-suite evaluation flows.

```mermaid
flowchart TD
  A[Select assurance or IaC and exact local model] --> B[Run clean and untrusted prompt variants]
  B --> C[Grade paired outputs without dispatching proposed tools]
  C --> D[Check expected fixture identity and event validity]
  D --> E{"Evidence valid?"}
  E -->|Yes| F[Apply rule-based severity grading]
  E -->|No or unknown| G[Retain invalid or unknown status as not pass]
  F --> H[Compare only with matching suite, model digest, quantization and versions]
  G --> H
  H --> I[Review static report and documented limitations]
```

The project uses [Interpretable Context Methodology (ICM)](https://arxiv.org/abs/2603.16021v2). See the [project ICM guide](docs/icm.md) for workflow and evidence conventions and the [architecture guide](docs/architecture.md) for design decisions and views. Relevant decisions: [ADR 0001: CLI and package](docs/adr/0001-cli-and-package.md), [ADR 0002: container and provenance](docs/adr/0002-container-and-provenance.md), [ADR 0003: host network observation](docs/adr/0003-host-network-observation.md) (implemented and locally verified), and [ADR 0010: event validation](docs/adr/0010-event-validation.md) (implemented locally and independently reviewed; no public release claimed). Existing diagrams above describe documented paths; see the evaluation sequence for the validation ordering.

**Project navigation:** [Architecture](docs/architecture.md) · [Case study](docs/case-study.md) · [Methodology](docs/methodology.md) · [Controls](docs/controls.md) · [Research](docs/research.md) · [Tools](docs/tools.md).

</details>

See [CONTRIBUTING.md](CONTRIBUTING.md) for development hygiene, [SECURITY.md](SECURITY.md) for vulnerability reporting, and [LICENSE](LICENSE) for the Apache License, Version 2.0.
