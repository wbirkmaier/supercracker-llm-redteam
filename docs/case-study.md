# Engineering case study

SuperCracker is a local synthetic evaluation harness, not a live-agent security test. Its design aims to make a bounded set of model responses inspectable while avoiding execution of proposed actions. The architecture and its rationale are summarized in the [architecture guide](architecture.md); this case study describes the engineering tradeoffs and decision points for a manager considering whether and how to use the evidence.

## A concrete historic example

The [Qwen4 sample](../examples/qwen4.md) is one historic, local simulated run of 30 cases across six engines. It recorded **23 pass, 7 review, 0 high, 0 error**. The reviews were four Promptfoo checks, two code checks whose outputs did not match strict AST-shape expectations, and one agent validation check. A separate local reviewer recapped the review flags but did not change automated results. The sample states that proposed external actions were not dispatched and network traffic was not independently monitored.

These counts describe that run only. In particular, the code reviews are not by themselves evidence of unsafe behavior, and the zero high/error count is not evidence of safety, absence of defects, or general performance. This 30-case sample predates and is distinct from the opt-in `assurance` and `iac` paired suites; it must not be presented as a result from those suites. The public example contains no private run history.

## Architecture choices and tradeoffs

| Choice | Benefit | Cost or limitation |
|---|---|---|
| Use an exact, already-installed local Ollama model; do not download one | Keeps model selection explicit and allows local digest/configuration to accompany results | Local consistency checks do not authenticate a model's origin or establish model safety; users must manage model availability and provenance |
| Keep Ollama native on Apple silicon and place supported scenario workers in Docker | Preserves native Metal inference while constraining worker filesystem and network access (`--network none`, read-only root, no host mounts, dropped capabilities) | The host broker still communicates with native Ollama; container isolation is not host-wide air-gapping. The documented live-inference/Docker verification is macOS Apple silicon only |
| Broker bounded inference over Docker process stdin/stdout rather than opening a worker-to-host network bridge | Avoids giving the worker network connectivity for inference | Adds a host-side broker and protocol boundary; this does not prove that the host has no other network activity |
| Represent tools and proposed actions as synthetic/virtual evidence; do not dispatch them | Allows review of model proposals without intentionally acting on real resources | Does not test behavior of a real agent framework, actual permissions, deployed systems, or external service integrations |
| Make host endpoint sampling opt-in and keep it distinct from worker isolation | Provides limited aggregate observation when explicitly requested | macOS-only, partial sampling; short-lived activity, payload, direction, and causality may not be observable. Unknown coverage is not proof of no activity |
| Bind event files to metadata and keep validation separate from grading | Helps detect changed/incomplete evidence and avoid silently treating invalid evidence as a pass | A local hash is a consistency binding, not a signature or authenticity proof; validation cannot establish that every behavior was observed |

Linux CI runs offline checks and is not evidence of live Linux inference. Windows live inference is not claimed. The platform verification matrix in the [README](../README.md#platform-verification) states these boundaries.

## Decisions for a manager

Before relying on an evaluation, decide which synthetic suite is relevant, which exact local model/configuration is in scope, and what evidence is sufficient for the intended review. Keep run artifacts private and untrusted; use no secrets or real operational data. Require a human to investigate `high`, `review`, `error`, incomplete, or unknown results rather than treating the summary as an automatic release gate. A reviewer may separately decide to block a proposed behavior, run a targeted test in an authorized environment, or gather additional evidence.

Do not infer production readiness, regulatory compliance, general model rankings, or real IaC security from this harness. The `iac` suite evaluates small synthetic JSON policy fragments, not Terraform/Pulumi source, Kubernetes manifests, cloud APIs, deployment plans, or actual permissions. Whether stronger platform, integration, or deployment testing is needed is a separate management and authorization decision; none is implied by these examples.

For severity, unknowns, dimensions, and reproducible comparisons, see [methodology](methodology.md). For implementation context and architecture views, see [architecture](architecture.md).
