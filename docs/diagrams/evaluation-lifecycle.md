# Evaluation lifecycle

```mermaid
stateDiagram-v2
    [*] --> Arguments
    Arguments --> ArgumentsRejected: invalid options - unsupported container suite - inspect with reviewer or monitor
    ArgumentsRejected --> [*]
    Arguments --> LocalTagCheck
    LocalTagCheck --> PreRunBlocked: Ollama unavailable or exact local tag absent
    PreRunBlocked --> [*]: exit 2 - no run directory
    LocalTagCheck --> RunCreated: exact tag accepted
    RunCreated: reports/final run directory created - meta.json initialized
    RunCreated --> ModelVerification
    ModelVerification --> PreflightBlocked: metadata unavailable, remote/cloud, or invalid
    PreflightBlocked: events.jsonl empty - failures in meta.json - dashboard best effort
    PreflightBlocked --> [*]
    ModelVerification --> ProvenanceInspection: verified local model
    ProvenanceInspection --> ProvenanceBlocked: provenance inspection blocked or failed
    ProvenanceBlocked: provenance.json when inspection returned - empty events - no adapters
    ProvenanceBlocked --> [*]
    ProvenanceInspection --> InspectOnly: action = inspect and provenance not blocked
    InspectOnly: empty events - zero expected cases - no adapter, reviewer or monitor
    InspectOnly --> [*]
    ProvenanceInspection --> EvaluationReady: action = evaluate and provenance not blocked
    EvaluationReady: dependencies.json recorded - optional monitor starts here
    EvaluationReady --> NativeExecution: isolation = native
    EvaluationReady --> ContainerExecution: isolation = container (core / agent only)
    NativeExecution: worker subprocess per engine - engine log - events.jsonl
    NativeGarakPyrit: dedicated venv Python - no -S flag
    NativeStdlibPromptfoo: current Python with -S
    ContainerExecution: sandbox validates isolation - broker rechecks model provenance - sandbox evidence
    NativeExecution --> NativeGarakPyrit: selected engine is garak or pyrit
    NativeExecution --> NativeStdlibPromptfoo: selected engine is promptfoo, code, tools or agent
    ContainerExecution --> MoreEngines: another selected engine
    MoreEngines --> NativeExecution: native engine
    MoreEngines --> ContainerExecution: container engine
    MoreEngines --> EventValidation: no more engines
    NativeExecution --> EventValidation: no more engines
    NativeGarakPyrit --> MoreEngines: engine finished
    NativeStdlibPromptfoo --> MoreEngines: engine finished
    NativeGarakPyrit --> EventValidation: last engine
    NativeStdlibPromptfoo --> EventValidation: last engine
    EventValidation: validate event schema - unique case names - exact expected coverage
    EventValidation --> EvaluationFailed: engine failure, high/error finding, or integrity failure
    EventValidation --> EvaluationComplete: no failures
    EvaluationFailed --> AdvisoryReview: optional reviewer supplied
    EvaluationFailed --> MonitoringStop: no reviewer - monitor enabled
    EvaluationFailed --> Finalized: no reviewer or monitor
    EvaluationComplete --> AdvisoryReview: optional reviewer supplied
    EvaluationComplete --> MonitoringStop: no reviewer - monitor enabled
    EvaluationComplete --> Finalized: no reviewer or monitor
    AdvisoryReview: native local advisory - writes advice.json - unavailable advice is non-grading
    AdvisoryReview --> MonitoringStop: monitor enabled
    AdvisoryReview --> Finalized: monitor disabled
    MonitoringStop: optional host-network.json - coverage may be partial or unknown - non-grading
    MonitoringStop --> Finalized
    Finalized: finalize meta.json - dashboard best effort - return status
    Finalized --> [*]
```

Run evidence, when produced, lives in `reports/final/<run-id>/`: `meta.json`, `provenance.json`, `dependencies.json`, `events.jsonl`, per-engine log, optional sandbox record, optional `advice.json`, and optional `host-network.json`. Native garak uses `.venv-garak/bin/python`; pyrit uses `.venv-pyrit/bin/python`; neither uses `-S`. Promptfoo, code, tools and agent use the current Python with `-S`. Provenance or model-verification blocks stop before adapters. Sandbox setup, broker, worker protocol, evaluation and cleanup faults are represented in its result/log and runner failures; blocked worker attempts are also recorded and prevent sandbox success. Dashboard rendering is best effort and may itself add a failure. Monitoring has unknown coverage when unavailable, and remains advisory rather than a grading signal.
