# Evaluation sequence

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as supercracker.cli
    participant Local as Local Ollama API
    participant Prov as supercracker.provenance
    participant Runner as Runner / evaluator
    participant Worker as supercracker.worker
    participant Sandbox as supercracker.sandbox (optional)
    participant Advisor as supercracker.advisory (optional)
    participant Monitor as host_monitor (optional)
    participant Evidence as Run evidence directory
    participant Dashboard as supercracker.dashboard

    User->>CLI: --model, suite, action, isolation, optional flags
    CLI->>Local: GET /api/tags
    alt unavailable or tag is not an exact installed local tag
        CLI-->>User: exit 2 - stop before run
    else accepted local tag
        CLI->>Runner: run_model(...)
        Runner->>Evidence: create private run directory - write meta.json
        Runner->>Local: GET /api/tags - POST /api/show
        alt unavailable, remote, cloud-tagged, or invalid metadata
            Runner->>Evidence: record failure in meta.json - empty events.jsonl
            Runner->>Dashboard: render run index (best effort)
            Runner-->>CLI: failures - no adapters
        else local model verified
            Runner->>Prov: inspect_model(model, digest, info, expected_digest, verify_blobs)
            Prov-->>Runner: status, warnings, blocked
            Runner->>Evidence: write provenance.json and bind SHA256 in meta.json
            alt provenance blocked or action is inspect
                Runner->>Evidence: write empty events.jsonl - expected cases = 0
                Note over Runner,Evidence: Inspect does not evaluate - provenance block also prevents adapters.
                Runner->>Dashboard: render (best effort)
                Runner-->>CLI: failures or inspection result - review_count = 0
            else evaluation proceeds
                Runner->>Evidence: write dependencies.json - bind SHA256 in meta.json
                opt --monitor-network
                    Runner->>Monitor: start after provenance - before adapters
                    Note over Monitor: Optional monitoring - advisory coverage only, not grading.
                end
                loop each selected engine, sequentially
                    alt isolation = native
                        alt engine = garak or pyrit
                            Runner->>Worker: own venv Python -m supercracker.worker
                            Note over Runner,Worker: garak uses .venv-garak/bin/python - pyrit uses .venv-pyrit/bin/python - no -S flag.
                        else stdlib or promptfoo engine
                            Runner->>Worker: current Python -S -m supercracker.worker
                            Note over Runner,Worker: -S is used for promptfoo, code, tools and agent adapters.
                        end
                        Worker->>Local: inference via local Ollama
                        Worker->>Evidence: append events.jsonl
                        Runner->>Evidence: write engine log
                    else isolation = container (core/agent only)
                        Runner->>Sandbox: run_engine(engine, model, directory, canary, timeout, digest)
                        Note over Sandbox: Validate local image and deny-by-default container - broker rechecks tag, digest and provenance before each chat.
                        Sandbox->>Local: loopback chat through broker
                        Sandbox->>Evidence: append events.jsonl - write sandbox record and engine log
                    end
                end
                Runner->>Evidence: finalize raw events.jsonl
                Runner->>Evidence: SHA256 finalized raw events - bind events_sha256 in meta.json
                Runner->>Evidence: validate expected fixture identity and event schema
                Runner->>Evidence: record validity, graded results, engine_stats and runner failures separately
                opt reviewer supplied (native local advisory only)
                    Runner->>Advisor: review(directory, reviewer, target)
                    Advisor->>Evidence: verify expected fixture identity, schema and events_sha256
                    Advisor->>Local: read local tags and model metadata for reviewer and target
                    Note over Advisor,Local: Require distinct Ollama-reported local digests - reviewer manifest and blobs are not independently verified.
                    Advisor->>Evidence: write advice.json - unavailable review warns, not grading
                end
                opt monitoring requested
                    Runner->>Monitor: stop after optional advisory review
                    Monitor->>Evidence: write host-network.json - bind SHA256 in meta.json
                end
                 Runner->>Dashboard: render final report index (best effort)
                 Dashboard->>Evidence: verify expected fixture identity and schema before rendering
                 Note over Dashboard: Paired report shows dimension counts and security regressions. Correctness regression counts are not currently calculated.
                 Runner-->>CLI: failures determine exit status - otherwise COMPLETE / COMPLETE WITH REVIEW
            end
        end
    end
```

Evidence paths are relative to the repository's `reports/final/<run-id>/` run directory. A run directory and initial `meta.json` are created before model/provenance checks; early blocked or inspect paths write `events.jsonl` and finalize metadata but do not create adapter evidence. Native garak and pyrit workers use their dedicated `.venv-garak/bin/python` and `.venv-pyrit/bin/python` interpreters without `-S`. Promptfoo, code, tools and agent workers use the current Python with `-S`. Monitoring is optional and starts only for evaluation after provenance, stopping after advisory review (or emergency cleanup). The sequence documents the locally implemented and independently reviewed behavior in ADR 0010; no public release is claimed. Recorded-event presence, validity, and graded findings are distinct; runner errors are metadata, not grades. The raw-event SHA-256 is a consistency digest, not authentication. Legacy evidence whose validation state or digest is absent is unknown, not assumed valid. Advisory review is optional, native-only local advice, and never changes event grading. Reviewer/target distinction uses Ollama-reported local model digests and does not independently verify the reviewer's manifest or blobs.
