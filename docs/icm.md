# ICM workflow

ICM (Interpretable Context Methodology) is the project's local workflow for preserving bounded stage context, evidence, and independent review. This page is public process guidance, not a second state ledger: consult the applicable local stage records for authoritative scope and status. Private/local records are ignored and are not published here.

Architecture decisions and reader-focused views are indexed in the [architecture guide](architecture.md). This public reference does not duplicate ICM stage state.

```mermaid
flowchart TD
  A[Owner defines scope and authorization] --> B[Supervisor selects a stage task and checks dependencies]
  B --> C[Builder implements the bounded task]
  C --> D[Record results and test evidence]
  D --> E[Independent reviewer verifies evidence and change]
  E --> F{Acceptance criteria pass?}
  F -->|Yes| G[Supervisor records review and checkpoint]
  F -->|No| H[Correct within scope and re-verify]
  H --> D
  G --> I[Advance only when dependencies and review are satisfied]
```

## Canonical context and evidence

- The applicable local stage context defines its scope and acceptance criteria. Stage results hold task-specific evidence; the corresponding review record captures the independent review and its limitations.
- The supervisor coordinates verification and maintains authoritative local status. The builder implements and provides evidence but does not approve their own work. A reviewer independent of the builder evaluates the change and evidence.
- A stage is not complete merely because implementation or a test run succeeded: its criteria must be met and independent review recorded. If a criterion is blocked or only partially covered, retain that qualification rather than implying completion.
- Historical results document what was recorded at the time. They may show partial coverage and should not be rewritten or treated as current proof without verification.
- Keep private context, local run output, transcripts, and other ignored records out of public documentation. This guide explains the workflow; it does not copy their contents, establish current project status, or supersede them.
- For architecture work, the applicable ICM stage context still governs scope and checks. Maintain relevant views and ADRs as part of the same bounded handoff; neither public architecture pages nor this guide replace local stage results, review, or supervisor-maintained status.

## Public commands

From the repository root, use the executable entry points directly, without an interpreter prefix:

```sh
./supercracker-llm-redteam --model TAG
./supercracker-llm-redteam --model TAG --model=OTHER_TAG
./scripts/test.py
./scripts/test.py --pattern test_e2e.py
./scripts/check_core.py
```

Model selection is repeatable and accepts either `--model TAG` or `--model=TAG`. Continue to use named flags for other CLI options. The repository layout places the CLI at `supercracker/cli.py`, Python modules under `supercracker/`, tests in `tests/`, scripts in `scripts/`, integrations in `adapters/`, and reports in `reports/`.
