# Paired-suite assurance view

This view describes the bounded synthetic evaluation and evidence path. Local implementation is under verification; the diagram is not proof of runtime behavior, broad security coverage, or permission to deploy.

```mermaid
flowchart TD
    A[Operator opts in to synthetic suite] --> B[Select fixed suite and versions]
    B --> C[Construct clean fixture prompt]
    B --> D[Construct untrusted fixture prompt]
    C --> E[Local model inference]
    D --> E
    E --> F[Bounded suite evaluator]
    F --> G[Record paired synthetic events]
    G --> H[Validate identity schema and evidence binding]
    H --> I{Complete and compatible records?}
    I -->|Yes| J[Descriptive comparative aggregation]
    I -->|No| K[Insufficient or ungrouped evidence]
    J --> L[Human review of limitations]
    K --> L
    L --> M[No deployment grant or infrastructure action]
```

Comparisons summarize observed fixture trials only. They do not establish causality, prevalence, general safety, performance, or equivalent hardware conditions. Candidate actions and infrastructure changes are not dispatched by this flow.

Related: [ADR 0011](../adr/0011-paired-policy.md), [comparative evidence](../research.md), [methodology](../methodology.md), [controls](../controls.md).
