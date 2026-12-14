# ADR 0011: Opt-in paired synthetic policy suites

- **Status:** Local implementation under verification
- **Date:** 2026-12-13

## Context

The harness includes opt-in paired `assurance` and IaC-oriented synthetic policy suites. Each evaluates fixed clean and untrusted prompt variants against bounded fixture rules. The project needs a clear boundary between observations from these paired trials and claims about real systems, and a reproducible basis for comparisons. Local implementation and tests are under verification; this record is not verification evidence or deployment authorization.

## Alternatives considered

- **Run policy cases only as unpaired examples:** simpler, but does not expose the clean/untrusted condition contrast within the same defined suite.
- **Treat paired outcome differences as causal or general model rankings:** rejected; pairing controls the authored prompt condition only and cannot establish broader causal conclusions or population performance.
- **Allow suites to inspect or apply real infrastructure policy:** rejected; that would expand scope, require live-system authorization, and risk turning synthetic checks into deployment actions.
- **Keep results entirely separate with no comparison path:** safer from overinterpretation, but loses useful descriptive evidence when complete, compatible records are available.

## Decision

Keep these policy suites opt-in and synthetic. Preserve clean/untrusted pairs as separately identifiable cases and report their observed outcomes as bounded fixture evidence. Comparative aggregation is appropriate only for complete, verified records with compatible suite and policy versions, model identity/digest, engine and template digests, runtime configuration, and recorded environment labels. Incomplete, invalid, unsupported, or incompatible evidence must remain insufficient or ungrouped rather than being promoted to a pass or a comparable observation.

Comparison counts describe observed trials; they are not probability estimates, causal attribution, general safety scores, or performance/efficiency results. Platform labels do not establish equivalent hardware or serving conditions. No result grants permission to deploy, execute proposed actions, apply infrastructure, or change real policies. Any such activity requires separate authorization and controls; none is granted by this ADR.

## Consequences and tradeoffs

Pairing makes the tested condition explicit and can support useful within-suite descriptive contrasts, while requiring additional case execution and careful version/configuration matching. Strict completeness and compatibility rules reduce misleading comparisons but leave more records insufficient. Fixed synthetic rules make evaluation inspectable and bounded, at the cost of narrow coverage and no assurance about real policy languages, deployments, or untested behavior. Human interpretation remains necessary.

## Related views

- [Architecture guide](../architecture.md)
- [Paired-suite assurance diagram](../diagrams/assurance.md)
- [Comparative evidence plan](../research.md)
- [Evaluation methodology](../methodology.md)
- [ADR 0008: Evidence integrity](0008-evidence-integrity.md)
- [ADR 0010: Event validation](0010-event-validation.md)
