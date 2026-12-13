# ADR 0001: CLI and package boundaries

- **Status:** Accepted locally 2026-12-13; public release review separate
- **Date:** 2026-12-13

## Context

The harness needs a clear public command surface while keeping reusable implementation logic importable, direct maintenance utilities easy to invoke, and adapter integrations isolated from the coordinating process. ICM stage context, results, and review are already maintained in local canonical records; public architecture documentation must not create a parallel status ledger.

## Decision

- Provide one named root executable, `./supercracker-llm-redteam`, as the user's main harness CLI. CLI options are named flags; model selection is intended to use a repeatable `--model TAG` / `--model=TAG` option rather than positional model arguments.
- Keep `supercracker/` as the Python package, with `supercracker/cli.py` owning CLI orchestration. Keep `supercracker/__init__.py` import-only rather than using package import as an execution entry point.
- Expose maintenance utilities as directly executable, named scripts in `scripts/` (for example, `./scripts/check_core.py`) rather than requiring users to invoke them through an interpreter or hiding them as CLI subcommands.
- Run adapter and scenario worker modules as subprocesses managed internally by the CLI. The implementation uses explicit worker commands and isolated adapter environments where applicable; these are internal execution boundaries, not separate user-facing command-line interfaces.
- Document ICM workflow and architecture without duplicating stage context, results, review, or current status. Those remain in their local canonical records.

## Alternatives considered

- **One subcommand for every utility:** rejected in favor of direct named utility scripts, so standalone deterministic checks remain independently invocable.
- **Import-time package behavior or multiple public runners:** rejected because these blur module import and execution responsibilities and create competing entry points.
- **Run every adapter inside the CLI process:** rejected in favor of worker subprocesses, which separate adapter execution and allow per-worker environments and timeouts.
- **Copy local ICM status into public docs:** rejected because it would create conflicting state and could expose private or stale stage material.

## Consequences

- Users have a discoverable primary executable and straightforward direct utility commands, while implementation modules remain importable without triggering CLI execution.
- Adapter subprocesses add process and data-transfer boundaries that the coordinator must validate and report; they also permit isolated environments and bounded execution.
- The repeatable named model flag is the documented CLI contract; user-facing examples should keep other options named as well.
- Public ICM documentation can explain roles and record types, but cannot replace local stage evidence or claim completion without its review record.
- Local acceptance of the architecture is separate from approval to publish project records.

## References

- [Project README](../../README.md)
- [Public ICM workflow guide](../icm.md)
