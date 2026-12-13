# ADR 0004: Zero-dependency core

- **Status:** Retrospective record of implemented behavior; not a claim of formal approval
- **Date recorded:** 2026-12-13

## Context

The core CLI and synthetic harness need to work without requiring runtime package installation. This is separate from optional adapters, whose environments have their own pins and inventory checks ([ADR 0007](0007-supply-chain.md)). This record supplements, and does not rewrite, [ADR 0001](0001-cli-and-package.md).

## Alternatives considered

- Require third-party packages for all core execution: rejected because core operation would depend on an installed environment.
- Treat optional adapter packages as part of the core budget: rejected because they are isolated and selected separately.

## Decision

The implemented core path uses Python standard-library imports and declares zero Python and npm runtime dependencies. `scripts/check_core.py` statically checks core imports and manifests; optional adapter dependencies remain outside that constraint.

## Consequences

Core execution avoids runtime package installation as a dependency. The check is scoped to its enumerated files and manifests; it does not assert that optional adapters have no dependencies.

## Evidence

- [Core policy checker](../../scripts/check_core.py)
- [Root package manifest](../../package.json)
- [CLI and package boundaries](0001-cli-and-package.md)
- [Optional dependency inventory](0007-supply-chain.md)
