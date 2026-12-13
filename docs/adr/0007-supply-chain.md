# ADR 0007: Optional environment pinning and review

- **Status:** Retrospective record of implemented behavior; not a claim of formal approval
- **Date recorded:** 2026-12-13

## Context

Optional third-party adapters require dependency environments, while the core itself maintains a zero-runtime-dependency constraint ([ADR 0004](0004-core-dependencies.md)). Pinning and local inventory provide review signals, not proof of package safety.

## Alternatives considered

- Put all adapter dependencies in the core runtime: rejected to preserve core independence.
- Rely only on mutable package declarations or installed version strings: rejected in favor of lockfiles and inventory warnings where available.

## Decision

Implemented adapter records pin versions and lock Python/Node dependency graphs where applicable (for example, `uv.lock`, npm lockfiles, and the pinned promptfoo declaration). `supercracker.inventory` reports selected installed package metadata, pin/lock inconsistencies and hashes of selected harness and adapter inputs; absent environments or integrity metadata produce warnings rather than being treated as installed/verified. The mechanism is optional and offline.

## Consequences

Selected environments and source inputs are more reviewable and drift can be surfaced. Inventory is not a vulnerability scan, publisher authentication, reproducible-build proof, or a guarantee that installed code is benign. These optional dependencies do not change the core budget.

## Evidence

- [Offline inventory](../../supercracker/inventory.py)
- [Core dependency checker](../../scripts/check_core.py)
- [Garak dependency manifest](../../adapters/garak/pyproject.toml)
- [Garak lockfile](../../adapters/garak/uv.lock)
- [PyRIT dependency manifest](../../adapters/pyrit/pyproject.toml)
- [PyRIT lockfile](../../adapters/pyrit/uv.lock)
- [Promptfoo dependency manifest](../../package.json)
- [Promptfoo lockfile](../../package-lock.json)
- [Core zero-dependency decision](0004-core-dependencies.md)
