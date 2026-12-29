# Code graph navigation

## Requirements

- Graph-assisted review MUST be off by default, enabled only by trusted-local operator configuration and optional pinned parser dependencies.
- For each local review, the feature MUST index the verified immutable review preimage (merge base or accepted incremental checkpoint) and head independently, never the materialized worktree. No graph snapshot is reused across runs; graph code, parser versions and configuration participate in checkpoint policy invalidation.
- Index regular Python source only, bounded by file, repository, traversal and record limits. Report unsupported/skipped/limited data. Do not execute repository code or install dependencies from the PR.
- Agent graph tools MUST be read-only, scoped to indexed symbols and selected revision, reject unknown actions/arguments, limit calls and output length, and never accept arbitrary filesystem paths.
- Syntactic symbol/call candidates MUST NOT be presented as confirmed runtime calls. Absolute module-level import hints can prioritize candidates but cannot prove binding. Unresolved or omitted edges do not imply safety.
- Graph observations are untrusted repository evidence, use existing redaction and request limits, and cannot override deterministic gates or finding location constraints. The hosted advisory worker MUST remain unchanged.
- Opt-in indexing or model failures MUST NOT produce an approval from incomplete review. Existing disabled behavior MUST be preserved.
