# Local review profiles

`REVIEW_MODE` controls **which advisory evidence** reaches the two independent model reviewers. It never removes deterministic gates, required tests, coverage policy, reviewer validation, or publication authority.

| Mode | CWE cards | Python graph tools |
|---|---|---|
| `diff` (default) | no | no |
| `cwe` | yes | no |
| `graph` | no | yes |
| `hybrid` | yes | yes |

Set the profile in the operator-owned environment of the local reviewer process, not in a PR, webhook payload, CI job or reviewed project's configuration. `diff` is the baseline. All other profiles require `EXECUTION_BACKEND=trusted_local`, explicit unisolated execution acknowledgement and allowed trusted authors. Graph/hybrid additionally require `uv sync --locked --extra graph` (plus your usual dev/other extras as needed). Trusted-local is **not a sandbox**: use a private disposable host and only trusted contributors. Graph mode may send unchanged repository snippets to the approved model endpoint; review the [graph privacy and bounded navigation limits](code-graph.md).

## Migration

- New installations: choose exactly one `REVIEW_MODE` value in the trusted service environment. Remove active `SECURITY_KNOWLEDGE_ENABLED` and `CODE_GRAPH_ENABLED` variables.
- Existing installs can leave `REVIEW_MODE` unset: both legacy flags false/unset = diff; only security knowledge true = cwe; only graph true = graph; both true = hybrid.
- If supplying a profile and legacy flag(s) together, each explicitly supplied flag must match that profile. An explicit `false` counts. For example, `REVIEW_MODE=hybrid` and `CODE_GRAPH_ENABLED=false` fails startup; it does not silently choose another mode. Invalid modes also fail startup.
- Non-diff legacy profiles configured with unavailable execution are now rejected at startup, rather than misleadingly opting in to a feature that cannot complete local mandatory gates. Configure trusted-local or use `diff`.
- Restart the reviewer using your existing deployment procedure after changing mode. No database schema migration is required. Profile identity is part of the existing policy fingerprint; equivalent legacy and explicit configurations resolve to the same canonical profile. A policy change invalidates older cached PASS/checkpoints and pending work with mismatched policy. A previously published PASS can remain visible temporarily until the bounded reconciliation sweep (default 60-second tick, batches of up to 20; backlog or errors can extend this). New event admission checks and withdraws incompatible prior success immediately; use the authenticated `/verify` check before merge, and do not rely on stale GitHub presentation. Submit a **new event delivery** to review under the new mode; do not replay an old delivery ID. Legacy unversioned jobs only resume unreviewed in baseline diff mode; stored results are never republished without verified policy identity.
- With detailed audit enabled, the worker records a minimal review profile event (mode and policy fingerprint) and policy event mode. No extra raw source is logged solely for profile configuration. Mode is not a PR-controlled or hot-changeable setting.

The hosted advisory pilot remains diff-only. Hosted ingress, worker and publisher reject `REVIEW_MODE` other than diff or enabled legacy flags, rather than silently ignoring them. Hosted queue and cache tenant boundaries are unchanged.

Use the agent as an additional advisory signal, not the sole required merge gate. These profiles are not measured quality tiers. To compare quality/cost, run the same labelled cases and fixed model settings separately for each profile; do not declare a winner without measured evidence.
