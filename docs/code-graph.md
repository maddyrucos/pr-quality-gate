# Experimental graph-assisted review

A diff may modify a function while unchanged callers contain the consequences. Enable the local Python-first syntactic index with trusted-local configuration:

```sh
uv sync --locked --extra graph
export CODE_GRAPH_ENABLED=true
```

This feature is off by default, requires `EXECUTION_BACKEND=trusted_local` and all existing trusted-local controls, and is not offered in hosted advisory mode. Trusted-local is NOT a sandbox. Use only a disposable private environment and trusted contributors. The graph itself only parses Git data; it does not execute repository code. Existing gate execution policy is unchanged. Enable only if the selected local model may see unchanged Python code too; redaction is limited and cannot guarantee that all secrets are recognized.

The immutable preimage and head snapshots are verified with the existing Git tree/blob and current PR identity checks. Indexes are in-memory and rebuilt each run, so there is no stale disk cache; incremental indexing/persistent SQLite is future work. Python definitions and call sites are indexed by Tree-sitter. Agent reviewers may call `find_symbol` (exact name), `get_callers`, `get_callees`, `read_symbol` (revision-specific IDs). The graph uses candidate name matches, ranks same-file/absolute module-level import hints, handles basic `from ... import ... as ...` aliases, and explicitly reports unresolved calls. No complete scope/type analysis, no guaranteed runtime call graph, no indirect dynamic dispatch or framework route resolution. Unchanged paths can inform evidence but the final finding anchor must remain in a changed file.

Each revision is limited to 4 MB Python source, 128 KB per file, 250,000 traversed nodes, 20,000 records, plus existing Git snapshot limits. Tool results have 15 rows, 3 candidates per call and 3 KB source fragment caps, and 8 KB serialized output cap, preserving bounded partial rows or a source prefix (truncation and total matches are explicit). Graph observations are scrubbed as structured data before JSON serialization; the byte limit is reapplied after redaction. Each reviewer has at most six exploratory tool calls and one final structured review; existing request size and failure behavior remain. Syntax-error/non-UTF-8 files are skipped, and incomplete indexing is reported. Persisted audit is re-scrubbed by the existing audit boundary and may not preserve the exact nested JSON or byte-for-byte replay; it is evidence, not an exact transport log. The parser runs as native code in the service process; this is not a hostile-input isolation boundary.

Benchmark: compare diff-only, CWE cards, graph, and both on held-out labelled PRs using the same model and configuration. Measure precision, recall, incorrect blocking, candidate coverage, tokens, latency, and manual adjudication. There are no measured LLM accuracy gains yet. See [Tree-sitter navigation](https://tree-sitter.github.io/tree-sitter/4-code-navigation.html) and [SCIP](https://github.com/scip-code/scip).
