"""Bounded Python syntactic graph over verified Git snapshots, never a worktree."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Literal

from .execution_models import RepositorySnapshot
from .redaction import Redactor

MAX_SOURCE = 128_000
MAX_TOTAL = 4_000_000
MAX_NODES = 250_000
MAX_RECORDS = 20_000
MAX_RESULTS = 15
MAX_FRAGMENT = 3_000
MAX_TOOL_BYTES = 8_000
MAX_GRAPH_ACTIONS = 6

Revision = Literal["base", "head"]


class GraphError(RuntimeError):
    pass


def bound_observation(observation: dict[str, Any]) -> dict[str, Any]:
    """Fit actual JSON bytes while preserving useful prefix evidence, not all-or-nothing."""

    def size(value: dict[str, Any]) -> int:
        return len(json.dumps(value).encode())

    if size(observation) <= MAX_TOOL_BYTES:
        return observation
    result = copy.deepcopy(observation)
    result["truncated"] = True
    if isinstance(result.get("matches"), list):
        rows = result["matches"]
        while len(rows) > 1 and size(result) > MAX_TOOL_BYTES:
            rows.pop()
        if rows and isinstance(rows[0], dict) and isinstance(rows[0].get("candidates"), list):
            candidates = rows[0]["candidates"]
            while candidates and size(result) > MAX_TOOL_BYTES:
                candidates.pop()
        if rows and size(result) > MAX_TOOL_BYTES:
            rows.pop()
    elif isinstance(result.get("source"), str):
        source = result["source"]
        low, high = 0, len(source)
        while low < high:
            middle = (low + high + 1) // 2
            result["source"] = source[:middle]
            if size(result) <= MAX_TOOL_BYTES:
                low = middle
            else:
                high = middle - 1
        result["source"] = source[:low]
    if size(result) > MAX_TOOL_BYTES:
        # Even metadata can exhaust the cap (for example very long Unicode identifiers).
        # Never send arbitrary oversized repository metadata.
        return {"truncated": True, "reason": "graph metadata exceeds output limit"}
    return result


@dataclass(frozen=True)
class Symbol:
    id: str
    path: str
    name: str
    qualified: str
    kind: str
    start: int
    end: int
    start_byte: int
    end_byte: int

    def evidence(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "name": self.name,
            "qualified": self.qualified,
            "kind": self.kind,
            "start": self.start,
            "end": self.end,
        }


@dataclass(frozen=True)
class Call:
    source: str
    name: str
    line: int
    syntax: str
    import_hint: str = ""


class Graph:
    def __init__(self, snapshot: RepositorySnapshot) -> None:
        # Optional dependency imported only on operator opt-in.
        try:
            import tree_sitter_python
            from tree_sitter import Language, Node, Parser
        except ImportError as exc:
            raise GraphError("Install graph extra before enabling graph review") from exc

        self.sha = snapshot.head_sha
        self.symbols: dict[str, Symbol] = {}
        self.names: dict[str, list[str]] = defaultdict(list)
        self.calls: dict[str, list[Call]] = defaultdict(list)
        self.references: dict[str, list[Call]] = defaultdict(list)
        self.sources: dict[str, bytes] = {}
        self.skipped = 0
        self.limited = False
        self.python_files = 0
        parser = Parser(Language(tree_sitter_python.language()))
        total = count = records = 0

        def add_symbol(path: str, name: str, qualified: str, kind: str, node: Node) -> Symbol:
            identity = hashlib.sha256(
                json.dumps([self.sha, path, node.start_byte, kind, qualified]).encode()
            ).hexdigest()
            symbol = Symbol(
                identity,
                path,
                name,
                qualified,
                kind,
                node.start_point.row + 1,
                max(node.start_point.row + 1, node.end_point.row + int(node.end_point.column > 0)),
                node.start_byte,
                node.end_byte,
            )
            self.symbols[identity] = symbol
            if kind != "module":
                self.names[name].append(identity)
            return symbol

        for file in sorted(snapshot.files, key=lambda f: f.path):
            if not file.path.endswith(".py"):
                continue
            self.python_files += 1
            if self.limited:
                self.skipped += 1
                continue
            raw = base64.b64decode(file.content_base64, validate=True)
            total += len(raw)
            if total > MAX_TOTAL:
                self.limited = True
                self.skipped += 1
                continue
            if len(raw) > MAX_SOURCE or b"\x00" in raw:
                self.skipped += 1
                continue
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError:
                self.skipped += 1
                continue
            root = parser.parse(raw).root_node
            if root.has_error:
                self.skipped += 1
                continue
            # Import hints rank candidates only (scope/rebinding may change runtime behavior).
            # Only direct module-level absolute imports are considered; unknown calls remain visible.
            aliases: dict[str, tuple[str, str]] = {}

            def text(node: Node, source: bytes = raw) -> str:
                return source[node.start_byte : node.end_byte].decode()

            for statement in root.named_children:
                if statement.type != "import_from_statement":
                    continue
                imported = statement.child_by_field_name("module_name")
                if imported is None or imported.type != "dotted_name":
                    continue
                for item in statement.children_by_field_name("name"):
                    if item.type == "aliased_import":
                        original = item.child_by_field_name("name")
                        alias = item.child_by_field_name("alias")
                        if original is not None and alias is not None:
                            aliases[text(alias)] = (text(original), text(imported))
                    elif item.type == "dotted_name":
                        aliases[text(item)] = (text(item), text(imported))
            self.sources[file.path] = raw
            module = add_symbol(file.path, "<module>", "<module>", "module", root)
            stack: list[tuple[Node, Symbol]] = [(root, module)]
            while stack:
                node, owner = stack.pop()
                count += 1
                if count > MAX_NODES or records >= MAX_RECORDS:
                    self.limited = True
                    break
                if node.type in {"function_definition", "class_definition"}:
                    identifier = node.child_by_field_name("name")
                    if identifier:
                        name = raw[identifier.start_byte : identifier.end_byte].decode()
                        if len(name) > 256 or len(owner.qualified) + len(name) > 1024:
                            self.limited = True
                            break
                        qualified = name if owner.kind == "module" else owner.qualified + "." + name
                        owner = add_symbol(file.path, name, qualified, node.type, node)
                        records += 1
                elif node.type == "call":
                    func = node.child_by_field_name("function")
                    if func:
                        name_node = (
                            func
                            if func.type == "identifier"
                            else func.child_by_field_name("attribute")
                            if func.type == "attribute"
                            else None
                        )
                        name = (
                            raw[name_node.start_byte : name_node.end_byte].decode()
                            if name_node
                            else ""
                        )
                        if len(name) > 256:
                            name = ""
                        hint = ""
                        if func.type == "identifier" and name in aliases:
                            name, hint = aliases[name]
                            if len(name) > 256 or len(hint) > 256:
                                name, hint = "", ""
                        call = Call(owner.id, name, node.start_point.row + 1, func.type, hint)
                        self.calls[owner.id].append(call)
                        if name:
                            self.references[name].append(call)
                        records += 1
                stack.extend((child, owner) for child in reversed(node.named_children))

    def status(self) -> dict[str, Any]:
        return {
            "sha": self.sha,
            "python_files": self.python_files,
            "indexed": len(self.sources),
            "skipped": self.skipped,
            "limited": self.limited,
            "resolution": "syntactic name candidates only; not a runtime call graph",
        }

    def candidates(self, call: Call) -> list[Symbol]:
        path = self.symbols[call.source].path
        candidates = [self.symbols[i] for i in self.names.get(call.name, [])]
        hint = call.import_hint.replace(".", "/")

        def rank(candidate: Symbol) -> tuple[int, str, int]:
            module_matches = bool(
                hint
                and any(
                    candidate.path == suffix or candidate.path.endswith("/" + suffix)
                    for suffix in (hint + ".py", hint + "/__init__.py")
                )
            )
            return (
                0 if module_matches else 1 if candidate.path == path else 2,
                candidate.path,
                candidate.start,
            )

        return sorted(candidates, key=rank)[:3]

    def lookup(self, tool: str, value: str) -> dict[str, Any]:
        result: dict[str, Any] = {"graph": self.status()}
        if tool == "find_symbol":
            ids = self.names.get(value, [])
            result.update(
                matches=[self.symbols[i].evidence() for i in ids[:MAX_RESULTS]],
                truncated=len(ids) > MAX_RESULTS,
                total_matches=len(ids),
            )
            return result
        symbol = self.symbols.get(value)
        if symbol is None:
            raise GraphError("Unknown symbol ID for selected revision")
        result["symbol"] = symbol.evidence()
        if tool == "read_symbol":
            fragment = self.sources[symbol.path][symbol.start_byte : symbol.end_byte]
            # Source files were already bounded before indexing. Keep the entire
            # symbol in memory until structured redaction; a prefix could split
            # a configured credential and evade exact replacement.
            result.update(source=fragment.decode("utf-8"), truncated=False)
        elif tool == "get_callers":
            calls = self.references.get(symbol.name, [])
            result.update(
                matches=[
                    {
                        "caller": self.symbols[c.source].evidence(),
                        "line": c.line,
                        "resolution": "name_candidate",
                        "import_hint": c.import_hint,
                    }
                    for c in calls[:MAX_RESULTS]
                ],
                truncated=len(calls) > MAX_RESULTS,
                total_matches=len(calls),
            )
        elif tool == "get_callees":
            calls = self.calls.get(symbol.id, [])
            result.update(
                matches=[
                    {
                        "name": c.name,
                        "line": c.line,
                        "syntax": c.syntax,
                        "resolution": "name_candidate" if self.names.get(c.name) else "unresolved",
                        "candidate_count": len(self.names.get(c.name, [])),
                        "import_hint": c.import_hint,
                        "candidates": [item.evidence() for item in self.candidates(c)],
                    }
                    for c in calls[:MAX_RESULTS]
                ],
                truncated=len(calls) > MAX_RESULTS,
                total_matches=len(calls),
            )
        else:
            raise GraphError("Unknown graph action")
        return result


class GraphNavigation:
    def __init__(self, base: RepositorySnapshot, head: RepositorySnapshot) -> None:
        self.graphs = {"base": Graph(base), "head": Graph(head)}

    def status(self) -> dict[str, Any]:
        return {revision: graph.status() for revision, graph in self.graphs.items()}

    @staticmethod
    def schemas() -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": tool,
                    "description": description,
                    "strict": True,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "revision": {"type": "string", "enum": ["base", "head"]},
                            "value": {"type": "string", "minLength": 1, "maxLength": 256},
                        },
                        "required": ["revision", "value"],
                        "additionalProperties": False,
                    },
                },
            }
            for tool, description in (
                ("find_symbol", "Find exact Python definition name; value is name, not a path."),
                ("get_callers", "Find syntactic caller candidates; value is returned symbol ID."),
                (
                    "get_callees",
                    "Find syntactic call sites and candidates; value is returned symbol ID.",
                ),
                ("read_symbol", "Read bounded exact source fragment; value is returned symbol ID."),
            )
        ]

    def call(
        self, tool: str, arguments: dict[str, Any], *, redactor: Redactor | None = None
    ) -> dict[str, Any]:
        revision, value = arguments.get("revision"), arguments.get("value")
        if (
            set(arguments) != {"revision", "value"}
            or not isinstance(revision, str)
            or revision not in self.graphs
            or not isinstance(value, str)
            or not 1 <= len(value) <= 256
        ):
            raise GraphError("Invalid graph arguments")
        # Scrub complete bounded symbol/metadata before either fragment or
        # serialized-byte caps. Never expose a raw, partially matched secret.
        observation = (redactor or Redactor()).value(self.graphs[revision].lookup(tool, value))
        source = observation.get("source")
        if isinstance(source, str):
            encoded = source.encode()
            if len(encoded) > MAX_FRAGMENT:
                observation["source"] = encoded[:MAX_FRAGMENT].decode("utf-8", errors="ignore")
                observation["truncated"] = True
        return bound_observation(observation)
