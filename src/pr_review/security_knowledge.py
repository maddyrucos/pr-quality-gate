"""Operator-owned security reference cards, not vulnerability signatures.

Ranked IDs: MITRE CWE Top 25:2026 (December 15, 2026). OWASP labels link
only to explicit mappings in OWASP Top 10:2025. All guidance is original.
"""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from .models import ChangedFile, PRContext

CATALOG_EDITION = "MITRE CWE Top 25:2026 / knowledge-v1"
CATALOG_SOURCE = "https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html"
OWASP_EDITION = "OWASP Top 10:2025"
OWASP_SOURCE = "https://top10.owasp.org/2025/"
MAX_CARDS = 5
MAX_CARD_BYTES = 6400
MAX_SCAN_CHARS = 96_000
MAX_FILE_CHARS = 16_000
MAX_FILES = 100


@dataclass(frozen=True)
class Card:
    cwe: int
    group: str
    title: str
    owasp: str | None
    summary: str
    check: str
    example: str
    safe_case: str
    signals: tuple[str, ...]
    path_signals: tuple[str, ...] = ()
    native: bool = False
    broad: bool = False

    def render(self) -> str:
        classification = f"; {OWASP_EDITION} {self.owasp}" if self.owasp else ""
        broad = "; broad retrieval hint, prefer a more specific root cause" if self.broad else ""
        return (
            f"CWE-{self.cwe}: {self.title} [{self.group}{classification}{broad}]\n"
            f"Risk: {self.summary}\nCheck: {self.check}\nDefensive example: {self.example}\n"
            f"Do not report when: {self.safe_case}\n"
            f"Reference: https://cwe.mitre.org/data/definitions/{self.cwe}.html"
        )


def _signal(names: str) -> str:
    return rf"\b(?:{names})\b"


def _path(names: str) -> str:
    return rf"(?:^|[/_.-])(?:{names})(?:$|[/_.-])"


# Tuple order is the published MITRE rank. Strings are advisory routing cues;
# exact API names and guard names are useful but never evidence of a defect.
CATALOG = (
    Card(
        79,
        "injection",
        "Cross-site scripting",
        "A05",
        "Untrusted content becomes executable browser markup or script.",
        "Trace request/storage data to the actual HTML, attribute, URL or JavaScript sink; inspect context-specific escaping.",
        "Render the display name with textContent or autoescaping templates; sanitize intentionally rich HTML with a vetted allowlist.",
        "The reachable data is a trusted constant or correctly escaped text in the actual context.",
        (
            _signal(
                r"innerhtml|outerhtml|dangerouslysetinnerhtml|v-html|document\.write|mark_safe|htmlsafe"
            ),
            _signal(
                r"sanitizehtml|dompurify|autoescape|escape_html|render_template|htmlspecialchars"
            ),
        ),
        (_path("templates?|html|render"),),
    ),
    Card(
        78,
        "injection",
        "OS command injection",
        "A05",
        "Untrusted data alters command structure interpreted by the operating system shell.",
        "Inspect shell activation, concatenated command strings and reachable input; account for interpretation of arguments by the target program.",
        "Invoke an allowlisted program using fixed options and an argument vector without a shell; validate each variable argument against its intended domain.",
        "No untrusted input can influence the command or its interpreted arguments.",
        (
            _signal(
                r"subprocess\.(?:run|popen|call|check_output|check_call)|os\.system|child_process|exec\.command|execve|popen"
            ),
            r"\bshell\s*=|\bspawn\s*\(|" + _signal(r"shell_exec|shlex|command_args|execfile"),
        ),
    ),
    Card(
        89,
        "injection",
        "SQL injection",
        "A05",
        "Application input becomes part of SQL syntax instead of a bound value.",
        "Trace dynamic statements and identifiers to the database call; distinguish query text and bound parameters.",
        "Use a fixed SQL template with driver-bound values, and choose variable identifiers from a fixed allowlist.",
        "Correctly bound values or structured ORM operations keep input separate from syntax; raw APIs alone are not proof.",
        (
            _signal(
                r"select|insert\s+into|delete\s+from|update\s+\w+\s+set|sql|raw_query|rawquery"
            ),
            _signal(
                r"cursor\.execute|executemany|queryraw|execute_query|sqlalchemy\.text|db\.query|sqlx\.query"
            ),
        ),
        (_path("sql|queries|database"),),
    ),
    Card(
        306,
        "access",
        "Missing authentication for a critical function",
        "A07",
        "A sensitive operation is reachable without a verified identity.",
        "Inspect newly public routes, removed auth dependencies, middleware ordering and anonymous alternatives; distinguish authentication from authorization.",
        "Require a server-verified session before changing account settings and test the unauthenticated denial path.",
        "An effective upstream or local gate requires a verified identity, or the action is intentionally public and non-sensitive.",
        (
            _signal(
                r"require_auth|requireauth|login_required|authenticated_user|current_user|auth_required|authentication_required|anonymous|allow_anonymous"
            ),
            _signal(
                r"auth_middleware|authentication_middleware|authentication_classes|require_session|verify_session"
            ),
        ),
        (_path("auth|authentication|sessions"),),
    ),
    Card(
        284,
        "access",
        "Improper access control",
        "A01",
        "Actions or data access escape the intended access policy boundary.",
        "Check policy enforcement across routes, roles, objects, tenants and jobs; identify a specific root cause if known.",
        "Centralize deny-by-default access policy and enforce it on every sensitive route before performing the operation.",
        "Every reachable path enforces the intended identity, object and action policy; a role name alone establishes neither safety nor defect.",
        (
            _signal(
                r"access_control|accesscontrol|access_policy|acl|rbac|authorization_policy|security_policy|policy_check"
            ),
            _signal(r"tenant_id|account_owner|resource_owner|permission_required|is_admin"),
        ),
        (_path("acl|rbac|policy|permissions"),),
        broad=True,
    ),
    Card(
        94,
        "injection",
        "Code injection",
        "A05",
        "Untrusted text is evaluated as executable code or template logic.",
        "Trace input to dynamic evaluation or compilation and verify the accepted grammar and execution boundary.",
        "Map supported operations to fixed functions; parse structured input with a data-only parser rather than interpreting it as code.",
        "Only reviewed constants are executable, or a bounded data/expression grammar has no general execution.",
        (
            r"\b(?:eval|exec|compile|new\s+function|vm\.runscript|runinnewcontext|execscript)\s*\(",
            _signal(r"render_template_string|evaluate_expression|template_engine|dynamic_code"),
        ),
    ),
    Card(
        22,
        "resource-boundaries",
        "Path traversal",
        "A01",
        "An input-derived path can escape an intended directory or resource namespace.",
        "Check normalization, containment, link handling and filesystem race assumptions before open/write/delete; include removed guards.",
        "Resolve a requested relative path against an approved root, enforce component containment and use directory-relative no-follow operations when links can change.",
        "All reachable paths are confined to the approved root with safe link handling; a string prefix alone does not prove containment.",
        (
            _signal(
                r"path\.join|os\.path\.join|pathlib|filepath\.join|realpath|safe_join|is_relative_to|send_file|sendfile"
            )
            + r"|\bresolve\s*\(",
            _signal(r"download_path|file_path|filepath|upload_dir|extractall|archive_path"),
        ),
        (_path("files|filesystem|storage|archive|uploads"),),
    ),
    Card(
        502,
        "resource-boundaries",
        "Untrusted deserialization",
        "A08",
        "Decoding attacker-influenced bytes can reconstruct active objects or invoke unintended behavior.",
        "Identify decoder, format, trust boundary, type construction and size/depth limits.",
        "Decode a bounded JSON object, validate its schema and construct the explicit data type; disallow polymorphic object activation.",
        "The decoder is data-only with permitted types; parsing data alone is not unsafe deserialization.",
        (
            _signal(
                r"pickle\.(?:load|loads)|yaml\.load|objectinputstream|readobject|unserialize|binaryformatter|marshal\.loads|deserializ\w*"
            ),
            _signal(r"safe_load|allowsubtypes|polymorphic_type|type_name_handling"),
        ),
        (_path("serializer|serialization|deserialize"),),
    ),
    Card(
        416,
        "memory-safety",
        "Use after free",
        None,
        "A reference outlives the lifetime of the allocation it addresses.",
        "Inspect ownership transfer, aliases, callbacks, asynchronous work and order of release versus access.",
        "Express ownership with scoped resource types and join outstanding work before releasing the last owner.",
        "Reachable access is proven within allocation lifetime; release alone is not evidence.",
        (
            r"\b(?:free|delete|realloc|drop_in_place|dealloc)\b",
            _signal(r"unique_ptr|shared_ptr|weak_ptr|raw_pointer|unsafe"),
        ),
        native=True,
    ),
    Card(
        862,
        "access",
        "Missing authorization",
        "A01",
        "A protected action is reachable without an access decision.",
        "Trace each entry point to action/object authorization, including removed checks and alternative routes; verify tenant and owner boundaries.",
        "Load the resource through a principal-scoped query and enforce action policy before reading or mutating it.",
        "An upstream or local authorization check actually covers every reachable path and the selected resource.",
        (
            _signal(
                r"authorize|authorization|authorize_action|check_permission|require_permission|permission_required|check_access|require_owner|require_role"
            ),
            _signal(r"owner_id|tenant_id|principal_id|resource_id|is_admin"),
        ),
        (_path("permissions|authorization|access"),),
    ),
    Card(
        20,
        "injection",
        "Improper input validation",
        "A05",
        "The system accepts values outside the domain assumed by downstream logic.",
        "Locate trust boundary and domain-specific validators; trace the concrete consequence; prefer a specific weakness.",
        "Validate structured fields, enforce enum membership and explicit size/range limits before passing data to business logic.",
        "A trusted invariant or effective schema validates the value for the relevant sink and domain.",
        (
            _signal(
                r"validate_input|validate_request|input_validation|safe_parse|safeparse|validator|model_validate|validation_error|schema\.parse"
            ),
            _signal(r"max_length|max_items|min_length|allowlist|parseint|parsefloat"),
        ),
        broad=True,
    ),
    Card(
        787,
        "memory-safety",
        "Out-of-bounds write",
        None,
        "A store touches memory beyond the object that owns its destination range.",
        "Compare offset, length, capacity, integer arithmetic and destination ownership before the write.",
        "Use a bounded write abstraction and check the whole destination range using overflow-safe arithmetic before copying.",
        "Destination bounds are guaranteed for every reachable length and offset.",
        (
            _signal(r"memcpy|memmove|strcpy|strcat|sprintf|write_bytes|copy_nonoverlapping"),
            _signal(r"capacity|buffer_len|dest_len|dstlen|write_offset"),
        ),
        native=True,
    ),
    Card(
        918,
        "resource-boundaries",
        "Server-side request forgery",
        "A01",
        "A caller controls a server-side network request beyond the intended remote destination policy.",
        "Review actual connected address, URL construction, redirects, DNS, schemes and enforced network egress.",
        "Accept an allowlisted destination identifier, resolve and validate addresses, and apply policy to every redirect and connection without ambient private network access.",
        "Only predetermined permitted destinations are reachable under enforced network policy; a fixed trusted client is not a defect.",
        (
            _signal(
                r"requests\.(?:get|post|request)|httpx|urllib\.request|urlopen|axios|http\.get|http\.newrequest|urlparse|new\s+url"
            )
            + r"|\bfetch\s*\(",
            _signal(
                r"webhook_url|target_url|redirect_url|fetch_url|resolve_hostname|follow_redirects"
            ),
        ),
        (_path("fetcher|webhooks|proxy|outbound"),),
    ),
    Card(
        287,
        "access",
        "Improper authentication",
        "A07",
        "Identity verification does not establish that the party is who it claims to be.",
        "Inspect signature/session validation, expiry, issuer/audience and account binding; prefer specific missing or bypassed checks where evidence permits.",
        "Use a maintained verifier with expected issuer and audience; verify expiry and the account association before accepting identity.",
        "All credential checks are effective at the actual identity boundary; decoding for display is not authentication.",
        (
            _signal(
                r"jwt\.(?:decode|verify)|verify_jwt|verify_token|verify_password|authenticate|verify_signature|session_cookie"
            ),
            _signal(
                r"audience|issuer|verify_signature|password_hash|check_password|signature_valid"
            ),
        ),
        (_path("auth|authentication|login|sessions"),),
        broad=True,
    ),
    Card(
        434,
        "resource-boundaries",
        "Unrestricted upload of dangerous files",
        "A06",
        "File acceptance or storage permits content dangerous in its eventual processing or serving context.",
        "Inspect actual content validation, quotas, storage isolation, downstream consumers and active/executable serving behavior.",
        "Accept a small allowlist of decoded image formats, re-encode verified images and store under generated names outside executable/web roots.",
        "Accepted formats, processing and serving boundaries prevent active content or unexpected execution; storing inert bytes alone is not this weakness.",
        (
            _signal(
                r"uploadfile|multipart|multer|file_upload|uploaded_file|upload_file|content_type|mimetype|allowed_extensions"
            ),
            _signal(r"save_upload|upload_dir|file_size|attachment_upload"),
        ),
        (_path("uploads?|attachments"),),
    ),
    Card(
        122,
        "memory-safety",
        "Heap-based buffer overflow",
        None,
        "Writes beyond a dynamically allocated buffer corrupt nearby memory objects.",
        "Compare allocation amount to actual writes; account for size units, multiplication overflow and resize semantics.",
        "Use a resize-aware container with checked capacity and copy through bounds-enforcing methods.",
        "Destination is not heap storage or every write fits its current allocated size.",
        (
            r"\b(?:malloc|calloc|realloc|alloc_zeroed)\b|\bnew\s+\w+\s*\[",
            _signal(r"memcpy|memmove|capacity|heap_buffer"),
        ),
        native=True,
    ),
    Card(
        288,
        "access",
        "Authentication bypass using an alternate path",
        "A07",
        "An alternative route, protocol or mode exposes protected functionality without the intended identity check.",
        "Compare aliases, recovery/admin/debug paths, feature flags, protocol handlers and middleware exclusions against the main protected path.",
        "Apply the same verified-identity gate to every equivalent route and test alternate endpoints and disabled-auth modes.",
        "All alternatives enforce required identity or perform no protected operation.",
        (
            _signal(
                r"skip_auth|bypass_auth|auth_exempt|auth_bypass|disable_auth|allow_anonymous|public_routes"
            ),
            _signal(
                r"fallback_auth|auth_fallback|debug_route|excluded_paths|middleware_exempt|alternate_login"
            ),
        ),
        (_path("auth|middleware|routes"),),
    ),
    Card(
        269,
        "access",
        "Improper privilege management",
        "A06",
        "Privilege assignment, elevation or revocation fails to preserve intended authority.",
        "Inspect role-changing operations, default permissions, ownership transfer, inherited roles and stale privilege state; identify a specific failure.",
        "Require approved authority for role grants, use least-privilege defaults and revoke cached sessions/permissions after a privilege change.",
        "Privilege transitions are independently authorized and refreshed correctly; a role field alone is not evidence.",
        (
            _signal(
                r"grant_role|revoke_role|role_assignment|set_role|setrole|promote_user|admin_role|sudo|privilege|permissions"
            ),
            _signal(r"default_role|grant_permission|revoke_permission|role_id|is_superuser"),
        ),
        (_path("roles|permissions|privileges"),),
        broad=True,
    ),
    Card(
        121,
        "memory-safety",
        "Stack-based buffer overflow",
        None,
        "Writing past a fixed-size local buffer corrupts stack storage.",
        "Locate local array sizing and copy or formatting calls; prove length including terminators fits destination.",
        "Use an owned bounded string or buffer type and checked formatting that reports truncation; reject out-of-range input.",
        "Storage is not stack allocated or all writes fit actual local buffer length.",
        (
            _signal(r"strcpy|strcat|sprintf|gets|memcpy|memmove"),
            r"\b(?:char|uint8_t|byte)\s+\w+\s*\[\s*\d+\s*\]",
        ),
        native=True,
    ),
    Card(
        125,
        "memory-safety",
        "Out-of-bounds read",
        None,
        "A read addresses bytes outside the object backing the requested range.",
        "Check parser offsets, indexes, claimed lengths and short/truncated buffers before reading; include arithmetic overflow.",
        "Check remaining length before reading each field and use a bounds-enforcing slice or parser API.",
        "The read range is proven within the validated buffer for all reachable inputs.",
        (
            _signal(
                r"read_bytes|memcmp|strlen|memchr|read_offset|packet_len|buffer_len|slice::from_raw_parts"
            ),
            _signal(r"memcpy|memmove|copy_nonoverlapping"),
        ),
        native=True,
    ),
    Card(
        200,
        "data-protection",
        "Exposure of sensitive information",
        "A01",
        "Data intended for a restricted audience is made available to a wider one.",
        "Trace responses, logs, exports, storage and errors; establish sensitive content and permitted audience; prefer a specific mechanism.",
        "Build explicit public response DTOs and log an event ID rather than personal content or credentials.",
        "The data is intentionally public or every actual recipient is authorized and outputs exclude other sensitive fields.",
        (
            _signal(
                r"logger\.(?:debug|info|warning|error)|console\.log|traceback|stacktrace|redact|sensitive_data|private_data|model_dump|serialize_user"
            ),
            _signal(
                r"password_hash|private_key|access_token|api_key|personal_data|pii|debug_response"
            ),
        ),
        (_path("logging|audit|export|redaction"),),
        broad=True,
    ),
    Card(
        863,
        "access",
        "Incorrect authorization",
        "A01",
        "An existing access check evaluates the wrong principal, object, permission or trust scope.",
        "Compare authorization inputs with the object actually acted on; review boolean conditions, role hierarchy, ownership and per-tenant scope.",
        "Bind authorization to the authenticated principal, requested action and exact resource in one scoped operation.",
        "The operation actually uses the same correctly scoped object and permission as the effective check.",
        (
            _signal(
                r"authorize|check_permission|has_permission|has_role|is_admin|check_owner|check_access|can_access"
            ),
            _signal(r"owner_id|tenant_id|principal_id|resource_id|permission_scope"),
        ),
        (_path("permissions|authorization|access"),),
    ),
    Card(
        693,
        "data-protection",
        "Protection mechanism failure",
        "A06",
        "A safeguard is missing, disabled or ineffective in the actual runtime path.",
        "Identify protection and promised boundary; review fail-open errors, disabled validation and alternate paths; use a more specific weakness when possible.",
        "Fail closed when validation or integrity verification is unavailable; exercise failure paths in regression tests.",
        "The protection is effective for the relevant threat and does not silently fail open; config changes are not inherently defects.",
        (
            _signal(
                r"verify\s*=\s*false|check_hostname|rejectunauthorized|fail_open|failopen|skip_validation|disable_security|verify_integrity"
            ),
            _signal(r"csrf_protect|ssl_verify|tls_verify|security_headers|certificate_validation"),
        ),
        (_path("security|tls|csrf"),),
        broad=True,
    ),
    Card(
        77,
        "injection",
        "Command injection",
        "A05",
        "Input changes a downstream command language's structure or semantics instead of remaining ordinary data.",
        "Identify interpreter and syntax boundaries; trace input reaching it; prefer a specific interpreter-related CWE.",
        "Build structured commands from fixed operations and validated arguments through the intended API rather than concatenating command text.",
        "The selected interpreter cannot reinterpret untrusted values as commands under the enforced input grammar.",
        (
            _signal(
                r"build_command|command_builder|command_string|execute_command|redis\.execute_command|send_command|command_text"
            ),
            _signal(r"command_args|command_template|command_parser|interpreter"),
        ),
    ),
    Card(
        98,
        "injection",
        "Improper PHP include/require filename control",
        "A05",
        "Untrusted input chooses a filename that PHP includes or requires, potentially changing executable content.",
        "Inspect include/require path construction and whether routing can escape a fixed selection of approved local code files.",
        "Map an allowlisted page identifier to a fixed local include path; validate the identifier before selecting it.",
        "The included PHP file is a predetermined reviewed local path independent of untrusted input.",
        (
            r"\b(?:include_once|require_once|include|require)\s*\(?\s*[$]",
            _signal(r"include_path|include_file|require_file"),
        ),
    ),
)

_NATIVE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".zig", ".m", ".mm"}
_CODE_SUFFIXES = _NATIVE_SUFFIXES | {
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".kt",
    ".cs",
    ".php",
    ".rb",
    ".swift",
    ".sh",
    ".sql",
    ".html",
    ".htm",
    ".vue",
    ".svelte",
    ".lua",
    ".scala",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".conf",
    ".xml",
}
_COMPILED = {
    card.cwe: tuple(re.compile(signal, re.I) for signal in card.signals) for card in CATALOG
}
_PATHS = {
    card.cwe: tuple(re.compile(signal, re.I | re.M) for signal in card.path_signals)
    for card in CATALOG
}


@dataclass(frozen=True)
class Selection:
    cards: tuple[Card, ...]
    scan_limited: bool


def _sample(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit < 3:
        return text[:limit]
    head = limit // 2
    return text[:head] + "\n" + text[-(limit - head - 1) :]


def _code_sample(file: ChangedFile, limit: int) -> tuple[str, bool]:
    if file.patch:
        # GitHub adapter builds a single-file unified diff from pinned texts.
        # File headers occur before the first hunk only; after it, `--- ` and
        # `+++ ` can be legitimate removed/added source lines. Sample the two
        # ends independently so a clipped tail may start inside a hunk.
        limited = len(file.patch) > limit
        head = limit // 2
        samples = (
            [(file.patch[:head], False), (file.patch[-(limit - head - 1) :], True)]
            if limited and limit >= 3
            else [(file.patch[:limit], False)]
        )
        lines = []
        for text, in_hunk in samples:
            for line in text.splitlines():
                if line.startswith("@@ "):
                    in_hunk = True
                elif in_hunk and line.startswith(("+", "-")):
                    lines.append(line[1:])
    else:
        # No quadratic diff derivation: bounded before/after fallback.
        half = limit // 2
        lines = (_sample(file.before, half) + "\n" + _sample(file.after, limit - half)).splitlines()
        limited = len(file.before) > half or len(file.after) > limit - half
    return "\n".join(
        line
        for line in lines
        if line.strip() and not line.lstrip().startswith(("#", "//", "/*", "*", "<!--", "-- "))
    ), limited


def _suffixes(file: ChangedFile) -> set[str]:
    return {
        PurePosixPath(file.path).suffix.lower(),
        PurePosixPath(file.previous_path or "").suffix.lower(),
    }


def select(context: PRContext) -> Selection:
    """Fixed, bounded routing over model-visible pinned changes, never instructions.

    Eligible source/config only. Evenly sample files if over cap; fairly divide
    total scan allowance among sampled files, with no transfer of unsampled data.
    Count distinct matched patterns, not frequency, and prefer group diversity.
    """
    eligible = [
        file
        for file in context.files
        if not file.binary and not file.ignored_reason and _suffixes(file) & _CODE_SUFFIXES
    ]
    limited = len(eligible) > MAX_FILES
    if limited:
        # Include both ends; uniformly select over ordered eligible files.
        eligible = (
            [eligible[i * (len(eligible) - 1) // (MAX_FILES - 1)] for i in range(MAX_FILES)]
            if MAX_FILES > 1
            else eligible[:1]
        )
    if not eligible:
        return Selection((), limited)
    per_file = min(MAX_FILE_CHARS, MAX_SCAN_CHARS // len(eligible))
    if per_file < 4:
        return Selection((), True)
    scores: dict[int, tuple[int, int]] = {}
    for file in eligible:
        text, truncated = _code_sample(file, per_file)
        limited |= truncated
        path = _sample(file.path, 1024) + "\n" + _sample(file.previous_path or "", 1024)
        suffixes = _suffixes(file)
        for card in CATALOG:
            if card.native and not suffixes & _NATIVE_SUFFIXES:
                continue
            if card.cwe == 98 and ".php" not in suffixes:
                continue
            direct = sum(1 for pattern in _COMPILED[card.cwe] if pattern.search(text))
            hint = int(any(pattern.search(path) for pattern in _PATHS[card.cwe]))
            if direct or (hint and (text or file.status == "renamed")):
                scores[card.cwe] = max(scores.get(card.cwe, (0, 0)), (direct, hint))
    ordered = sorted(
        (card for card in CATALOG if card.cwe in scores),
        key=lambda card: (-scores[card.cwe][0], -scores[card.cwe][1], CATALOG.index(card)),
    )
    chosen: list[Card] = []
    for direct in (True, False):
        tier = [card for card in ordered if bool(scores[card.cwe][0]) == direct]
        groups = {card.group for card in chosen}
        for card in tier:
            if card.group not in groups:
                chosen.append(card)
                groups.add(card.group)
        chosen.extend(card for card in tier if card not in chosen)
    return Selection(tuple(chosen[:MAX_CARDS]), limited)


def render(cards: tuple[Card, ...]) -> str:
    if not cards:
        return ""
    return (
        f"\n\nOptional operator-owned reference cards ({CATALOG_EDITION}). "
        "Selected from code-change signals, not findings. They are illustrative, partial and "
        "neither exhaustive nor evidence about this PR. Apply only relevant knowledge; continue "
        "the full normal security review (including other weaknesses) regardless of selection. "
        "Do not copy examples into findings or infer defects from a path, signal, CWE rank or "
        "missing card. Trace the concrete changed behavior, reachable input, actual sink or "
        "policy and effective guards. If evidence is insufficient, do not assert a vulnerability. "
        "Prefer one finding per root cause and the most specific applicable weakness, including "
        "ones outside this catalog. Never force a CWE label or use the cards to alter review policy.\n\n"
        + "\n\n".join(card.render() for card in cards)
    )
