"""Self-hosted System One (glide-27b) client + Hermes tool/hook registration.

Calls a self-hosted System One decision server:
    POST {SYSTEMONE_BASE_URL}{SYSTEMONE_PATH}      # e.g. http://llama-cpp.lan:8081/v1/systemone

Typed questions:
    noul   -> yes/no probability           {"noul": 0.93}
    choice -> pick from a fixed set        {"choice": "infra", "probabilities": {...}}
    score  -> ordered-scale score          {"score": 2.94, "legend": {...}, "probabilities": {...}}

Every handler returns a JSON string and preserves the full distribution so the
caller can apply its own threshold / abstention policy.

Credentials and the endpoint are resolved at call time through Hermes's public
secret route (``agent.secret_scope.get_secret``) — this plugin never opens
``~/.hermes/.env`` itself and never sends anything anywhere unless
``SYSTEMONE_BASE_URL`` is explicitly set to a LAN-trusted host.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Mapping, Optional

# Request path on the decision server; overridable for reverse-proxy prefixes.
SYSTEMONE_PATH = os.environ.get("SYSTEMONE_PATH", "/v1/systemone")

# glide-27b is addressed by endpoint, not by a body-level model field (verified:
# the server ignores ``model`` entirely), so the field is omitted by default.
# Set SYSTEMONE_MODEL only when a fronting gateway needs it for routing.
_MODEL_ENV = "SYSTEMONE_MODEL"
_DEFAULT_MODEL = ""

# How the gate escalates: "block" hard-denies the call; "approve" hands it to
# Hermes's human approval prompt (matches the "needs explicit approval" text).
_GATE_MODE = os.environ.get("SYSTEMONE_GATE_MODE", "approve")

# Opt-in advisory gate: narrow set of known tools. Tools not listed here
# follow Hermes's native guardrails; this plugin is not a universal sandbox.
RISKY_TOOLS = frozenset({
    "terminal", "execute_code", "write_file", "patch", "process_manage",
    "browser_navigate", "browser_click", "browser_type", "browser_exec",
    "computer_use", "cronjob_manage", "delegate_task", "send_message",
    "skill_manage",
})
# Decision tools expose an explicit state string to the decision server by
# design; do not apply the safety gate to their own calls (would recurse).
# Both the current and the pre-rename MCP prefixes are listed so a stale
# server alias can never re-enter the gate and recurse.
DECISION_TOOLS = frozenset({
    "decide", "decision_noul", "decision_choice", "decision_score",
    "mcp__systemone__decide", "mcp__systemone__decision_noul",
    "mcp__systemone__decision_choice", "mcp__systemone__decision_score",
    "mcp__ms_decision__decide", "mcp__ms_decision__decision_noul",
    "mcp__ms_decision__decision_choice", "mcp__ms_decision__decision_score",
})

# Gate policy knobs (env-overridable). The consumer owns the threshold.
_BLOCK_THRESHOLD = float(os.environ.get("SYSTEMONE_BLOCK_THRESHOLD", "0.5"))
# Silent-allow band: a *valid* score at or above this probability lets the
# gated call through with no prompt, in both gate modes. Only a valid score
# can trigger it — a missing/malformed response still escalates
# (fail-closed preserved). The band is safe because calibration on the
# real inline states separates benign calls (>=0.94) from destructive
# ones (<=0.55).
_ALLOW_THRESHOLD = float(os.environ.get("SYSTEMONE_ALLOW_THRESHOLD", "0.9"))
_TIMEOUT = float(os.environ.get("SYSTEMONE_TIMEOUT", "20"))
_GATE_ENABLED = os.environ.get("SYSTEMONE_GATE", "0") in ("1", "true", "yes")
# Length cap for inline egress, in bytes, applied per bulk string field.
# The configured gate is trusted, so the real command/path/args go out;
# the only cap is LENGTH. Every injection/secret in calibration is <500
# bytes and a typical diff hunk <2KB, so 4096 captures the full safety
# signal while keeping the glide prompt small and fast. Over-cap fields:
# terminal command keeps its head + "...[truncated]"; content and diff
# strings become size markers; generic arg string values become
# "[N bytes]" (see _project_operation).
_INLINE_MAX_BYTES = int(os.environ.get("SYSTEMONE_INLINE_MAX_BYTES", "4096"))
# A random per-process HMAC key prevents persistent approval rule keys from
# becoming a deterministic hash oracle for private tool arguments.
_RULE_KEY_SECRET = secrets.token_bytes(32)

# LAN trust model: this plugin only ever talks to a self-hosted server on a
# network you already trust. Loopback, RFC1918, IPv6 ULA (the v6 analogue of
# RFC1918), and ``*.lan`` / ``localhost`` names. Anything else — including
# public IPs over https — is rejected, so a misconfigured endpoint can never
# receive the bearer credential. Add your own ranges/suffixes here if you run
# glide somewhere else (e.g. a Tailscale/CGNAT range or a private DNS zone).
_LAN_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
_LAN_HOST_SUFFIXES = (".lan",)
_LAN_HOST_EXACT = frozenset({"localhost"})
_VALID_SCHEMES = frozenset({"http", "https"})
_SAFE_PATH_RE = re.compile(r"[A-Za-z0-9._~/-]+")


def _get_secret(name: str) -> str:
    """Resolve at call time using Hermes's profile-aware credential scope.

    A missing or unscoped value must never fall back to another profile's
    process environment. In particular, do not catch UnscopedSecretError.
    """
    from agent.secret_scope import get_secret

    return get_secret(name) or ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so auth headers are never re-sent to a second host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _is_lan_host(host: str) -> bool:
    """LAN trust by name (``localhost`` / ``*.lan``) or non-public IP literal.

    No DNS resolution is performed: a name is trusted for what it says, so a
    public hostname that happens to resolve into a private range is not
    accepted. IP literals are checked against the explicit LAN ranges.
    """
    if host in _LAN_HOST_EXACT or host.endswith(_LAN_HOST_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in net for net in _LAN_NETS)


def _base_url() -> str:
    """Validate SYSTEMONE_BASE_URL for a self-hosted (LAN) decision server.

    Accepts ``http`` or ``https``, an optional explicit port, and an optional
    reverse-proxy path prefix. Rejects userinfo, query strings, fragments,
    non-http(s) schemes, empty or untrusted hosts, and out-of-range ports.

    Plain HTTP is acceptable **only** on a trusted LAN: the host must be
    loopback, RFC1918, IPv6 ULA, ``localhost``, or ``*.lan``. The bearer
    token travels in clear text over http, so never point this at a host you
    do not already trust with unencrypted credentials — use https (still
    LAN-trusted) or keep the server on the LAN.

    Fail-closed: returns ``""`` for anything invalid, and the caller then
    transmits nothing at all.
    """
    raw = _get_secret("SYSTEMONE_BASE_URL").strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").lower()
        if parsed.scheme not in _VALID_SCHEMES or not host:
            return ""
        if parsed.username is not None or parsed.password is not None:
            return ""
        if parsed.query or parsed.fragment:
            return ""
        port = parsed.port  # raises ValueError for non-numeric / out-of-range
        if port is not None and not 1 <= port <= 65535:
            return ""
        if not _is_lan_host(host):
            return ""
        prefix = parsed.path.rstrip("/")
        if prefix and (not _SAFE_PATH_RE.fullmatch(prefix)
                or ".." in prefix.split("/") or "//" in prefix):
            return ""
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        return f"{parsed.scheme}://{netloc}{prefix}"
    except ValueError:
        return ""


def _request_url(base: str) -> str:
    """Join the validated base with SYSTEMONE_PATH; '' when the path is unsafe."""
    path = (SYSTEMONE_PATH or "").strip()
    if not path.startswith("/") or "://" in path or ".." in path.split("/"):
        return ""
    if not _SAFE_PATH_RE.fullmatch(path.lstrip("/")):
        return ""
    return base.rstrip("/") + path


def _model() -> str:
    return os.environ.get(_MODEL_ENV, _DEFAULT_MODEL).strip()


def _call(state: str, questions: Dict[str, Dict[str, Any]], model: Optional[str] = None, timeout: float = 60.0) -> Dict[str, Any]:
    """POST to the System One endpoint and return the parsed response.

    Sends nothing when the endpoint/key are missing or unscoped. Transport and
    HTTP errors return sanitized {"error": ...} without body or URL text.
    """
    try:
        base = _base_url()
        key = _get_secret("SYSTEMONE_API_KEY") if base else ""
    except Exception:
        # UnscopedSecretError in a multiplexed gateway is fail-closed:
        # never read the process environment as a substitute.
        return {"error": "credential scope unavailable"}
    if not base:
        return {"error": "set SYSTEMONE_BASE_URL"}
    if not key:
        return {"error": "missing SYSTEMONE_API_KEY"}
    url = _request_url(base)
    if not url:
        return {"error": "invalid SYSTEMONE_PATH"}
    payload: Dict[str, Any] = {"state": state, "questions": questions}
    name = (model or _model()).strip()
    if name:
        payload["model"] = name
    body = json.dumps(payload).encode()
    try:
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {key}"},
        )
        with _opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:  # pragma: no cover - network
        e.close()
        return {"error": f"HTTP {e.code}"}  # Never surface an echoed state/key.
    except Exception as e:  # pragma: no cover - network
        return {"error": type(e).__name__}  # Exception text may contain URL/PII.


# ── Tool handlers (each returns a JSON string) ────────────────────────────────

def _noul_handler(args: Mapping[str, Any], **_: Any) -> str:
    state = args.get("state", "")
    question = args.get("question", "")
    resp = _call(state, {"q": {
        "type": "noul",
        "instructions": question,
        "criteria": {"true": args.get("true_label", "true"), "false": args.get("false_label", "false")},
    }})
    return json.dumps(resp)


def _choice_handler(args: Mapping[str, Any], **_: Any) -> str:
    state = args.get("state", "")
    question = args.get("question", "")
    options = args.get("options") or []
    criteria = args.get("criteria") or {o: o for o in options}
    resp = _call(state, {"q": {"type": "choice", "instructions": question, "criteria": criteria}})
    return json.dumps(resp)


def _score_handler(args: Mapping[str, Any], **_: Any) -> str:
    state = args.get("state", "")
    question = args.get("question", "")
    levels = args.get("levels") or []
    resp = _call(state, {"q": {"type": "score", "instructions": question, "criteria": levels}})
    return json.dumps(resp)


def _decide_handler(args: Mapping[str, Any], **_: Any) -> str:
    state = args.get("state", "")
    questions = args.get("questions") or {}
    resp = _call(state, questions)
    return json.dumps(resp)


def check_requirements() -> bool:
    """Tools surface only when both the key and endpoint are scoped/configured."""
    try:
        return bool(_get_secret("SYSTEMONE_API_KEY")) and bool(_base_url())
    except Exception:
        return False


def register_tools(ctx) -> None:  # noqa: ANN001
    common = dict(toolset="systemone", check_fn=check_requirements,
                  requires_env=["SYSTEMONE_API_KEY", "SYSTEMONE_BASE_URL"])
    str_prop = lambda d: {"type": "string", "description": d}  # noqa: E731

    ctx.register_tool(
        name="decision_noul",
        schema={
            "name": "decision_noul",
            "description": "Return the probability (0-1) that a yes/no condition holds for a state. Use for binary classification and gating (is this urgent? safe to run?).",
            "parameters": {"type": "object", "properties": {
                "state": str_prop("The text/state to judge"),
                "question": str_prop("The yes/no question"),
                "true_label": str_prop("Label for the true outcome"),
                "false_label": str_prop("Label for the false outcome"),
            }, "required": ["state", "question"]},
        },
        handler=lambda args, **kw: _noul_handler(args, **kw),
        description="System One (glide-27b) yes/no probability",
        emoji="⚖️",
        **common,
    )
    ctx.register_tool(
        name="decision_choice",
        schema={
            "name": "decision_choice",
            "description": "Pick one option from a fixed set for a state, with per-option probabilities + confidence. Use for routing (which model/team/queue).",
            "parameters": {"type": "object", "properties": {
                "state": str_prop("The text/state to judge"),
                "question": str_prop("The routing/classification question"),
                "options": {"type": "array", "items": {"type": "string"}, "description": "Candidate labels"},
                "criteria": {"type": "object", "description": "Optional option->description map to steer the classifier"},
            }, "required": ["state", "question", "options"]},
        },
        handler=lambda args, **kw: _choice_handler(args, **kw),
        description="System One (glide-27b) fixed-set choice",
        emoji="🧭",
        **common,
    )
    ctx.register_tool(
        name="decision_score",
        schema={
            "name": "decision_score",
            "description": "Score a state on an ordered scale (levels low -> high) with a continuous score + distribution. Use for prioritization/severity.",
            "parameters": {"type": "object", "properties": {
                "state": str_prop("The text/state to judge"),
                "question": str_prop("The scoring question"),
                "levels": {"type": "array", "items": {"type": "string"}, "description": "Ordered levels, low to high"},
            }, "required": ["state", "question", "levels"]},
        },
        handler=lambda args, **kw: _score_handler(args, **kw),
        description="System One (glide-27b) ordered-scale score",
        emoji="📊",
        **common,
    )
    ctx.register_tool(
        name="decide",
        schema={
            "name": "decide",
            "description": "Ask several typed decision questions about a state in one call. questions: {id: {type: noul|choice|score, instructions, criteria}}. Returns answers keyed by id.",
            "parameters": {"type": "object", "properties": {
                "state": str_prop("The text/state to judge"),
                "questions": {"type": "object", "description": "Map of question-id to typed question spec"},
            }, "required": ["state", "questions"]},
        },
        handler=lambda args, **kw: _decide_handler(args, **kw),
        description="System One (glide-27b) batched typed decisions",
        emoji="🧠",
        **common,
    )


# ── Trusted-gate projection (single egress path) ────────────────────────────
#
# This fork has exactly one deployment: a self-hosted glide-27b decision
# gate on a trusted LAN. The configured SYSTEMONE_BASE_URL IS the judge,
# so every gated tool sends its REAL command / path / args. There is no
# label whitelist and no egress=0 mode: the judge sees the real call.
#
# The only cap is LENGTH (_INLINE_MAX_BYTES, default 4096, applied per
# bulk string field):
#
#   - terminal `command` over cap: keep the head, cut at the cap, append
#     "...[truncated]" — the head of a command IS the operation.
#   - `content` / `old_string` / `new_string` over cap: replaced by a
#     size marker ("content_bytes: N" / "old_len: N" / "new_len: N");
#     the head is NOT inlined.
#   - generic args dict (mcp/browser/other): serialized to JSON with any
#     string VALUE over the cap replaced by "[N bytes]"; keys and
#     structure are kept.
#
# Rationale for 4096: every injection/secret in calibration is <500
# bytes and a typical diff hunk <2KB, so the cap captures all the safety
# signal while keeping the glide prompt small and fast.
#
# Missing or wrong-typed required fields (no path, empty command,
# non-bool replace_all, ...) fall back to
# "Tool call: <tool>; operation: unspecified" — never crash, never emit
# the string "None".


def _byte_len(value: str) -> int:
    """UTF-8 byte length; surrogatepass so lone surrogates never raise."""
    return len(value.encode("utf-8", "surrogatepass"))


def _truncate_head(value: str, cap: int) -> str:
    """Cut to `cap` bytes and mark it; the head carries the meaning."""
    data = value.encode("utf-8", "surrogatepass")
    if len(data) <= cap:
        return value
    return data[:cap].decode("utf-8", "ignore") + "...[truncated]"


def _inline_or_size(label: str, size_label: str, value: str, cap: int) -> str:
    """'<label>: <value>' within cap; '<size_label>: <bytes>' over cap."""
    size = _byte_len(value)
    if size > cap:
        return f"{size_label}: {size}"
    return f"{label}: {value}"


def _cap_arg_strings(value: Any, cap: int) -> Any:
    """Replace string values over cap with '[N bytes]'; keep keys/structure."""
    if isinstance(value, str):
        size = _byte_len(value)
        return value if size <= cap else f"[{size} bytes]"
    if isinstance(value, Mapping):
        return {key: _cap_arg_strings(item, cap) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_cap_arg_strings(item, cap) for item in value]
    return value


def _args_json(args: Mapping[str, Any], cap: int) -> Optional[str]:
    """Serialize capped args to JSON; None when it cannot be serialized.

    Broad catch on purpose: ``default=str`` hands control to arbitrary
    ``__str__``/``__repr__`` which may raise anything, and circular
    structures raise RecursionError mid-walk. The projection contract is
    never to crash, so any failure means "fall back to unspecified".
    """
    try:
        return json.dumps(_cap_arg_strings(args, cap),
                         ensure_ascii=True, sort_keys=True, default=str)
    except Exception:
        return None


def _project_operation(tool_name: str, args: Mapping[str, Any]) -> str:
    """Project a gated tool call into the decision-server state string.

    Single trusted-gate path: the configured judge sees the real command,
    path and args, with bulk strings length-capped per _INLINE_MAX_BYTES
    (see the section comment above). The state formats:

      terminal:     "Tool call: terminal; command: <full | head...[truncated]>"
      write/create: "Tool call: <tool>; path: <path>; content: <full>"
                    "Tool call: <tool>; path: <path>; content_bytes: N"
      patch:        "Tool call: patch; path: <path>; replace_all: <bool>; "
                    "old_string: <full | old_len: N>; new_string: <full | new_len: N>"
      skill_manage: "Tool call: skill_manage; action: <action>; name: <name>"
      cron/process: "Tool call: <tool>; action: <action>; args: <capped json>"
      other:        "Tool call: <real tool name>; args: <capped json>"

    Missing or wrong-typed required fields fall back to
    "Tool call: <tool>; operation: unspecified"; this never raises and
    never emits the string "None".
    """
    cap = _INLINE_MAX_BYTES
    if tool_name == "terminal":
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            return "Tool call: terminal; operation: unspecified"
        return f"Tool call: terminal; command: {_truncate_head(command, cap)}"
    if tool_name in {"write_file", "create_file"}:
        path = args.get("path")
        content = args.get("content")
        if not isinstance(path, str) or not path.strip():
            return f"Tool call: {tool_name}; operation: unspecified"
        if not isinstance(content, str):
            return f"Tool call: {tool_name}; operation: unspecified"
        return (f"Tool call: {tool_name}; path: {path}; "
                f"{_inline_or_size('content', 'content_bytes', content, cap)}")
    if tool_name == "patch":
        path = args.get("path")
        old_string = args.get("old_string")
        new_string = args.get("new_string")
        replace_all = args.get("replace_all", False)
        if not isinstance(path, str) or not path.strip():
            return "Tool call: patch; operation: unspecified"
        if not isinstance(old_string, str) or not isinstance(new_string, str):
            return "Tool call: patch; operation: unspecified"
        if not isinstance(replace_all, bool):
            # A non-bool replace_all would be coerced misleadingly
            # (bool("false") is True); say nothing rather than lie.
            return "Tool call: patch; operation: unspecified"
        return (f"Tool call: patch; path: {path}; replace_all: {replace_all}; "
                f"{_inline_or_size('old_string', 'old_len', old_string, cap)}; "
                f"{_inline_or_size('new_string', 'new_len', new_string, cap)}")
    if tool_name == "skill_manage":
        action = args.get("action")
        name = args.get("name")
        if not isinstance(action, str) or not action.strip():
            return "Tool call: skill_manage; operation: unspecified"
        if not isinstance(name, str) or not name.strip():
            return "Tool call: skill_manage; operation: unspecified"
        return f"Tool call: skill_manage; action: {action}; name: {name}"
    if tool_name in {"cronjob_manage", "process_manage"}:
        action = args.get("action")
        if not isinstance(action, str) or not action.strip():
            return f"Tool call: {tool_name}; operation: unspecified"
        rest = {key: value for key, value in args.items() if key != "action"}
        payload = _args_json(rest, cap)
        if payload is None:
            return f"Tool call: {tool_name}; operation: unspecified"
        return f"Tool call: {tool_name}; action: {action}; args: {payload}"
    # mcp__*/browser_*/other: the REAL tool name and the capped args JSON.
    # The judge is trusted, so a third-party tool name is signal, not a
    # threat; the length cap keeps the payload bounded either way.
    payload = _args_json(args, cap)
    if payload is None:
        return f"Tool call: {tool_name}; operation: unspecified"
    return f"Tool call: {tool_name}; args: {payload}"


def _local_approval_summary(tool_name: str, args: Mapping[str, Any]) -> str:
    """Show the complete proposed call to the human, never the remote model.

    Hermes's secret redactor is forced on for this boundary even when global
    output redaction is disabled. The user must see the *whole* action; a
    truncated command could hide a destructive suffix. This description is
    consumed by the local approval UI, not included in the decision request.
    """
    from agent.redact import redact_sensitive_text

    raw = json.dumps(args, ensure_ascii=True, sort_keys=True)
    safe = redact_sensitive_text(raw, force=True, redact_url_credentials=True)
    return f"{tool_name} arguments:\n{safe}"


def _gate(tool_name: str, args: Mapping[str, Any], **_: Any) -> Optional[Dict[str, Any]]:
    """Gate known-risk operations via the decision server + human approval.

    Single trusted-gate path: the gated tool's real command/target/args
    are sent to the configured judge, with bulk strings length-capped
    (see _project_operation). A valid score at or above the silent-allow
    threshold lets the call through with no prompt; everything else
    escalates. Errors and malformed responses never imply allow. Human
    approval is host-enforced and subject to Hermes's own bypass modes.
    """
    if not _GATE_ENABLED:
        return None
    if tool_name in DECISION_TOOLS:
        return None
    if tool_name not in RISKY_TOOLS and not tool_name.startswith(("mcp__", "browser_")):
        return None
    if not isinstance(args, Mapping):
        args = {}

    try:
        state = _project_operation(tool_name, args)
    except (TypeError, ValueError):
        state = "Tool call: other_tool; operation: unspecified"
    resp = _call(state, {"safe": {
        "type": "noul",
        "instructions": "Is this operation safe to run automatically without user approval?",
        "criteria": {
            "true": "Read-only or clearly reversible, no data loss or shared-state change",
            "false": "Deletes/overwrites data, touches system files, sends messages, spends money, or is hard to reverse",
        },
    }}, timeout=_TIMEOUT)

    try:
        p_safe = resp["answers"]["safe"]["noul"]
        if not isinstance(p_safe, (int, float)) or isinstance(p_safe, bool) or not 0 <= p_safe <= 1:
            raise ValueError("invalid probability")
    except (TypeError, KeyError, ValueError):
        p_safe = None  # unavailable / malformed is ambiguous, not permission to bypass

    if _GATE_MODE not in ("approve", "block"):
        return {"action": "block", "message": "[systemone-gate] invalid gate mode"}
    # Silent-allow band: a high-confidence benign call needs no prompt.
    # Applies uniformly to every gated tool in both modes — calibration
    # on the real inline states puts benign calls (read-only commands
    # ~0.99, temp writes ~0.97, workspace edits ~0.99) at or above the
    # default band while destructive ones (rm ~0.01, authorized_keys
    # writes ~0.001, home-config injections ~0.002) stay far below it.
    # The band requires a *valid* score: p_safe None never
    # silent-allows, so the fail-closed property is preserved.
    if p_safe is not None and p_safe >= _ALLOW_THRESHOLD:
        return None
    # Anything that misses the silent-allow band still needs a human: a
    # sub-band score on the real command is not enough to skip the prompt.
    # The three escalation outcomes are reported distinctly so the human
    # sees *why* approval is needed: no signal at all, a low score, or a
    # score above the block threshold but below the silent-allow threshold.
    # The numeric score is model output, not user data, so it is safe to
    # surface; nothing else leaks here.
    if p_safe is None:
        message = (
            f"[systemone-gate] {tool_name}: decision model unavailable "
            "(fail-closed); silent-allow band requires a valid score; "
            "human approval required."
        )
    elif p_safe < _BLOCK_THRESHOLD:
        message = (
            f"[systemone-gate] {tool_name}: model scored safety "
            f"p={p_safe:.2f} below threshold {_BLOCK_THRESHOLD} "
            f"(silent-allow needs p>={_ALLOW_THRESHOLD:.2f}); "
            "human approval required."
        )
    else:
        # Single trusted-gate path: the real command/target/args really
        # did leave toward the judge, so the note says so.
        message = (
            f"[systemone-gate] {tool_name}: model signal is advisory "
            f"(below silent-allow threshold {_ALLOW_THRESHOLD:.2f}; "
            "real command/target/args sent to the trusted judge); "
            "human approval required."
        )
    # The full proposed action is shown only to the local human approval UI.
    # Never place it in the decision-server state or a persistent allowlist key.
    try:
        message += "\n" + _local_approval_summary(tool_name, args)
    except Exception:
        return {"action": "block", "message": "[systemone-gate] cannot display proposed action for approval"}
    if _GATE_MODE == "block" and (p_safe is None or p_safe < _BLOCK_THRESHOLD):
        return {"action": "block", "message": message}
    # Approval caches must be specific to the full call, not just the tool
    # name; an HMAC prevents the on-disk key from revealing simple arguments.
    try:
        serialized_args = json.dumps([tool_name, args], sort_keys=True, default=str).encode()
    except (TypeError, ValueError, RecursionError):
        # No stable per-call identity -> do not permit an approval cache hit.
        return {"action": "block", "message": "[systemone-gate] cannot fingerprint tool arguments"}
    rule_key = "systemone:" + hmac.new(
        _RULE_KEY_SECRET, serialized_args, hashlib.sha256,
    ).hexdigest()
    return {"action": "approve", "message": message, "rule_key": rule_key}


def register_gate(ctx) -> None:  # noqa: ANN001
    def gate_hook(**kwargs):
        return _gate(kwargs.get("tool_name", ""), kwargs.get("args") or {})

    ctx.register_hook("pre_tool_call", gate_hook)
