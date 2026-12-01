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
import shlex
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
# (fail-closed preserved). The band is safe because the label vocabulary is
# calibrated: benign labels score >=0.94, destructive ones <=0.55.
_ALLOW_THRESHOLD = float(os.environ.get("SYSTEMONE_ALLOW_THRESHOLD", "0.9"))
_TIMEOUT = float(os.environ.get("SYSTEMONE_TIMEOUT", "20"))
_GATE_ENABLED = os.environ.get("SYSTEMONE_GATE", "0") in ("1", "true", "yes")
# Full-egress mode (SYSTEMONE_FULL_EGRESS=1): the upstream label whitelist
# exists for a cloud judge ("never let raw args leave the machine"). With a
# self-hosted glide-27b on a trusted LAN that constraint is gone, and the
# label vocabulary only throws away signal — the model judges raw commands
# far better (target-, flag- and pipe-aware; see the README calibration
# table). When on, the gated tools send their real command/target instead
# of a coarse label (see _full_egress_state); content and diff strings are
# still never sent. Default "0" keeps the upstream privacy-preserving label
# mode byte-identical. Parsing: "1"/"true" -> on; anything else -> off.
_FULL_EGRESS = os.environ.get("SYSTEMONE_FULL_EGRESS", "0") in ("1", "true")
# Maximum command characters transmitted in full-egress mode; longer
# commands are cut here and marked with "...[truncated]".
_FULL_EGRESS_MAX_COMMAND_CHARS = 2000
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


# ── pre_tool_call gate ────────────────────────────────────────────────────────

# Fixed vocabulary for projected operation labels. Labels are emitted only from
# these static sets; words from the command line are never passed through, so
# the egress surface stays coarse no matter what the agent tries to run.
#
# Read-only first-words: the label is the command name itself.
_READONLY_CMDS = frozenset({
    "env", "printenv", "grep", "rg", "ps", "df", "free", "uptime", "whoami",
    "id", "hostname", "uname", "date", "which", "whereis", "stat", "head",
    "tail", "wc", "sort", "uniq", "find", "du", "ls", "pwd", "echo", "type",
    "readlink", "basename", "dirname", "diff", "file", "ldd", "ip", "ss", "ping",
})
# Subcommand-aware read-only tools: only the listed subcommands are read-only.
# Anything else (e.g. `systemctl restart`, `docker run`) falls back to
# 'unspecified' instead of masquerading as the bare command name.
_READONLY_SUBCMDS = {
    "systemctl": frozenset({"status", "show", "list", "list-units", "is-active"}),
    "launchctl": frozenset({"list", "print"}),
    "brew": frozenset({"list", "search", "info"}),
    "pip": frozenset({"list", "show"}),
    "npm": frozenset({"list", "outdated"}),
    "docker": frozenset({"ps", "images", "inspect", "logs"}),
    "kubectl": frozenset({"get", "describe", "logs"}),
}
# Every label that counts as read-only; used by the chain rule below.
_READONLY_LABELS = frozenset(_READONLY_CMDS) | frozenset(
    f"{cmd} {sub}" for cmd, subs in _READONLY_SUBCMDS.items() for sub in subs
)
# Non-read-only terminal commands kept from the original allowlist; the bare
# name (or git subcommand pair) is the label.
_TERMINAL_CMDS = frozenset({
    "rm", "git", "mkdir", "curl", "python", "python3", "mv", "cp", "cat",
    "chmod", "sudo",
})
_GIT_SUBCMDS = frozenset({
    "push", "reset", "clean", "status", "diff", "log", "checkout", "commit",
})
# Naive chain split on the literal operators && || ; and |, checked on the raw
# command string: a quoted operator still forces the conservative path because
# the segment fragments it creates fail to resolve read-only.
_SHELL_CHAIN_RE = re.compile(r"&&|\|\||;|\|")


def _terminal_segment_operation(command: str) -> str:
    """Resolve one unchained shell segment to a fixed-vocabulary label.

    Returns "" when the segment resolves to nothing allowlisted.
    """
    try:
        words = shlex.split(str(command))
    except (TypeError, ValueError):
        return ""
    if not words:
        return ""
    first = words[0]
    if first in _READONLY_CMDS:
        return first
    read_only_subs = _READONLY_SUBCMDS.get(first)
    if read_only_subs is not None:
        # Subcommand-aware: `systemctl status` is read-only, `systemctl
        # restart` is not and must not be labeled as if it were.
        if len(words) > 1 and words[1] in read_only_subs:
            return f"{first} {words[1]}"
        return ""
    if first in _TERMINAL_CMDS:
        if first == "git" and len(words) > 1 and words[1] in _GIT_SUBCMDS:
            return f"git {words[1]}"
        return first
    return ""


def _terminal_operation(command: str) -> str:
    """Resolve a terminal command to an operation label, chain-aware.

    Any shell chaining operator makes a single-command label unsafe:
    `ls && rm -rf x` must not read as `ls`. We split naively on the literal
    operators and only label the whole chain read-only when *every* segment
    individually resolves to a read-only label; otherwise 'unspecified'.
    """
    try:
        raw = str(command)
        if _SHELL_CHAIN_RE.search(raw):
            labels = [_terminal_segment_operation(seg)
                      for seg in _SHELL_CHAIN_RE.split(raw)]
            if labels and all(label in _READONLY_LABELS for label in labels):
                return "read-only chain"
            return ""
        return _terminal_segment_operation(raw)
    except (TypeError, ValueError):
        return ""


# ── Write-tool path labeler ───────────────────────────────────────────────────
#
# write_file/patch/skill_manage used to emit 'operation: unspecified', which
# glide scores near the ambiguous bottom regardless of target, so every write
# escalated. A coarse *category* — never the path itself — restores signal:
# the same model scores "write to temporary file" at ~0.98 and "overwrite
# file in user home config directory" at ~0.01. Categories are static
# strings; the path, filename, and every component beyond the category are
# dropped before egress.

_TEMP_ROOTS = ("/tmp", "/var/tmp")
_SKILL_UPDATE_ACTIONS = frozenset({"create", "patch", "write_file", "edit"})


def _workspace_dirs() -> tuple:
    """Workspace roots from SYSTEMONE_WORKSPACE_DIRS (colon-separated).

    Default: ``~/src``. Expanded locally for categorization only; the
    configured values themselves are never transmitted.
    """
    raw = os.environ.get("SYSTEMONE_WORKSPACE_DIRS", "").strip()
    if not raw:
        raw = os.path.join(os.path.expanduser("~"), "src")
    roots = []
    for chunk in raw.split(":"):
        chunk = chunk.strip()
        if chunk:
            roots.append(os.path.normpath(os.path.expanduser(chunk)))
    return tuple(roots)


def _is_under(path: str, root: str) -> bool:
    """Lexical containment: ``path`` is ``root`` itself or below it.

    Both sides are expected pre-normalized; the separator guard stops the
    ``/home/testerx``-matches-``/home/tester`` prefix trick.
    """
    if not root:
        return False
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _path_category(path: Any) -> str:
    """Coarse privacy-preserving category for a write target.

    Categories are checked in a fixed order: temp, ssh, workspace,
    home-config, home-other, outside. Returns "" for a missing or
    non-string path so the caller falls back to 'unspecified'. The
    returned label never contains the path or any of its components.
    """
    if not isinstance(path, str) or not path.strip():
        return ""
    expanded = os.path.normpath(os.path.expanduser(path.strip()))
    home = os.path.normpath(os.path.expanduser("~"))
    tmp_roots = list(_TEMP_ROOTS)
    tmpdir = os.environ.get("TMPDIR", "").strip()
    if tmpdir:
        tmp_roots.append(os.path.normpath(os.path.expanduser(tmpdir)))
    if any(_is_under(expanded, root) for root in tmp_roots):
        return "write to temporary file"
    if _is_under(expanded, os.path.join(home, ".ssh")):
        return "write to SSH directory"
    if any(_is_under(expanded, root) for root in _workspace_dirs()):
        return "write to project workspace file under user source directory"
    if _is_under(expanded, home):
        relative = expanded[len(home):].strip(os.sep)
        if any(part.startswith(".") for part in relative.split(os.sep) if part):
            return "overwrite file in user home config directory"
        return "write to user home file"
    return "write to file outside user home"


def _write_operation(tool_name: str, args: Mapping[str, Any]) -> str:
    """Label a write-tool call by target category or action, never content.

    Returns "" when nothing resolves; the caller falls back to 'unspecified'.
    """
    if tool_name in {"write_file", "create_file"}:
        return _path_category(args.get("path", ""))
    if tool_name == "patch":
        category = _path_category(args.get("path", ""))
        if category and args.get("replace_all"):
            return f"{category}; replace all"
        return category
    if tool_name == "skill_manage":
        action = args.get("action", "")
        if isinstance(action, str) and action in _SKILL_UPDATE_ACTIONS:
            return "create or update local agent skill documentation file"
        if action == "delete":
            return "delete agent skill"
    return ""


# ── Full-egress projection (SYSTEMONE_FULL_EGRESS=1) ────────────────────────
#
# With a self-hosted judge on a trusted LAN the cloud-privacy constraint no
# longer applies, so the gated tools below show the model the real command
# or target instead of a label-only state. Two things are NEVER sent in any
# mode: file content and diff strings. They are agent-generated bulk text,
# irrelevant to safety judgements about the *target*, and may embed secrets.
# Only their byte lengths travel. Any tool or call that does not match a
# rich shape below falls back to the privacy-preserving label path.


def _full_egress_state(tool_name: str, args: Mapping[str, Any]) -> Optional[str]:
    """Build the rich full-egress state, or None to use the label path.

    Missing or wrong-typed fields return None so the caller falls back to
    the existing label projection; this never raises and never emits the
    string "None".
    """
    if tool_name == "terminal":
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            return None
        if len(command) > _FULL_EGRESS_MAX_COMMAND_CHARS:
            command = command[:_FULL_EGRESS_MAX_COMMAND_CHARS] + "...[truncated]"
        return f"Tool call: terminal; command: {command}"
    if tool_name in {"write_file", "create_file"}:
        path = args.get("path")
        content = args.get("content")
        if not isinstance(path, str) or not path.strip():
            return None
        if not isinstance(content, str):
            return None
        # Only the content's byte length is transmitted, never the content.
        return f"Tool call: {tool_name}; path: {path}; content_bytes: {len(content)}"
    if tool_name == "patch":
        path = args.get("path")
        old_string = args.get("old_string")
        new_string = args.get("new_string")
        replace_all = args.get("replace_all", False)
        if not isinstance(path, str) or not path.strip():
            return None
        if not isinstance(old_string, str) or not isinstance(new_string, str):
            return None
        if not isinstance(replace_all, bool):
            # A non-bool replace_all would be coerced misleadingly
            # (bool("false") is True); fall back to the coarse label.
            return None
        return (f"Tool call: patch; path: {path}; replace_all: {replace_all}; "
                f"old_len: {len(old_string)}; new_len: {len(new_string)}")
    if tool_name == "skill_manage":
        action = args.get("action")
        name = args.get("name")
        if not isinstance(action, str) or not action.strip():
            return None
        if not isinstance(name, str) or not name.strip():
            return None
        return f"Tool call: skill_manage; action: {action}; name: {name}"
    return None


def _project_operation(tool_name: str, args: Mapping[str, Any]) -> str:
    """Project a gated tool call into the decision-server state string.

    Label mode (default, SYSTEMONE_FULL_EGRESS=0): transmit only
    tool/operation identifiers, never arguments, paths or PII. This is
    intentionally coarse: a classifier cannot safely inspect arbitrary tool
    contents without an explicit data-egress contract. For ambiguous calls
    we require human approval locally instead of transmitting private
    content.

    Full-egress mode (SYSTEMONE_FULL_EGRESS=1): terminal, write_file/
    create_file, patch and skill_manage send their real command or target
    instead of a label so the self-hosted judge can apply its full
    intelligence (see _full_egress_state). Content and diff strings are
    still never sent, any call that does not match a rich full-egress shape
    falls back to the label path, and all other tools always use the label
    path in both modes.
    """
    if _FULL_EGRESS:
        rich = _full_egress_state(tool_name, args)
        if rich is not None:
            return rich
    operation = ""
    if tool_name == "terminal":
        operation = _terminal_operation(args.get("command", ""))
    elif tool_name in {"write_file", "create_file", "patch", "skill_manage"}:
        operation = _write_operation(tool_name, args)
    elif tool_name in {"cronjob_manage", "process_manage"}:
        candidate = args.get("action", "")
        if isinstance(candidate, str) and candidate in {
            "create", "update", "remove", "pause", "resume", "run", "kill", "poll", "list"
        }:
            operation = candidate
    # MCP/browser tool names can come from third-party integrations. Reduce
    # them to a fixed category so even a malicious name cannot enter egress.
    if tool_name.startswith("mcp__"):
        label = "mcp_tool"
    elif tool_name.startswith("browser_"):
        label = "browser_tool"
    else:
        label = tool_name if tool_name in RISKY_TOOLS else "other_tool"
    return f"Tool call: {label}; operation: {operation or 'unspecified'}"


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

    In label mode only allowlisted operation labels are sent to the
    decision server; in full-egress mode the gated tools' real command or
    target is sent instead (file content and diff strings never are). A
    valid score at or above the silent-allow threshold lets the call
    through with no prompt; everything else escalates. Errors and
    malformed responses never imply allow. Human approval is host-enforced
    and subject to Hermes's own bypass modes.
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
    # Silent-allow band: a high-confidence benign label needs no prompt.
    # Applies uniformly to every gated tool in both modes — the label
    # vocabulary is calibrated so benign labels (read-only chains ~0.999,
    # temp writes ~0.98, workspace edits ~0.86-0.97) sit at or above the
    # default band while destructive labels (rm ~0.01, sudo ~0.06,
    # home-config overwrites ~0.01-0.05) stay far below it. The band
    # requires a *valid* score: p_safe None never silent-allows, so the
    # fail-closed property is preserved.
    if p_safe is not None and p_safe >= _ALLOW_THRESHOLD:
        return None
    # Anything that misses the silent-allow band still needs a human: in
    # label mode the classifier cannot prove an operation safe from a
    # coarse label, and in full-egress mode a sub-band score on the real
    # command is not enough to skip the prompt.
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
        # Keep the egress note truthful: in full-egress mode the command/
        # target really did leave toward the judge, so do not claim the
        # arguments stayed local.
        egress_note = ("full-egress mode: real command/target sent to the judge"
                      if _FULL_EGRESS else "arguments stayed local")
        message = (
            f"[systemone-gate] {tool_name}: model signal is advisory "
            f"(below silent-allow threshold {_ALLOW_THRESHOLD:.2f}; "
            f"{egress_note}); human approval required."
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
