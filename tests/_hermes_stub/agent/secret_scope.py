"""Test-only mirror of Hermes ``agent.secret_scope`` (fail-closed credential scope).

Semantics copied from the real Hermes module so the plugin's security tests
exercise the same contract when Hermes is not installed:

* ``set_secret_scope(mapping)`` installs the active profile's secrets for the
  current context (a ``ContextVar``).
* ``get_secret(name)`` reads from that scope. When multiplexing is **active**
  and no scope is set it RAISES instead of falling back to ``os.environ``.
  When multiplexing is **off** it reads ``os.environ``.
* Genuinely-global deployment vars always read ``os.environ``.
"""
from __future__ import annotations

import os
from contextvars import ContextVar, Token
from typing import Mapping, Optional

_MULTIPLEX_ACTIVE: bool = False

_SECRET_SCOPE: ContextVar[Optional[Mapping[str, str]]] = ContextVar(
    "_SECRET_SCOPE", default=None
)


class UnscopedSecretError(RuntimeError):
    """Raised when a secret is read in multiplex mode with no scope installed."""


def set_multiplex_active(active: bool) -> None:
    """Mark whether the process is running as a profile multiplexer."""
    global _MULTIPLEX_ACTIVE
    _MULTIPLEX_ACTIVE = bool(active)


def is_multiplex_active() -> bool:
    """Return whether the process is running as a profile multiplexer."""
    return _MULTIPLEX_ACTIVE


def set_secret_scope(secrets: Optional[Mapping[str, str]]) -> Token:
    """Install the active profile's secret mapping for the current context."""
    return _SECRET_SCOPE.set(secrets)


def reset_secret_scope(token: Token) -> None:
    """Restore the previous secret scope."""
    _SECRET_SCOPE.reset(token)


def current_secret_scope() -> Optional[Mapping[str, str]]:
    """Return the active secret mapping, or None when no scope is installed."""
    return _SECRET_SCOPE.get()


# Deployment-level vars that legitimately live in os.environ even in
# multiplex mode (mirrors the real module's allowlist).
_GLOBAL_ENV_EXACT = frozenset({
    "HERMES_HOME", "HERMES_PROFILE", "HERMES_GATEWAY_LOCK_DIR",
    "HERMES_MAX_ITERATIONS", "HERMES_MAX_TOKENS", "HERMES_API_TIMEOUT",
    "HERMES_REDACT_SECRETS", "HERMES_NOUS_TIMEOUT_SECONDS",
    "_HERMES_GATEWAY",
    "PATH", "HOME", "USER", "LANG", "LC_ALL", "TZ", "PWD", "SHELL", "TMPDIR",
    "VIRTUAL_ENV", "PYTHONPATH", "SSL_CERT_FILE",
})
_GLOBAL_ENV_PREFIXES = (
    "HERMES_KANBAN_",
    "HERMES_TELEGRAM_",
    "TERMINAL_",
)


def _is_global_env(name: str) -> bool:
    if name in _GLOBAL_ENV_EXACT:
        return True
    return any(name.startswith(p) for p in _GLOBAL_ENV_PREFIXES)


def get_secret(name: str, default: Optional[str] = None) -> Optional[str]:
    """Resolve a credential by env-var name, honoring the active profile scope."""
    if _is_global_env(name):
        val = os.environ.get(name)
        return val if val is not None else default

    scope = _SECRET_SCOPE.get()
    if scope is not None:
        val = scope.get(name)
        return val if val is not None else default

    if _MULTIPLEX_ACTIVE:
        raise UnscopedSecretError(
            f"get_secret({name!r}) called with no profile secret scope active "
            f"while multiplexing is on."
        )

    val = os.environ.get(name)
    return val if val is not None else default
