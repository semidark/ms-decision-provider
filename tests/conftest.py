"""Test bootstrap: make the plugin and a Hermes ``agent`` package importable.

The plugin's tests are hermetic (no network, no real credentials) but they do
need Hermes's ``agent.secret_scope`` / ``agent.redact`` contract. When the real
Hermes package is on the interpreter (the normal case: run with the Hermes
venv/uv tool) it is used unchanged. Otherwise the faithful test-only mirror in
``tests/_hermes_stub`` is added to ``sys.path`` so a bare interpreter can run
the suite too.
"""
from __future__ import annotations

import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STUB = Path(__file__).resolve().parent / "_hermes_stub"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:  # prefer the real Hermes agent when it is installed
    import agent.secret_scope  # noqa: F401
except ImportError:  # pragma: no cover - depends on the interpreter
    sys.path.insert(0, str(STUB))
    try:
        import agent.secret_scope  # noqa: F401
    except ImportError:
        warnings.warn(
            "Neither the real Hermes 'agent' package nor tests/_hermes_stub could "
            "be imported; run the tests with Hermes on PYTHONPATH.",
            stacklevel=2,
        )
    else:
        warnings.warn(
            "Hermes 'agent' not installed — using the test-only mirror in "
            "tests/_hermes_stub. Run with the Hermes venv (or Hermes on "
            "PYTHONPATH) to exercise the real secret scope.",
            stacklevel=2,
        )
