"""Test-only fallback for the Hermes ``agent`` package.

Installed onto ``sys.path`` by ``tests/conftest.py`` **only** when the real
Hermes agent package is not importable, so the plugin's hermetic tests can run
against a bare Python interpreter. When Hermes *is* installed, its real modules
are used and this package is never imported.

It mirrors the parts of Hermes this plugin touches:

* ``agent.secret_scope`` — profile-scoped, fail-closed credential resolution.
* ``agent.redact`` — secret redaction for the local approval summary.

Nothing here is production code and no real credentials live in it.
"""
