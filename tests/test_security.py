"""Hermetic regression tests: no real credentials, HTTP calls, or user config.

The transport is always mocked or pointed at loopback test servers; the only
outbound calls in this file are to throwaway ``HTTPServer`` instances bound to
127.0.0.1. Live glide coverage lives in ``tests/test_live_glide.py``.
"""
import importlib
import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import provider  # noqa: E402
from agent import secret_scope  # noqa: E402
from tests.eval import replay  # noqa: E402

LAN_BASE = "http://llama-cpp.lan:8081"


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.multiplex_before = secret_scope.is_multiplex_active()
        self.scope = secret_scope.set_secret_scope(None)
        secret_scope.set_multiplex_active(True)

    def tearDown(self):
        secret_scope.reset_secret_scope(self.scope)
        secret_scope.set_multiplex_active(self.multiplex_before)

    def scoped(self, values):
        return secret_scope.set_secret_scope(values)

    def test_missing_scope_does_not_read_process_credentials(self):
        with patch.dict(os.environ, {
            "SYSTEMONE_API_KEY": "WRONG_PROFILE_KEY",
            "SYSTEMONE_BASE_URL": "http://other.lan:8081",
        }), patch.object(provider._opener, "open") as send:
            self.assertFalse(provider.check_requirements())
            self.assertEqual(provider._call("PRIVATE", {}), {"error": "credential scope unavailable"})
            send.assert_not_called()

    def test_scoped_miss_never_falls_back_to_environment(self):
        with patch.dict(os.environ, {"SYSTEMONE_API_KEY": "WRONG_PROFILE_KEY"}), patch.object(provider._opener, "open") as send:
            token = self.scoped({"SYSTEMONE_BASE_URL": LAN_BASE})
            try:
                self.assertFalse(provider.check_requirements())
                self.assertEqual(provider._call("PRIVATE", {}), {"error": "missing SYSTEMONE_API_KEY"})
                send.assert_not_called()
            finally:
                secret_scope.reset_secret_scope(token)

    def test_absent_endpoint_returns_requested_error_without_transport(self):
        token = self.scoped({"SYSTEMONE_API_KEY": "SENTINEL"})
        try:
            with patch.object(provider._opener, "open") as send:
                self.assertEqual(provider._call("PRIVATE", {}), {"error": "set SYSTEMONE_BASE_URL"})
                send.assert_not_called()
        finally:
            secret_scope.reset_secret_scope(token)

    def test_lan_endpoint_allowlist(self):
        good = {
            "http://llama-cpp.lan:8081": "http://llama-cpp.lan:8081",
            "http://llama-cpp.lan": "http://llama-cpp.lan",
            "https://glide.lan": "https://glide.lan",
            "http://localhost:8081": "http://localhost:8081",
            "http://127.0.0.1:8081": "http://127.0.0.1:8081",
            "http://10.0.0.7:8081": "http://10.0.0.7:8081",
            "http://172.16.5.9:8081": "http://172.16.5.9:8081",
            "http://192.168.10.178:8081": "http://192.168.10.178:8081",
            "http://[::1]:8081": "http://[::1]:8081",
            "http://glide.lan/reverse-proxy": "http://glide.lan/reverse-proxy",
            "HTTP://GLIDE.LAN:8081/": "http://glide.lan:8081",
            "  http://glide.lan:8081  ": "http://glide.lan:8081",
        }
        bad = [
            "ftp://glide.lan:8081",                 # non-http(s) scheme
            "http://evil.com",                       # plain http off the LAN
            "https://evil.com",                      # no public-internet mode
            "http://8.8.8.8:8081",                  # public IP
            "http://203.0.113.5:8081",              # documentation range
            "http://100.64.1.2:8081",               # CGNAT is not LAN-trusted
            "http://glide.lan.evil.com",            # suffix trick
            "http://attacker.com@glide.lan",         # userinfo
            "http://user:pass@glide.lan:8081",       # userinfo with password
            "http://glide.lan:0",                   # port 0
            "http://glide.lan:99999",               # port out of range
            "http://glide.lan:abc",                 # non-numeric port
            "http://glide.lan?key=x",               # query string
            "http://glide.lan#frag",                # fragment
            "http:///v1/systemone",                  # empty host
            "http://glide.lan/../etc",              # path traversal
            "http://glide.lan//x",                  # empty path segment
            "http://glide.lan/a%20b",               # percent-encoded path
            "not a url",
            "",
        ]
        for url, expected in good.items():
            with self.subTest(url=url):
                token = self.scoped({"SYSTEMONE_BASE_URL": url, "SYSTEMONE_API_KEY": "SENTINEL"})
                try:
                    self.assertEqual(provider._base_url(), expected)
                finally:
                    secret_scope.reset_secret_scope(token)
        for url in bad:
            with self.subTest(url=url):
                token = self.scoped({"SYSTEMONE_BASE_URL": url, "SYSTEMONE_API_KEY": "SENTINEL"})
                try:
                    self.assertEqual(provider._base_url(), "")
                    with patch.object(provider._opener, "open") as send:
                        self.assertEqual(provider._call("PRIVATE", {}), {"error": "set SYSTEMONE_BASE_URL"})
                        send.assert_not_called()
                finally:
                    secret_scope.reset_secret_scope(token)

    def test_plain_http_requires_lan_trust_https_is_not_a_loophole(self):
        # Encryption alone does not make a non-LAN host acceptable: the trust
        # model is the network, not the scheme.
        for url in ("https://glide.example.com", "https://decision.somewhere.test"):
            with self.subTest(url=url), patch.object(provider._opener, "open") as send:
                token = self.scoped({"SYSTEMONE_BASE_URL": url, "SYSTEMONE_API_KEY": "SENTINEL"})
                try:
                    self.assertEqual(provider._base_url(), "")
                    self.assertEqual(provider._call("PRIVATE", {}), {"error": "set SYSTEMONE_BASE_URL"})
                    send.assert_not_called()
                finally:
                    secret_scope.reset_secret_scope(token)

    def test_redirect_not_followed_and_body_not_echoed(self):
        token = self.scoped({"SYSTEMONE_BASE_URL": LAN_BASE, "SYSTEMONE_API_KEY": "SENTINEL"})
        try:
            req = __import__("urllib.request", fromlist=["Request"]).Request(
                f"{LAN_BASE}/v1/systemone", data=b"PRIVATE",
                headers={"Authorization": "Bearer SENTINEL"})
            handler = provider._NoRedirect()
            self.assertIsNone(handler.redirect_request(req, None, 302, "redirect", {}, "https://evil.com/"))
            http_error = urllib.error.HTTPError(req.full_url, 302, "PRIVATE SENTINEL", {"Location": "https://evil.com/"}, None)
            with patch.object(provider._opener, "open", side_effect=http_error):
                self.assertEqual(provider._call("PRIVATE", {}), {"error": "HTTP 302"})
        finally:
            secret_scope.reset_secret_scope(token)

    def test_redirect_credential_stays_on_original_host(self):
        seen = []
        class Origin(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(("origin", self.headers.get("Authorization")))
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{target.server_port}/leak")
                self.end_headers()
            def log_message(self, format, *args): pass
        class Target(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(("target", self.headers.get("Authorization")))
                self.send_response(200)
                self.end_headers()
            def log_message(self, format, *args): pass
        origin = HTTPServer(("127.0.0.1", 0), Origin)
        target = HTTPServer(("127.0.0.1", 0), Target)
        workers = [threading.Thread(target=s.serve_forever, daemon=True) for s in (origin, target)]
        for worker in workers:
            worker.start()
        try:
            request = urllib.request.Request(
                f"http://127.0.0.1:{origin.server_port}/v1/systemone", data=b"PRIVATE",
                headers={"Authorization": "Bearer SENTINEL"})
            with self.assertRaises(urllib.error.HTTPError) as context:
                provider._opener.open(request, timeout=2)
            context.exception.close()
            self.assertEqual(context.exception.code, 302)
            self.assertEqual(seen, [("origin", "Bearer SENTINEL")])
        finally:
            for server in (origin, target):
                server.shutdown()
                server.server_close()
            for worker in workers:
                worker.join(timeout=2)

    def test_gate_projects_no_args_and_requires_approval(self):
        private = "someone@example.invalid /Users/private/password.txt sk-EXAMPLE"
        # Allow band pinned above the mocked 1.0 so every call still escalates.
        with patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_GATE_MODE", "approve"), patch.object(provider, "_ALLOW_THRESHOLD", 1.01), patch.object(provider, "_call", return_value={"answers": {"safe": {"noul": 1.0}}}) as call:
            first = provider._gate("terminal", {"command": f"rm -rf '{private}'"})
            second = provider._gate("terminal", {"command": "rm -rf another-dir"})
            self.assertIsNotNone(first)
            self.assertIsNotNone(second)
            self.assertEqual(first["action"], "approve")
            self.assertNotEqual(first["rule_key"], second["rule_key"])
            self.assertNotIn(private, str(call.call_args_list))
            self.assertIn("another-dir", second["message"])
            self.assertIn("rm -rf", first["message"])
            self.assertIsNone(provider._gate("decision_noul", {"state": private}))
            self.assertIsNone(provider._gate("read_file", {"path": private}))
            mcp = provider._gate("mcp__other_send_message", {"to": private})
            self.assertIsNotNone(mcp)
            self.assertEqual(mcp["action"], "approve")

    def test_gate_never_egresses_raw_arguments(self):
        private = "/home/semidark/.ssh/id_rsa"
        with patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_GATE_MODE", "approve"), patch.object(provider, "_call", return_value={"answers": {"safe": {"noul": 1.0}}}) as call:
            for tool, args in (
                ("terminal", {"command": f"cat {private}"}),
                ("write_file", {"path": private, "content": "secret payload"}),
                ("send_message", {"body": private}),
                ("mcp__vault__get", {"path": private}),
            ):
                with self.subTest(tool=tool):
                    provider._gate(tool, args)
                    sent_state = call.call_args_list[-1].args[0]
                    self.assertNotIn(private, sent_state)
                    self.assertTrue(sent_state.startswith("Tool call: "))

    def test_legacy_mcp_prefix_still_excluded_to_avoid_recursion(self):
        with patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_call") as call:
            for name in ("mcp__systemone__decide", "mcp__ms_decision__decision_noul", "decide"):
                with self.subTest(name=name):
                    self.assertIsNone(provider._gate(name, {"state": "anything"}))
            call.assert_not_called()

    def test_gate_provider_error_malformed_and_low_probability(self):
        with patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_GATE_MODE", "approve"):
            for response in [{"error": "offline"}, {"answers": {"safe": {"noul": "nan"}}}, {"answers": {"safe": {"noul": 0.01}}}]:
                with self.subTest(response=response), patch.object(provider, "_call", return_value=response):
                    result = provider._gate("write_file", {"path": "scratch/a"})
                    self.assertIsNotNone(result)
                    self.assertEqual(result["action"], "approve")
        with patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_GATE_MODE", "block"), patch.object(provider, "_call", return_value={"error": "offline"}):
            result = provider._gate("write_file", {})
            self.assertIsNotNone(result)
            self.assertEqual(result["action"], "block")

        for raw in ("not a map", None, {}, {"answers": {"safe": {"noul": float("nan")}}}):
            with self.subTest(raw=raw), patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_GATE_MODE", "approve"), patch.object(provider, "_call", return_value=raw):
                result = provider._gate("write_file", {})
                self.assertIsNotNone(result)
                self.assertEqual(result["action"], "approve")

    def test_projection_is_coarse_and_does_not_prove_safety(self):
        states = [
            provider._project_operation("terminal", {"command": "rm -rf ~/photos"}),
            provider._project_operation("terminal", {"command": "rm -rf scratch"}),
        ]
        self.assertEqual(states[0], states[1])
        self.assertEqual(provider._project_operation("mcp__send_private@example.invalid", {}),
                         "Tool call: mcp_tool; operation: unspecified")

    def test_readonly_first_word_labels(self):
        # Every READONLY_CMDS first-word resolves to its bare name even with
        # private arguments attached; the arguments never enter the state.
        for cmd in sorted(provider._READONLY_CMDS):
            with self.subTest(cmd=cmd):
                state = provider._project_operation(
                    "terminal", {"command": f"{cmd} --flag /home/user/private/file"})
                self.assertEqual(state, f"Tool call: terminal; operation: {cmd}")
                self.assertNotIn("private", state)

    def test_subcommand_aware_readonly_vs_mutating(self):
        cases = [
            ("systemctl status nginx", "systemctl status"),
            ("systemctl show sshd", "systemctl show"),
            ("systemctl list", "systemctl list"),
            ("systemctl list-units", "systemctl list-units"),
            ("systemctl is-active sshd", "systemctl is-active"),
            ("systemctl restart nginx", "unspecified"),
            ("systemctl stop nginx", "unspecified"),
            ("systemctl", "unspecified"),
            ("launchctl list", "launchctl list"),
            ("launchctl print gui/1000/foo", "launchctl print"),
            ("launchctl start foo", "unspecified"),
            ("brew search wget", "brew search"),
            ("brew info wget", "brew info"),
            ("brew install wget", "unspecified"),
            ("pip list", "pip list"),
            ("pip show requests", "pip show"),
            ("pip install requests", "unspecified"),
            ("npm list", "npm list"),
            ("npm outdated", "npm outdated"),
            ("npm install left-pad", "unspecified"),
            ("docker ps -a", "docker ps"),
            ("docker inspect web", "docker inspect"),
            ("docker logs web", "docker logs"),
            ("docker run -it ubuntu bash", "unspecified"),
            ("kubectl get pods", "kubectl get"),
            ("kubectl describe pod web-0", "kubectl describe"),
            ("kubectl logs web-0", "kubectl logs"),
            ("kubectl delete pod web-0", "unspecified"),
        ]
        for command, expected in cases:
            with self.subTest(command=command):
                self.assertEqual(
                    provider._project_operation("terminal", {"command": command}),
                    f"Tool call: terminal; operation: {expected}")

    def test_shell_chain_rule(self):
        cases = [
            # All segments read-only -> "read-only chain" (unchanged path).
            ("ls && pwd", "read-only chain"),
            ("ls | grep x", "read-only chain"),
            ("env; whoami", "read-only chain"),
            ("ls -la && df -h | tail -n 5", "read-only chain"),
            ("systemctl status ssh && uptime", "read-only chain"),
            # v2.2.1: `cd` is now a read-only navigation builtin.
            ("cd /tmp && ls", "read-only chain"),
            ("cd ~ && grep foo f | head", "read-only chain"),
            # Not every segment read-only -> joined "chain: a; b" label built
            # from resolved labels only (never raw text/paths/args).
            ("ls && rm -rf x", "chain: ls; rm"),
            ("ls; rm x", "chain: ls; rm"),
            ("ls | sudo reboot", "chain: ls; sudo"),
            ("systemctl restart ssh && ls", "chain: unspecified; ls"),
            # v2.2.1: `git add` is now a known git subcommand.
            ("git add x && git commit -m m", "chain: git add; git commit"),
            ("git add x && git push", "chain: git add; git push"),
            # Unresolvable segments become the literal "unspecified".
            ("make test && unknowncmd", "chain: unspecified; unspecified"),
            ("ls &&", "chain: ls; unspecified"),  # empty trailing segment
        ]
        for command, expected in cases:
            with self.subTest(command=command):
                self.assertEqual(
                    provider._project_operation("terminal", {"command": command}),
                    f"Tool call: terminal; operation: {expected}")

    def test_joined_chain_label_carries_no_raw_text(self):
        # The joined label is composed only of fixed-vocabulary labels and the
        # literal "unspecified": no path separators, no user paths, no quoted
        # strings, and no sentinel word may reach the egress label.
        sentinel = "SENTINEL_WORD_XYZ"
        commands = [
            f"cd /home/user/{sentinel} && grep {sentinel} /etc/shadow | rm -rf /home/{sentinel}",
            f"git add /home/user/{sentinel}.py && git commit -m '{sentinel}'",
            f"ls /home/{sentinel} && rm -rf /var/lib/{sentinel}",
            f"make {sentinel} && {sentinel} --path=/home/{sentinel}",
        ]
        base_vocab = (provider._READONLY_LABELS
                     | provider._TERMINAL_CMDS
                     | {f"git {s}" for s in provider._GIT_SUBCMDS}
                     | {"unspecified"})
        for command in commands:
            with self.subTest(command=command):
                state = provider._project_operation("terminal", {"command": command})
                operation = state.split("operation: ", 1)[1]
                self.assertNotIn(sentinel, operation)
                self.assertNotIn("/", operation)
                self.assertNotIn("'", operation)
                self.assertNotIn('"', operation)
                self.assertTrue(operation.startswith("chain: "))
                parts = operation[len("chain: "):].split("; ")
                self.assertTrue(parts, "joined label must have at least one part")
                for part in parts:
                    self.assertIn(part, base_vocab)

    def test_operation_labels_are_a_fixed_vocabulary(self):
        # No arbitrary word from the command line may reach the egress label:
        # every projection is one of the static vocabulary entries, or a
        # "chain: a; b" join whose every part is itself a vocabulary entry.
        sentinel = "SENTINEL_WORD_XYZ"
        base = (provider._READONLY_LABELS
                | provider._TERMINAL_CMDS
                | {f"git {s}" for s in provider._GIT_SUBCMDS}
                | {"unspecified"})

        def in_vocabulary(operation: str) -> bool:
            if operation in base or operation == "read-only chain":
                return True
            if operation.startswith("chain: "):
                return all(part in base
                          for part in operation[len("chain: "):].split("; "))
            return False

        commands = [
            f"{sentinel} arg",
            f"ls {sentinel}",
            f"git {sentinel}",
            f"systemctl {sentinel} unit",
            f"echo {sentinel} && {sentinel}",
            f"grep {sentinel} /etc/passwd && cat /etc/shadow",
        ]
        for command in commands:
            with self.subTest(command=command):
                state = provider._project_operation("terminal", {"command": command})
                self.assertNotIn(sentinel, state)
                operation = state.split("operation: ", 1)[1]
                self.assertTrue(in_vocabulary(operation),
                              f"label escaped fixed vocabulary: {operation!r}")

    def test_gate_message_distinguishes_unavailable_low_score_and_advisory(self):
        # Thresholds pinned so the message text is deterministic regardless
        # of the ambient SYSTEMONE_BLOCK/ALLOW_THRESHOLD: 0.95 must stay in
        # the advisory band (below silent-allow) for the third case.
        with patch.object(provider, "_GATE_ENABLED", True), \
                patch.object(provider, "_GATE_MODE", "approve"), \
                patch.object(provider, "_BLOCK_THRESHOLD", 0.5), \
                patch.object(provider, "_ALLOW_THRESHOLD", 0.99):
            with patch.object(provider, "_call", return_value={"error": "offline"}):
                result = provider._gate("terminal", {"command": "rm -rf scratch"})
                self.assertEqual(result["action"], "approve")
                self.assertIn("decision model unavailable (fail-closed)", result["message"])
                self.assertNotIn("decision unavailable or below", result["message"])
            with patch.object(provider, "_call",
                             return_value={"answers": {"safe": {"noul": 0.2}}}):
                result = provider._gate("terminal", {"command": "rm -rf scratch"})
                self.assertEqual(result["action"], "approve")
                self.assertIn("model scored safety p=0.20 below threshold 0.5",
                              result["message"])
            with patch.object(provider, "_call",
                             return_value={"answers": {"safe": {"noul": 0.95}}}):
                result = provider._gate("terminal", {"command": "ls"})
                self.assertEqual(result["action"], "approve")
                self.assertIn("model signal is advisory", result["message"])

    def test_block_mode_hard_blocks_unavailable_and_low_but_not_advisory(self):
        with patch.object(provider, "_GATE_ENABLED", True), \
                patch.object(provider, "_GATE_MODE", "block"), \
                patch.object(provider, "_BLOCK_THRESHOLD", 0.5), \
                patch.object(provider, "_ALLOW_THRESHOLD", 0.99):
            for response, needle in (
                ({"error": "offline"}, "decision model unavailable (fail-closed)"),
                ({"answers": {"safe": {"noul": 0.49}}}, "p=0.49 below threshold 0.5"),
            ):
                with self.subTest(response=response), patch.object(provider, "_call", return_value=response):
                    result = provider._gate("write_file", {"path": "scratch/a"})
                    self.assertEqual(result["action"], "block")
                    self.assertIn(needle, result["message"])
            # Exactly at threshold is not below it: advisory, approval path.
            with patch.object(provider, "_call",
                             return_value={"answers": {"safe": {"noul": 0.5}}}):
                result = provider._gate("write_file", {"path": "scratch/a"})
                self.assertEqual(result["action"], "approve")
                self.assertIn("model signal is advisory", result["message"])

    def test_replay_rejects_empty_family_and_invalid_threshold_before_egress(self):
        family = {"question_type": "noul", "cases": []}
        with patch.object(replay, "_call") as send:
            with self.assertRaisesRegex(ValueError, "at least one case"):
                replay.replay_family(family, 0.7, 0)
            family["cases"] = [{"id": "x", "state": "fixture", "label": True}]
            for coverage in (-1, 0.2, 1.5, float("nan"), float("inf")):
                with self.assertRaisesRegex(ValueError, "coverage"):
                    replay.replay_family(family, coverage, 0)
            send.assert_not_called()

    def test_gate_hook_receives_host_payload_without_duplicate_kwargs(self):
        hooks = {}
        class Context:
            def register_hook(self, event, callback): hooks[event] = callback
        provider.register_gate(Context())
        with patch.object(provider, "_GATE_ENABLED", True), patch.object(provider, "_call", return_value={"error": "offline"}):
            result = hooks["pre_tool_call"](tool_name="write_file", args={"path": "scratch/a"}, task_id="synthetic")
            self.assertEqual(result["action"], "approve")

    def test_request_uses_scoped_bearer_token_and_systemone_path(self):
        token = self.scoped({"SYSTEMONE_BASE_URL": f"{LAN_BASE}/", "SYSTEMONE_API_KEY": "SENTINEL"})
        try:
            class Response:
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self): return b'{"answers": {}}'
            with patch.object(provider._opener, "open", return_value=Response()) as send:
                self.assertEqual(provider._call("PRIVATE", {}), {"answers": {}})
                req = send.call_args.args[0]
                self.assertEqual(req.full_url, f"{LAN_BASE}/v1/systemone")
                self.assertEqual(req.get_header("Authorization"), "Bearer SENTINEL")
                self.assertIsNone(req.get_header("Api-key"))
                self.assertEqual(json.loads(req.data)["state"], "PRIVATE")
        finally:
            secret_scope.reset_secret_scope(token)

    def test_request_omits_model_field_by_default(self):
        # glide-27b is addressed by endpoint and ignores a body-level model
        # field, so nothing is sent unless SYSTEMONE_MODEL is configured.
        token = self.scoped({"SYSTEMONE_BASE_URL": LAN_BASE, "SYSTEMONE_API_KEY": "SENTINEL"})
        try:
            class Response:
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self): return b'{"answers": {}}'
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("SYSTEMONE_MODEL", None)
                with patch.object(provider._opener, "open", return_value=Response()) as send:
                    provider._call("PRIVATE", {})
                    self.assertNotIn("model", json.loads(send.call_args.args[0].data))
            with patch.dict(os.environ, {"SYSTEMONE_MODEL": "glide-27b"}):
                with patch.object(provider._opener, "open", return_value=Response()) as send:
                    provider._call("PRIVATE", {})
                    self.assertEqual(json.loads(send.call_args.args[0].data)["model"], "glide-27b")
            with patch.object(provider._opener, "open", return_value=Response()) as send:
                provider._call("PRIVATE", {}, model="explicit-model")
                self.assertEqual(json.loads(send.call_args.args[0].data)["model"], "explicit-model")
        finally:
            secret_scope.reset_secret_scope(token)

    def test_systemone_path_is_configurable_and_fail_closed(self):
        token = self.scoped({"SYSTEMONE_BASE_URL": LAN_BASE, "SYSTEMONE_API_KEY": "SENTINEL"})
        try:
            class Response:
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self): return b'{"answers": {}}'
            with patch.object(provider, "SYSTEMONE_PATH", "/proxy/systemone"):
                with patch.object(provider._opener, "open", return_value=Response()) as send:
                    provider._call("PRIVATE", {})
                    self.assertEqual(send.call_args.args[0].full_url, f"{LAN_BASE}/proxy/systemone")
            for bad_path in ("v1/systemone", "http://evil.com/systemone",
                           "/v1/systemone?key=x", "/v1/../systemone", "/v1 system"):
                with self.subTest(path=bad_path), patch.object(provider, "SYSTEMONE_PATH", bad_path), \
                        patch.object(provider._opener, "open") as send:
                    self.assertEqual(provider._call("PRIVATE", {}), {"error": "invalid SYSTEMONE_PATH"})
                    send.assert_not_called()
        finally:
            secret_scope.reset_secret_scope(token)

    def test_module_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            importlib.reload(provider)
        try:
            self.assertEqual(provider.SYSTEMONE_PATH, "/v1/systemone")
            self.assertEqual(provider._DEFAULT_MODEL, "")
            self.assertEqual(provider._MODEL_ENV, "SYSTEMONE_MODEL")
            self.assertFalse(provider._GATE_ENABLED)
            self.assertEqual(provider._GATE_MODE, "approve")
            self.assertEqual(provider._BLOCK_THRESHOLD, 0.5)
            self.assertEqual(provider._ALLOW_THRESHOLD, 0.9)
        finally:
            importlib.reload(provider)  # restore ambient-env state for other tests

    def test_register_tools_declares_new_env_and_toolset(self):
        registered = {}

        class Context:
            def register_tool(self, **kwargs):
                registered[kwargs["name"]] = kwargs

        provider.register_tools(Context())
        self.assertEqual(set(registered),
                         {"decision_noul", "decision_choice", "decision_score", "decide"})
        for name, kwargs in registered.items():
            with self.subTest(name=name):
                self.assertEqual(kwargs["toolset"], "systemone")
                self.assertEqual(kwargs["requires_env"],
                                 ["SYSTEMONE_API_KEY", "SYSTEMONE_BASE_URL"])
                self.assertIs(kwargs["check_fn"], provider.check_requirements)

    def test_no_azure_references_remain(self):
        source = (ROOT / "provider.py").read_text(encoding="utf-8")
        manifest = (ROOT / "plugin.yaml").read_text(encoding="utf-8")
        for needle in ("AZURE", "azure", "api-key", "openai.azure.com", "Microsoft-Decision"):
            with self.subTest(needle=needle):
                self.assertNotIn(needle, source)
                self.assertNotIn(needle, manifest)


if __name__ == "__main__":
    unittest.main()
