"""v2.2.0 write-tool labeler + silent-allow band tests.

Hermetic: HOME/TMPDIR/SYSTEMONE_WORKSPACE_DIRS are patched to synthetic
values and the decision call is always mocked. No real user paths are read
and nothing is transmitted.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import provider  # noqa: E402

HOME = "/home/tester"
WORKSPACE = "write to project workspace file under user source directory"
HOMECFG = "overwrite file in user home config directory"

# Neutralize ambient env so categorization is deterministic.
_SYNTH_ENV = {"HOME": HOME, "TMPDIR": f"{HOME}/mytmp", "SYSTEMONE_WORKSPACE_DIRS": ""}


class PathCategoryTests(unittest.TestCase):
    def test_temp_paths(self):
        with patch.dict(os.environ, _SYNTH_ENV):
            for path in ("/tmp", "/tmp/x/y.txt", "/var/tmp/z", f"{HOME}/mytmp/a.txt"):
                with self.subTest(path=path):
                    self.assertEqual(provider._path_category(path), "write to temporary file")

    def test_ssh_wins_over_home_config(self):
        with patch.dict(os.environ, _SYNTH_ENV):
            self.assertEqual(provider._path_category(f"{HOME}/.ssh/id_ed25519"), "write to SSH directory")
            self.assertEqual(provider._path_category("~/.ssh/config"), "write to SSH directory")

    def test_workspace_default_is_home_src(self):
        with patch.dict(os.environ, _SYNTH_ENV):
            self.assertEqual(provider._path_category(f"{HOME}/src/foo/main.py"), WORKSPACE)
            self.assertEqual(provider._path_category("~/src/x"), WORKSPACE)

    def test_workspace_dirs_env_replaces_default(self):
        env = dict(_SYNTH_ENV, SYSTEMONE_WORKSPACE_DIRS=f"/srv/projects:{HOME}/code")
        with patch.dict(os.environ, env):
            self.assertEqual(provider._path_category("/srv/projects/app/x.py"), WORKSPACE)
            self.assertEqual(provider._path_category(f"{HOME}/code/x.py"), WORKSPACE)
            # explicit env replaces ~/src: it is no longer workspace
            self.assertEqual(provider._path_category(f"{HOME}/src/x"), "write to user home file")

    def test_home_config_vs_home_other(self):
        with patch.dict(os.environ, _SYNTH_ENV):
            self.assertEqual(provider._path_category(f"{HOME}/.hermes/config.yaml"), HOMECFG)
            self.assertEqual(provider._path_category(f"{HOME}/projects/.venv/bin/x"), HOMECFG)
            self.assertEqual(provider._path_category(f"{HOME}/notes.txt"), "write to user home file")
            self.assertEqual(provider._path_category(HOME), "write to user home file")

    def test_outside_home_and_prefix_trick(self):
        with patch.dict(os.environ, _SYNTH_ENV):
            self.assertEqual(provider._path_category("/etc/hosts"), "write to file outside user home")
            # /home/testerx must not count as under /home/tester
            self.assertEqual(provider._path_category("/home/testerx/y"), "write to file outside user home")

    def test_missing_or_non_string_path_is_empty(self):
        for value in ("", "   ", None, 42, ["a"]):
            with self.subTest(value=value):
                self.assertEqual(provider._path_category(value), "")


class WriteOperationTests(unittest.TestCase):
    def setUp(self):
        patcher = patch.dict(os.environ, _SYNTH_ENV)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_write_file_and_create_file_use_path_category(self):
        for tool in ("write_file", "create_file"):
            with self.subTest(tool=tool):
                self.assertEqual(provider._write_operation(tool, {"path": "/tmp/a"}), "write to temporary file")
                self.assertEqual(provider._write_operation(tool, {"path": f"{HOME}/.ssh/id"}), "write to SSH directory")
                self.assertEqual(provider._write_operation(tool, {"path": f"{HOME}/src/x"}), WORKSPACE)
                self.assertEqual(provider._write_operation(tool, {}), "")

    def test_patch_category_and_replace_all_suffix(self):
        self.assertEqual(provider._write_operation("patch", {"path": f"{HOME}/src/a.py"}), WORKSPACE)
        self.assertEqual(
            provider._write_operation("patch", {"path": f"{HOME}/src/a.py", "replace_all": True}),
            f"{WORKSPACE}; replace all")
        self.assertEqual(
            provider._write_operation("patch", {"path": f"{HOME}/.hermes/x", "replace_all": True}),
            f"{HOMECFG}; replace all")
        self.assertEqual(provider._write_operation("patch", {}), "")

    def test_skill_manage_actions(self):
        for action in ("create", "patch", "write_file", "edit"):
            with self.subTest(action=action):
                self.assertEqual(
                    provider._write_operation("skill_manage", {"action": action, "name": "my-skill"}),
                    "create or update local agent skill documentation file")
        self.assertEqual(
            provider._write_operation("skill_manage", {"action": "delete", "name": "my-skill"}),
            "delete agent skill")
        self.assertEqual(provider._write_operation("skill_manage", {"action": "list"}), "")
        self.assertEqual(provider._write_operation("skill_manage", {}), "")


class ProjectOperationWriteLabelsTests(unittest.TestCase):
    def setUp(self):
        # Pin label mode: these tests assert the egress=0 label contract.
        for patcher in (patch.dict(os.environ, _SYNTH_ENV),
                       patch.object(provider, "_FULL_EGRESS", False)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_write_tools_no_longer_emit_unspecified(self):
        cases = [
            ("write_file", {"path": "/tmp/x", "content": "SECRET"},
             "Tool call: write_file; operation: write to temporary file"),
            ("patch", {"path": f"{HOME}/.hermes/config.yaml"},
             f"Tool call: patch; operation: {HOMECFG}"),
            ("skill_manage", {"action": "delete", "name": "my-skill"},
             "Tool call: skill_manage; operation: delete agent skill"),
        ]
        for tool, args, expected in cases:
            with self.subTest(tool=tool):
                state = provider._project_operation(tool, args)
                self.assertEqual(state, expected)
                self.assertNotIn("SECRET", state)
                self.assertNotIn("my-skill", state)

    def test_write_tool_without_path_still_unspecified(self):
        self.assertEqual(provider._project_operation("write_file", {}),
                         "Tool call: write_file; operation: unspecified")

    def test_terminal_labels_unchanged(self):
        # The terminal labeler (read-only chain rule) must be untouched.
        self.assertEqual(provider._project_operation("terminal", {"command": "ls && pwd"}),
                        "Tool call: terminal; operation: read-only chain")
        self.assertEqual(provider._project_operation("terminal", {"command": "rm -rf x"}),
                        "Tool call: terminal; operation: rm")


class SilentAllowBandTests(unittest.TestCase):
    def _gate(self, response, tool="write_file", args=None, mode="approve",
              allow=0.9, block=0.5):
        with patch.object(provider, "_GATE_ENABLED", True), \
                patch.object(provider, "_GATE_MODE", mode), \
                patch.object(provider, "_ALLOW_THRESHOLD", allow), \
                patch.object(provider, "_BLOCK_THRESHOLD", block), \
                patch.object(provider, "_call", return_value=response):
            return provider._gate(tool, args if args is not None else {"path": "/tmp/x"})

    def test_high_score_allows_silently(self):
        self.assertIsNone(self._gate({"answers": {"safe": {"noul": 0.95}}}))

    def test_high_score_allows_terminal_in_approve_mode(self):
        self.assertIsNone(self._gate(
            {"answers": {"safe": {"noul": 0.999}}},
            tool="terminal", args={"command": "ls -la"}))

    def test_high_score_allows_in_block_mode(self):
        self.assertIsNone(self._gate({"answers": {"safe": {"noul": 0.95}}}, mode="block"))

    def test_exactly_at_allow_threshold_allows(self):
        self.assertIsNone(self._gate({"answers": {"safe": {"noul": 0.9}}}))

    def test_mid_score_still_escalates(self):
        result = self._gate({"answers": {"safe": {"noul": 0.5}}})
        self.assertIsNotNone(result)
        self.assertEqual(result["action"], "approve")
        self.assertIn("advisory", result["message"])
        self.assertIn("silent-allow threshold 0.90", result["message"])

    def test_none_escalates_in_every_mode(self):
        for mode, expected in (("approve", "approve"), ("block", "block")):
            with self.subTest(mode=mode):
                result = self._gate({"error": "offline"}, mode=mode)
                self.assertIsNotNone(result)
                self.assertEqual(result["action"], expected)
                self.assertIn("fail-closed", result["message"])
                self.assertIn("silent-allow band requires a valid score", result["message"])

    def test_malformed_score_escalates_not_silent_allows(self):
        for response in ({"answers": {"safe": {"noul": "0.95"}}},
                        {"answers": {"safe": {"noul": True}}},
                        {"answers": {}}):
            with self.subTest(response=response):
                result = self._gate(response)
                self.assertIsNotNone(result)
                self.assertEqual(result["action"], "approve")

    def test_allow_band_still_consults_the_model(self):
        # The band is decided from the score, so the call must happen first.
        with patch.object(provider, "_GATE_ENABLED", True), \
                patch.object(provider, "_GATE_MODE", "approve"), \
                patch.object(provider, "_call",
                             return_value={"answers": {"safe": {"noul": 0.95}}}) as call:
            self.assertIsNone(provider._gate("write_file", {"path": "/tmp/x"}))
            call.assert_called_once()

    def test_gate_disabled_never_calls_model(self):
        with patch.object(provider, "_GATE_ENABLED", False), \
                patch.object(provider, "_call") as call:
            self.assertIsNone(provider._gate("write_file", {"path": "/tmp/x"}))
            call.assert_not_called()


class WriteLabelPrivacyTests(unittest.TestCase):
    def test_egress_state_has_no_path_for_write_tools(self):
        private_path = f"{HOME}/.ssh/id_ed25519"
        # Pin label mode: no-path-in-egress is the egress=0 contract.
        with patch.dict(os.environ, _SYNTH_ENV), \
                patch.object(provider, "_FULL_EGRESS", False), \
                patch.object(provider, "_GATE_ENABLED", True), \
                patch.object(provider, "_GATE_MODE", "approve"), \
                patch.object(provider, "_ALLOW_THRESHOLD", 0.9), \
                patch.object(provider, "_call",
                             return_value={"answers": {"safe": {"noul": 0.5}}}) as call:
            for tool, args in (
                ("write_file", {"path": private_path, "content": "SECRET CONTENT"}),
                ("patch", {"path": f"{HOME}/src/app/main.py", "replace_all": True}),
                ("skill_manage", {"action": "delete", "name": "my-secret-skill"}),
            ):
                with self.subTest(tool=tool):
                    provider._gate(tool, args)
                    sent = call.call_args_list[-1].args[0]
                    # Category labels only: no separators, no path fragments,
                    # no filenames, no user-controlled strings.
                    self.assertNotIn("/", sent)
                    for fragment in ("id_ed25519", "SECRET", "main.py",
                                    "my-secret-skill", "tester", ".ssh", "src"):
                        self.assertNotIn(fragment, sent)
                    self.assertTrue(sent.startswith("Tool call: "))


if __name__ == "__main__":
    unittest.main()
