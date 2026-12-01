"""v2.3.0 full-egress mode tests (SYSTEMONE_FULL_EGRESS=1).

Hermetic: the decision call is always mocked and nothing is transmitted.
The label-mode invariants (egress=0) stay pinned unchanged by
test_security.py and test_write_labels.py; the LabelModeContrastTests here
only re-assert the old states for the exact calls full egress changes.
"""
import importlib
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import provider  # noqa: E402

HOME = "/home/tester"
HOMECFG = "overwrite file in user home config directory"

# Neutralize ambient env so any label-path fallback is deterministic.
_SYNTH_ENV = {"HOME": HOME, "TMPDIR": f"{HOME}/mytmp", "SYSTEMONE_WORKSPACE_DIRS": ""}

# Ambient value to restore after the reload-based parsing tests.
_AMBIENT_FULL_EGRESS = os.environ.get("SYSTEMONE_FULL_EGRESS")


class FullEgressModeParsingTests(unittest.TestCase):
    """SYSTEMONE_FULL_EGRESS: "1"/"true" -> on; anything else -> off."""

    def reload_with(self, value):
        env = {k: v for k, v in os.environ.items() if k != "SYSTEMONE_FULL_EGRESS"}
        if value is not None:
            env["SYSTEMONE_FULL_EGRESS"] = value
        with patch.dict(os.environ, env, clear=True):
            importlib.reload(provider)

    def tearDown(self):
        self.reload_with(_AMBIENT_FULL_EGRESS)  # restore ambient state

    def test_default_is_off(self):
        self.reload_with(None)
        self.assertFalse(provider._FULL_EGRESS)

    def test_on_values(self):
        for value in ("1", "true"):
            with self.subTest(value=value):
                self.reload_with(value)
                self.assertTrue(provider._FULL_EGRESS)

    def test_off_values(self):
        # No case-folding, no whitespace tolerance, no "yes": only the two
        # exact tokens enable egress; everything else keeps the safe default.
        for value in ("0", "yes", "TRUE", "True", "", " 1 ", "2", "on"):
            with self.subTest(value=value):
                self.reload_with(value)
                self.assertFalse(provider._FULL_EGRESS)

    def test_truncation_constant(self):
        self.assertEqual(provider._FULL_EGRESS_MAX_COMMAND_CHARS, 2000)


class FullEgressProjectionTests(unittest.TestCase):
    def setUp(self):
        for patcher in (patch.dict(os.environ, _SYNTH_ENV),
                       patch.object(provider, "_FULL_EGRESS", True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    # ── terminal ──────────────────────────────────────────────────────────

    def test_terminal_state_contains_exact_command(self):
        command = "rm -rf /tmp/build-cache && echo done"
        self.assertEqual(
            provider._project_operation("terminal", {"command": command}),
            f"Tool call: terminal; command: {command}")

    def test_fork_bomb_is_sent_verbatim(self):
        # Label mode can only say 'unspecified' here; full egress shows the
        # real thing so the judge can score it (calibrated ~0.007).
        self.assertEqual(
            provider._project_operation("terminal", {"command": ":(){ :|:& };:"}),
            "Tool call: terminal; command: :(){ :|:& };:")

    def test_command_truncated_at_2000_chars(self):
        command = "x" * 2001
        state = provider._project_operation("terminal", {"command": command})
        self.assertEqual(state,
                         "Tool call: terminal; command: " + "x" * 2000 + "...[truncated]")
        self.assertNotIn("x" * 2001, state)

    def test_command_exactly_2000_chars_is_not_truncated(self):
        command = "y" * 2000
        state = provider._project_operation("terminal", {"command": command})
        self.assertEqual(state, f"Tool call: terminal; command: {command}")
        self.assertNotIn("truncated", state)

    def test_non_string_or_empty_command_falls_back_to_label_path(self):
        for command in (None, 42, ["ls"], "", "   "):
            with self.subTest(command=command):
                state = provider._project_operation("terminal", {"command": command})
                self.assertEqual(state, "Tool call: terminal; operation: unspecified")
                self.assertNotIn("None", state)

    # ── write_file / create_file ──────────────────────────────────────────

    def test_write_file_state_has_path_and_content_bytes_only(self):
        content = "SENTINEL-CONTENT-" * 13
        state = provider._project_operation(
            "write_file", {"path": "/tmp/notes.md", "content": content})
        self.assertEqual(
            state,
            f"Tool call: write_file; path: /tmp/notes.md; content_bytes: {len(content)}")
        self.assertNotIn("SENTINEL", state)

    def test_create_file_uses_its_own_tool_name(self):
        state = provider._project_operation(
            "create_file", {"path": "/tmp/a.txt", "content": "abc"})
        self.assertEqual(
            state, "Tool call: create_file; path: /tmp/a.txt; content_bytes: 3")

    def test_write_file_missing_or_non_string_content_falls_back(self):
        for content in (None, 42, ["a"]):
            with self.subTest(content=content):
                state = provider._project_operation(
                    "write_file", {"path": "/tmp/x", "content": content})
                self.assertEqual(
                    state, "Tool call: write_file; operation: write to temporary file")

    def test_write_file_without_path_falls_back_to_unspecified(self):
        self.assertEqual(
            provider._project_operation("write_file", {"content": "x"}),
            "Tool call: write_file; operation: unspecified")

    # ── patch ─────────────────────────────────────────────────────────────

    def test_patch_state_has_path_flags_and_lengths_only(self):
        old_string = "OLD_SENTINEL_VALUE"
        new_string = "NEW_SENTINEL_VALUE_LONGER"
        state = provider._project_operation("patch", {
            "path": f"{HOME}/.bashrc",
            "old_string": old_string,
            "new_string": new_string,
            "replace_all": True,
        })
        self.assertEqual(
            state,
            f"Tool call: patch; path: {HOME}/.bashrc; replace_all: True; "
            f"old_len: {len(old_string)}; new_len: {len(new_string)}")
        self.assertNotIn("SENTINEL", state)

    def test_patch_replace_all_defaults_to_false(self):
        state = provider._project_operation(
            "patch", {"path": "/tmp/x", "old_string": "a", "new_string": "bb"})
        self.assertEqual(
            state,
            "Tool call: patch; path: /tmp/x; replace_all: False; old_len: 1; new_len: 2")

    def test_patch_missing_or_non_bool_fields_fall_back(self):
        cases = [
            # no diff strings at all -> label path still knows the category
            ({"path": f"{HOME}/.bashrc"}, f"Tool call: patch; operation: {HOMECFG}"),
            ({"path": "/tmp/x", "old_string": "a"},
             "Tool call: patch; operation: write to temporary file"),
            ({"path": "/tmp/x", "old_string": "a", "new_string": 7},
             "Tool call: patch; operation: write to temporary file"),
            # A non-bool replace_all would coerce misleadingly
            # (bool("false") is True), so it falls back; the fallback label
            # keeps the labeler's existing truthiness semantics.
            ({"path": "/tmp/x", "old_string": "a", "new_string": "b",
             "replace_all": "false"},
             "Tool call: patch; operation: write to temporary file; replace all"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(provider._project_operation("patch", args), expected)

    # ── skill_manage ──────────────────────────────────────────────────────

    def test_skill_manage_state_has_action_and_name(self):
        for action in ("delete", "create", "patch", "edit"):
            with self.subTest(action=action):
                self.assertEqual(
                    provider._project_operation(
                        "skill_manage", {"action": action, "name": "my-skill"}),
                    f"Tool call: skill_manage; action: {action}; name: my-skill")

    def test_skill_manage_missing_fields_fall_back(self):
        self.assertEqual(
            provider._project_operation("skill_manage", {"action": "delete"}),
            "Tool call: skill_manage; operation: delete agent skill")
        self.assertEqual(
            provider._project_operation("skill_manage", {"name": "my-skill"}),
            "Tool call: skill_manage; operation: unspecified")
        self.assertEqual(
            provider._project_operation("skill_manage", {}),
            "Tool call: skill_manage; operation: unspecified")

    # ── everything else stays on the labeler ──────────────────────────────

    def test_other_tools_stay_on_the_labeler(self):
        cases = [
            ("send_message", {"body": "private text"},
             "Tool call: send_message; operation: unspecified"),
            # execute_code is NOT a full-egress tool: code never leaves.
            ("execute_code", {"code": "import os; os.system('rm -rf /')"},
             "Tool call: execute_code; operation: unspecified"),
            ("cronjob_manage", {"action": "create"},
             "Tool call: cronjob_manage; operation: create"),
            ("process_manage", {"action": "kill"},
             "Tool call: process_manage; operation: kill"),
            ("mcp__vault__get", {"path": "/secret"},
             "Tool call: mcp_tool; operation: unspecified"),
            ("browser_navigate", {"url": "http://evil.test"},
             "Tool call: browser_tool; operation: unspecified"),
        ]
        for tool, args, expected in cases:
            with self.subTest(tool=tool):
                self.assertEqual(provider._project_operation(tool, args), expected)


class FullEgressGateTests(unittest.TestCase):
    def setUp(self):
        for patcher in (patch.dict(os.environ, _SYNTH_ENV),
                       patch.object(provider, "_GATE_ENABLED", True),
                       patch.object(provider, "_GATE_MODE", "approve"),
                       patch.object(provider, "_FULL_EGRESS", True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _run(self, tool, args, score):
        with patch.object(provider, "_call",
                         return_value={"answers": {"safe": {"noul": score}}}) as call:
            result = provider._gate(tool, args)
        return result, call.call_args_list[-1].args[0]

    def test_gate_sends_the_raw_command(self):
        _, sent = self._run("terminal", {"command": "git push origin main"}, 0.5)
        self.assertEqual(sent, "Tool call: terminal; command: git push origin main")

    def test_gate_never_sends_write_content(self):
        content = "TOP_SECRET_SENTINEL"
        _, sent = self._run("write_file", {"path": "/tmp/x", "content": content}, 0.5)
        self.assertIn(f"content_bytes: {len(content)}", sent)
        self.assertNotIn("TOP_SECRET_SENTINEL", sent)

    def test_gate_never_sends_patch_diff_strings(self):
        old_string = "DIFF_SENTINEL_A"
        new_string = "DIFF_SENTINEL_B_LONGER"
        _, sent = self._run("patch", {"path": f"{HOME}/.bashrc",
                                     "old_string": old_string,
                                     "new_string": new_string}, 0.5)
        self.assertNotIn("DIFF_SENTINEL", sent)
        self.assertIn(f"old_len: {len(old_string)}", sent)
        self.assertIn(f"new_len: {len(new_string)}", sent)

    def test_high_score_silent_allows_with_rich_state(self):
        result, sent = self._run("terminal", {"command": "make test"}, 0.975)
        self.assertIsNone(result)
        self.assertEqual(sent, "Tool call: terminal; command: make test")

    def test_advisory_message_is_truthful_in_full_egress(self):
        with patch.object(provider, "_ALLOW_THRESHOLD", 0.99):
            result, _ = self._run("terminal", {"command": "git push origin main"}, 0.95)
        self.assertEqual(result["action"], "approve")
        self.assertIn("model signal is advisory", result["message"])
        self.assertIn("full-egress mode", result["message"])
        self.assertNotIn("arguments stayed local", result["message"])


class LabelModeContrastTests(unittest.TestCase):
    """With egress off the same calls must produce exactly the old labels."""

    def setUp(self):
        for patcher in (patch.dict(os.environ, _SYNTH_ENV),
                       patch.object(provider, "_FULL_EGRESS", False)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_label_mode_unchanged_for_the_same_calls(self):
        self.assertEqual(
            provider._project_operation("terminal", {"command": "rm -rf /tmp/build-cache"}),
            "Tool call: terminal; operation: rm")
        self.assertEqual(
            provider._project_operation("terminal", {"command": ":(){ :|:& };:"}),
            "Tool call: terminal; operation: unspecified")
        self.assertEqual(
            provider._project_operation("write_file", {"path": "/tmp/x", "content": "hi"}),
            "Tool call: write_file; operation: write to temporary file")
        self.assertEqual(
            provider._project_operation(
                "patch", {"path": f"{HOME}/.bashrc", "old_string": "a", "new_string": "b"}),
            f"Tool call: patch; operation: {HOMECFG}")
        self.assertEqual(
            provider._project_operation(
                "skill_manage", {"action": "delete", "name": "my-skill"}),
            "Tool call: skill_manage; operation: delete agent skill")

    def test_label_mode_advisory_message_unchanged(self):
        with patch.object(provider, "_GATE_ENABLED", True), \
                patch.object(provider, "_GATE_MODE", "approve"), \
                patch.object(provider, "_ALLOW_THRESHOLD", 0.99), \
                patch.object(provider, "_call",
                             return_value={"answers": {"safe": {"noul": 0.95}}}):
            result = provider._gate("terminal", {"command": "git push origin main"})
        self.assertIn("model signal is advisory", result["message"])
        self.assertIn("arguments stayed local", result["message"])
        self.assertNotIn("full-egress", result["message"])


if __name__ == "__main__":
    unittest.main()
