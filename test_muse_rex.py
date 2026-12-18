"""Tests for muse_rex.py. Run: python3 -m unittest -v"""

import io
import sys
import json
import re
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout

import muse_rex
from muse_rex import (
    ApprovalRequired,
    DeliveryError,
    DeliveryState,
    MockRunner,
    RexClient,
    RexError,
    RunResult,
)


class FakeRunner:
    """Records argv lists and replays queued RunResults."""

    def __init__(self, *results):
        self.results = list(results)
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        if not self.results:
            raise AssertionError(f"unexpected command: {argv}")
        return self.results.pop(0)


LS_OK = RunResult(0, json.dumps({"sessions": [
    {"session_id": "session:abc", "label": "pandas-fix"}]}), "")


class SessionsTest(unittest.TestCase):
    def test_sessions_parsing(self):
        payload = {
            "sessions": [
                {"session_id": "session:abc", "label": "pandas-fix"},
                {"session_id": "session:def", "label": "ski-dashboard"},
            ]
        }
        runner = FakeRunner(RunResult(0, json.dumps(payload), ""))
        client = RexClient(server="ssh://user@host", runner=runner)
        sessions = client.sessions()
        self.assertEqual([s["label"] for s in sessions],
                         ["pandas-fix", "ski-dashboard"])
        self.assertEqual(
            runner.calls,
            [["rex", "-S", "ssh://user@host", "ls", "--json"]],
        )

    def test_sessions_bad_json(self):
        runner = FakeRunner(RunResult(0, "not json", ""))
        with self.assertRaises(RexError):
            RexClient(runner=runner).sessions()

    def test_sessions_missing_key(self):
        runner = FakeRunner(RunResult(0, json.dumps({"nope": []}), ""))
        with self.assertRaises(RexError):
            RexClient(runner=runner).sessions()


class ExitCodeMappingTest(unittest.TestCase):
    def test_target_not_found_maps_exit_3(self):
        runner = FakeRunner(RunResult(3, "", "no such block"))
        client = RexClient(runner=runner)
        with self.assertRaises(RexError) as ctx:
            client.capture("block:missing")
        self.assertEqual(ctx.exception.exit_code, 3)
        self.assertIn("target not found or ambiguous", str(ctx.exception))

    def test_unreachable_maps_exit_4_with_hints(self):
        runner = FakeRunner(RunResult(4, "", "connection refused"))
        client = RexClient(runner=runner, rex_bin=sys.executable)
        report = client.doctor()
        self.assertFalse(report["ok"])
        self.assertIn("server unreachable", report["error"])
        hints = " ".join(report["hints"])
        self.assertIn("SSH", hints)
        self.assertIn("Tailscale", hints)
        self.assertIn("plain HTTP", hints)

    def test_doctor_missing_binary(self):
        client = RexClient(rex_bin="definitely-not-a-real-binary-xyz",
                           runner=FakeRunner())
        report = client.doctor()
        self.assertFalse(report["ok"])
        self.assertFalse(report["binary_found"])
        self.assertIn("not found", report["error"])

    def test_doctor_ok_reports_version(self):
        runner = FakeRunner(RunResult(0, json.dumps({"rex_version": "1.2.3", "platform": "linux_amd64", "api_revision": 31}), ""))
        client = RexClient(runner=runner, rex_bin=sys.executable)
        report = client.doctor()
        self.assertTrue(report["ok"])
        self.assertEqual(report["version"], "1.2.3")
        self.assertEqual(runner.calls,
                         [[sys.executable, "api", "call", "server.version"]])


class DoctorApiRevisionTest(unittest.TestCase):
    """doctor warns (never hard-fails) on an untested api_revision."""

    def _doctor(self, payload):
        runner = FakeRunner(RunResult(0, json.dumps(payload), ""))
        client = RexClient(runner=runner, rex_bin=sys.executable)
        return client.doctor()

    def _payload(self, rev):
        return {"rex_version": "1.0.1", "platform": "windows_amd64",
                "api_revision": rev}

    def test_tested_revision_no_warning(self):
        report = self._doctor(self._payload(muse_rex.TESTED_API_REVISION))
        self.assertTrue(report["ok"])
        self.assertEqual(report["api_revision"],
                         muse_rex.TESTED_API_REVISION)
        self.assertIsNone(report["warning"])

    def test_newer_revision_ok_with_warning(self):
        rev = muse_rex.TESTED_API_REVISION + 1
        report = self._doctor(self._payload(rev))
        self.assertTrue(report["ok"])  # warn, do not brick
        self.assertIn("newer", report["warning"])
        self.assertIn(str(rev), report["warning"])

    def test_older_revision_ok_with_warning(self):
        rev = muse_rex.TESTED_API_REVISION - 1
        report = self._doctor(self._payload(rev))
        self.assertTrue(report["ok"])
        self.assertIn("older", report["warning"])
        self.assertIn(str(rev), report["warning"])

    def test_malformed_revision_is_error(self):
        for payload in (self._payload(True),          # bool is an int
                        self._payload("31"),          # string, not int
                        {"rex_version": "1.0.1"}):    # missing entirely
            with self.subTest(payload=payload):
                report = self._doctor(payload)
                self.assertFalse(report["ok"])
                self.assertIn("unexpected server.version shape",
                              report["error"])

    def test_print_doctor_surfaces_warning(self):
        report = self._doctor(
            self._payload(muse_rex.TESTED_API_REVISION + 1))
        out = io.StringIO()
        with redirect_stdout(out):
            muse_rex._print_doctor(report, as_json=False)
        self.assertIn("warning", out.getvalue())
        self.assertIn(report["warning"], out.getvalue())


class SendGuardTest(unittest.TestCase):
    def test_send_refused_without_approval(self):
        runner = FakeRunner()
        client = RexClient(runner=runner)
        with self.assertRaises(ApprovalRequired):
            client.send("pandas-fix", "run the tests")
        self.assertEqual(runner.calls, [])  # nothing was executed

    def test_send_with_approval_builds_command(self):
        # Text without trailing newline, then send-key enter: a bare
        # LF is a PSReadLine continuation on Windows, never executes.
        runner = FakeRunner(LS_OK, RunResult(0, "", ""), RunResult(0, "", ""))
        client = RexClient(runner=runner)
        client.send("pandas-fix", "run the tests", window=2, approved=True)
        self.assertEqual(
            runner.calls[-2],
            ["rex", "send", "-s", "session:abc", "-w", "2", "run the tests"],
        )
        self.assertEqual(
            runner.calls[-1],
            ["rex", "send-key", "-s", "session:abc", "-w", "2", "enter"],
        )

    def test_send_strips_trailing_newline(self):
        runner = FakeRunner(LS_OK, RunResult(0, "", ""), RunResult(0, "", ""))
        client = RexClient(runner=runner)
        client.send("pandas-fix", "run the tests\n", approved=True)
        self.assertEqual(runner.calls[-2][-1], "run the tests")

    def test_cli_send_without_yes_exits_2(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = muse_rex.main(["--mock", "send", "pandas-fix", "hello"])
        self.assertEqual(code, 2)
        self.assertIn("explicit approval", err.getvalue())


class DeliveryStateTest(unittest.TestCase):
    """Two-step send: text, then Enter. Failure state must be explicit."""

    SECRET_TEXT = "export TOKEN=supersecretvalue"

    def _clients(self, *step_results):
        # Each backend first resolves the session, then runs the two
        # send steps whose results are queued here. The fake backend
        # echoes the sent text in stderr to prove it is redacted.
        rex_runner = FakeRunner(LS_OK, *step_results)
        tmux_runner = FakeRunner(RunResult(0, "work\n", ""), *step_results)
        return [
            ("rex", RexClient(runner=rex_runner), "pandas-fix", rex_runner),
            ("tmux", muse_rex.TmuxClient(runner=tmux_runner), "work",
             tmux_runner),
        ]

    def test_success_returns_delivered_both_backends(self):
        ok = RunResult(0, "", "")
        for name, client, session, runner in self._clients(ok, ok):
            with self.subTest(backend=name):
                state = client.send(session, "run the tests", approved=True)
                self.assertIs(state, DeliveryState.DELIVERED)
                self.assertEqual(len(runner.calls), 3)

    def test_delivery_failure_states_both_backends(self):
        echo = f"backend exploded while handling {self.SECRET_TEXT}"
        scenarios = [
            # (step results, state, cli exit, backend code, phrases)
            ((RunResult(1, "", echo),),
             DeliveryState.NOT_DELIVERED, 1, 1,
             ("not delivered", "nothing was typed", "safe to retry")),
            ((RunResult(0, "", ""), RunResult(1, "", echo)),
             DeliveryState.TEXT_DELIVERED, 5, 1,
             ("partially delivered", "Do not resend",
              "Capture the pane", "press Enter manually",
              "clear the line")),
            ((RunResult(124, "", echo),),
             DeliveryState.UNCERTAIN, 5, 124,
             ("delivery uncertain", "may or may not have reached",
              "Do not blind-retry", "Capture the pane")),
            ((RunResult(0, "", ""), RunResult(124, "", echo)),
             DeliveryState.UNCERTAIN, 5, 124,
             ("delivery uncertain", "Enter may or may not have executed",
              "Do not resend", "Capture the pane")),
        ]
        for results, state, exit_code, backend_code, phrases in scenarios:
            for name, client, session, runner in self._clients(*results):
                with self.subTest(backend=name, state=state,
                                  steps=len(results)):
                    with self.assertRaises(DeliveryError) as ctx:
                        client.send(session, self.SECRET_TEXT,
                                    approved=True)
                    exc = ctx.exception
                    self.assertIs(exc.state, state)
                    self.assertEqual(exc.exit_code, exit_code)
                    self.assertEqual(exc.backend_exit_code, backend_code)
                    for phrase in phrases:
                        self.assertIn(phrase, str(exc))
                    # Sent text never leaks, even when the backend
                    # echoes it back in stderr.
                    self.assertNotIn("supersecretvalue", str(exc))
                    # No step runs after the failing one.
                    self.assertEqual(len(runner.calls), 1 + len(results))
                    if state is not DeliveryState.NOT_DELIVERED:
                        self.assertNotIn("safe to retry", str(exc))

    def test_send_timeout_does_not_double_warn(self):
        # _run's generic timeout warning is for api only now; send gets
        # the DeliveryState message instead, exactly once.
        runner = FakeRunner(LS_OK, RunResult(124, "", "timed out"))
        with self.assertRaises(DeliveryError) as ctx:
            RexClient(runner=runner).send("pandas-fix", "hi",
                                          approved=True)
        self.assertNotIn("WARNING: delivery unknown", str(ctx.exception))

    def test_api_timeout_warning_kept(self):
        runner = FakeRunner(RunResult(124, "", "timed out"))
        with self.assertRaises(RexError) as ctx:
            RexClient(runner=runner).api("session.create", "{}",
                                         approved=True)
        self.assertNotIsInstance(ctx.exception, DeliveryError)
        self.assertIn("WARNING: delivery unknown", str(ctx.exception))

    def test_window_range_validated_both_backends(self):
        for name, client, session, runner in self._clients():
            with self.subTest(backend=name):
                with self.assertRaises(RexError):
                    client.send(session, "hi", window=1000, approved=True)
                self.assertEqual(runner.calls, [])

    def test_cli_partial_delivery_exits_5_not_delivered_keeps_code(self):
        from unittest.mock import patch

        def fake_client(error):
            class FakeClient:
                def __init__(self, **kwargs):
                    pass

                def send(self, *args, **kwargs):
                    raise error
            return FakeClient

        cases = [
            (DeliveryError("partially delivered; capture the pane",
                           DeliveryState.TEXT_DELIVERED,
                           backend_exit_code=1), 5),
            (DeliveryError("delivery uncertain; capture the pane",
                           DeliveryState.UNCERTAIN,
                           backend_exit_code=124), 5),
            (DeliveryError("not delivered", DeliveryState.NOT_DELIVERED,
                           backend_exit_code=3), 3),
        ]
        for error, expected in cases:
            with self.subTest(state=error.state):
                err = io.StringIO()
                with patch.object(muse_rex, "RexClient",
                                  fake_client(error)), \
                        redirect_stderr(err):
                    code = muse_rex.main(
                        ["send", "pandas-fix", "hi", "--yes"])
                self.assertEqual(code, expected)
                self.assertIn(str(error), err.getvalue())


class ApiTest(unittest.TestCase):
    def test_invalid_json_rejected_locally(self):
        runner = FakeRunner()
        client = RexClient(runner=runner)
        with self.assertRaises(RexError) as ctx:
            client.api("session.view", "{not json")
        self.assertIn("invalid JSON", str(ctx.exception))
        self.assertEqual(runner.calls, [])  # never reached the binary

    def test_api_call_with_session_and_args(self):
        runner = FakeRunner(RunResult(0, json.dumps({"ok": True}), ""))
        client = RexClient(runner=runner)
        result = client.api("session.view", '{"verbose": true}',
                            session="pandas-fix")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(
            runner.calls,
            [["rex", "api", "call", "-s", "pandas-fix", "session.view",
              '{"verbose": true}']],
        )


class SecurityTest(unittest.TestCase):
    def test_plain_http_server_refused(self):
        with self.assertRaises(RexError) as ctx:
            RexClient(server="http://example-host:1234", runner=FakeRunner())
        self.assertIn("plain-HTTP", str(ctx.exception))

    def test_ssh_and_tailscale_servers_accepted(self):
        RexClient(server="ssh://user@host", runner=FakeRunner())
        RexClient(server="https://rex.example.ts.net", runner=FakeRunner())


class HardeningTest(unittest.TestCase):
    def test_flag_like_target_rejected(self):
        client = RexClient(runner=FakeRunner())
        for bad in ("--help", "-s", "a b", "x\x1b[31m", ""):
            with self.assertRaises(RexError):
                client.capture(bad)

    def test_server_allowlist(self):
        for bad in ("http://host:1234", "https://evil.example.com",
                    "ftp://host", "-S", "ssh://user@host name",
                    "https://user:pass@rex.x.ts.net"):
            with self.assertRaises(RexError, msg=bad):
                RexClient(server=bad, runner=FakeRunner())
        for good in ("ssh://user@host", "https://rex.tail123.ts.net",
                     "my-host", None):
            RexClient(server=good, runner=FakeRunner())

    def test_send_unknown_session_refused_before_typing(self):
        runner = FakeRunner(LS_OK)
        client = RexClient(runner=runner)
        with self.assertRaises(RexError):
            client.send("typo-label", "rm -rf /", approved=True)
        self.assertEqual(len(runner.calls), 1)  # only ls, no send

    def test_send_control_chars_and_oversize_refused(self):
        client = RexClient(runner=MockRunner(), mock=True)
        with self.assertRaises(RexError):
            client.send("pandas-fix", "hi\x1b]52;c;evil\x07", approved=True)
        with self.assertRaises(RexError):
            client.send("pandas-fix", "x" * 40000, approved=True)

    def test_api_mutating_method_needs_approval(self):
        client = RexClient(runner=MockRunner(), mock=True)
        with self.assertRaises(ApprovalRequired):
            client.api("session.create", "{}")
        client.api("server.version")  # read-only, no approval needed

    def test_error_redacts_send_text(self):
        runner = FakeRunner(LS_OK, RunResult(1, "", "boom"))
        client = RexClient(runner=runner)
        with self.assertRaises(RexError) as ctx:
            client.send("pandas-fix", "export TOKEN=supersecret", approved=True)
        self.assertNotIn("supersecret", str(ctx.exception))

    def test_duplicate_label_ambiguous(self):
        payload = {"sessions": [
            {"session_id": "session:1", "label": "dup"},
            {"session_id": "session:2", "label": "dup"}]}
        runner = FakeRunner(RunResult(0, json.dumps(payload), ""))
        with self.assertRaises(RexError):
            RexClient(runner=runner).capture("dup")


class Hardening2Test(unittest.TestCase):
    def test_send_empty_multiline_flaglike_refused(self):
        client = RexClient(runner=MockRunner(), mock=True)
        for bad in ("", "   ", "--help", "a\nrm -rf x"):
            with self.assertRaises(RexError, msg=repr(bad)):
                client.send("pandas-fix", bad, approved=True)
        client.send("pandas-fix", "a\nb", approved=True, multiline=True)

    def test_sanitize_and_cap(self):
        evil = "hi\x1b]52;c;evil\x07\x1b[31mred\x1b[0m"
        self.assertEqual(muse_rex.sanitize_terminal(evil), "hired")
        capped = muse_rex._cap("x" * 300000)
        self.assertIn("truncated", capped)
        self.assertLess(len(capped), 270000)

    def test_malformed_session_entries(self):
        runner = FakeRunner(RunResult(0, json.dumps({"sessions": ["x"]}), ""))
        with self.assertRaises(RexError):
            RexClient(runner=runner).sessions()


class SetupGuideTest(unittest.TestCase):
    def test_windows_guide_key_only_no_port_forward(self):
        guide = muse_rex.windows_setup_guide("chris-pc", "chris")
        self.assertIn("Tailscale", guide)
        self.assertIn("OpenSSH.Server", guide)
        self.assertIn("ssh://chris@chris-pc", guide)
        self.assertIn("Do NOT port-forward", guide)
        self.assertNotIn("password login for this, and never", guide.replace("do NOT enable password login",""))


class SetupCheckTest(unittest.TestCase):
    def _runner(self, facts):
        def runner(argv):
            argv = list(argv)
            if argv[1:] == ["ip", "-4"]:
                return RunResult(0, "100.64.0.1\n", "")
            if "-Command" in argv:
                return RunResult(0, json.dumps(facts), "")
            raise AssertionError(f"unexpected command: {argv}")
        return runner

    def test_all_pass_on_healthy_windows_pc(self):
        facts = {"sshd_status": "Running", "sshd_start": "Automatic",
                 "firewall": "True", "admin_key_bytes": 98,
                 "user_key_bytes": -1}
        checks = muse_rex.run_setup_checks(
            self._runner(facts),
            which=lambda name: f"C:\\bin\\{name}.exe",
            exists=lambda path: True,
            platform_name="win32",
            doctor={"ok": True, "version": "1.0.1"},
            session_count=1)
        self.assertTrue(all(c.status == "PASS" for c in checks), checks)
        text = muse_rex.format_setup_checks(checks)
        self.assertIn("[PASS] tailscale", text)
        self.assertNotIn("100.64.0.1", text)  # never print the address

    def test_failures_come_with_fixes(self):
        facts = {"sshd_status": "missing", "sshd_start": "missing",
                 "firewall": "missing", "admin_key_bytes": -1,
                 "user_key_bytes": -1}
        checks = muse_rex.run_setup_checks(
            self._runner(facts),
            which=lambda name: None,
            exists=lambda path: False,
            platform_name="win32",
            doctor={"ok": False, "error": "server unreachable. More."},
            session_count=0)
        by_name = {c.name: c for c in checks}
        for name in ("tailscale", "openssh server", "firewall",
                     "authorized_keys", "rex server"):
            self.assertEqual(by_name[name].status, "FAIL", name)
            self.assertTrue(by_name[name].fix, name)
        self.assertEqual(by_name["rex sessions"].status, "WARN")
        self.assertEqual(by_name["muse-rex on PATH"].status, "WARN")
        self.assertIn("fix:", muse_rex.format_setup_checks(checks))

    def test_non_windows_skips_host_checks(self):
        checks = muse_rex.run_setup_checks(
            lambda argv: (_ for _ in ()).throw(
                AssertionError("no host probes off Windows")),
            which=lambda name: "/usr/bin/muse-rex",
            platform_name="linux",
            doctor={"ok": True, "version": "1.0.1"},
            session_count=2)
        self.assertFalse(any(c.status == "FAIL" for c in checks))
        self.assertEqual(checks[0].status, "SKIP")

    def test_cli_mock_setup_check(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(
                muse_rex.main(["--mock", "setup", "--check"]), 0)
        self.assertIn("[SKIP] host stack", out.getvalue())
        self.assertIn("[PASS] rex server", out.getvalue())


class SetupPlanTest(unittest.TestCase):
    def _checks(self, facts, doctor, session_count):
        def runner(argv):
            argv = list(argv)
            if argv[1:] == ["ip", "-4"]:
                return RunResult(0, "100.64.0.1\n", "")
            if "-Command" in argv:
                return RunResult(0, json.dumps(facts), "")
            raise AssertionError(f"unexpected command: {argv}")
        return muse_rex.run_setup_checks(
            runner,
            which=lambda name: f"C:\\bin\\{name}.exe",
            exists=lambda path: True,
            platform_name="win32",
            doctor=doctor, session_count=session_count)

    def test_plan_covers_failures_with_admin_and_manual_tags(self):
        facts = {"sshd_status": "missing", "sshd_start": "missing",
                 "firewall": "missing", "admin_key_bytes": -1,
                 "user_key_bytes": -1}
        checks = self._checks(
            facts, {"ok": False, "binary_found": True,
                    "error": "server unreachable"}, 0)
        plan = muse_rex.build_setup_plan(checks)
        codes = [a.code for a in plan]
        self.assertEqual(codes, ["sshd_missing", "firewall_missing",
                                 "authorized_keys_missing",
                                 "rex_unreachable", "no_sessions"])
        by_code = {a.code: a for a in plan}
        self.assertTrue(by_code["sshd_missing"].needs_admin)
        self.assertIn("Add-WindowsCapability",
                      by_code["sshd_missing"].command)
        self.assertTrue(by_code["authorized_keys_missing"].manual)
        self.assertIn("<public key line>",
                      by_code["authorized_keys_missing"].command)
        text = muse_rex.format_setup_plan(checks, plan)
        self.assertIn("dry-run", text)
        self.assertIn("[admin]", text)
        self.assertIn("[manual]", text)
        self.assertIn("nothing was changed", text)

    def test_healthy_pc_needs_no_actions(self):
        facts = {"sshd_status": "Running", "sshd_start": "Automatic",
                 "firewall": "True", "admin_key_bytes": 98,
                 "user_key_bytes": -1}
        checks = self._checks(
            facts, {"ok": True, "version": "1.0.1"}, 1)
        plan = muse_rex.build_setup_plan(checks)
        self.assertEqual(plan, [])
        self.assertIn("no actions needed",
                      muse_rex.format_setup_plan(checks, plan))

    def test_unknown_code_still_plans_a_manual_action(self):
        check = muse_rex.SetupCheck(
            "mystery", "FAIL", "something broke", "poke it", code="mystery")
        plan = muse_rex.build_setup_plan([check])
        self.assertEqual(len(plan), 1)
        self.assertTrue(plan[0].manual)
        self.assertEqual(plan[0].description, "poke it")

    def test_cli_setup_flag_guards(self):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            self.assertEqual(muse_rex.main(["setup", "--dry-run"]), 2)
            self.assertEqual(
                muse_rex.main(["setup", "--check", "--apply",
                               "--dry-run"]), 2)
        self.assertIn("mutually exclusive", err.getvalue())

    def test_cli_mock_dry_run(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(
                muse_rex.main(["--mock", "setup", "--apply", "--dry-run"]), 0)
        self.assertIn("no actions needed", out.getvalue())


class SetupApplyTest(unittest.TestCase):
    def _plan(self, public_key=None):
        facts = {"sshd_status": "missing", "sshd_start": "missing",
                 "firewall": "missing", "admin_key_bytes": -1,
                 "user_key_bytes": -1}
        def runner(argv):
            argv = list(argv)
            if argv[1:] == ["ip", "-4"]:
                return RunResult(0, "100.64.0.1\n", "")
            if "-Command" in argv:
                return RunResult(0, json.dumps(facts), "")
            raise AssertionError(f"unexpected command: {argv}")
        checks = muse_rex.run_setup_checks(
            runner, which=lambda name: f"C:\\bin\\{name}.exe",
            exists=lambda path: True, platform_name="win32",
            doctor={"ok": True, "version": "1.0.1"}, session_count=1)
        return muse_rex.build_setup_plan(checks, public_key=public_key)

    def test_public_key_validation(self):
        key = muse_rex.validate_public_key(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial123= "
            "assistant@host")
        self.assertEqual(
            key, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial123=")
        for bad in ("-----BEGIN OPENSSH PRIVATE KEY-----",
                    "ssh-ed25519 AAAA'; rm -rf /; '",
                    "ssh-ed25519", ""):
            with self.assertRaises(ValueError):
                muse_rex.validate_public_key(bad)

    def test_public_key_makes_key_step_executable(self):
        plan = self._plan(public_key="ssh-ed25519 AAAABBBBCCCC")
        key_action = [a for a in plan
                      if a.code == "authorized_keys_missing"][0]
        self.assertFalse(key_action.manual)
        self.assertTrue(key_action.needs_admin)
        self.assertIn("'ssh-ed25519 AAAABBBBCCCC'", key_action.command)
        self.assertNotIn("<public key line>", key_action.command)

    def test_planned_commands_are_installer_safe(self):
        by_code = muse_rex._SETUP_ACTIONS
        # winget installs must be silent/agreement-accepted so apply
        # never hangs on an installer prompt (stdin is DEVNULL).
        self.assertIn("--silent", by_code["tailscale_missing"].command)
        # Disabled-rule case: enable-or-create, not create-only.
        self.assertIn("Enable-NetFirewallRule",
                      by_code["firewall_missing"].command)
        self.assertIn("New-NetFirewallRule",
                      by_code["firewall_missing"].command)

    def test_rex_start_and_session_creation_are_executable(self):
        by_code = muse_rex._SETUP_ACTIONS
        self.assertFalse(by_code["rex_unreachable"].manual)
        self.assertEqual(by_code["rex_unreachable"].command,
                         "rex server start")
        self.assertFalse(by_code["no_sessions"].manual)
        self.assertEqual(by_code["no_sessions"].command, "rex new muse")

    def test_declined_consent_executes_nothing(self):
        calls = []
        result = muse_rex.apply_setup_plan(
            self._plan(), lambda argv: calls.append(argv),
            input_fn=lambda prompt: "n", print_fn=lambda msg: None,
            elevated=True)
        self.assertTrue(result["declined"])
        self.assertEqual(calls, [])

    def test_apply_executes_and_skips_manual(self):
        calls = []
        def runner(argv):
            calls.append(list(argv))
            return RunResult(0, "", "")
        result = muse_rex.apply_setup_plan(
            self._plan(public_key="ssh-ed25519 AAAABBBBCCCC"), runner,
            assume_yes=True, print_fn=lambda msg: None, elevated=True)
        self.assertEqual(result["executed"],
                         ["sshd_missing", "firewall_missing",
                          "authorized_keys_missing"])
        self.assertEqual(len(calls), 3)
        self.assertTrue(all(c[1:] and c[-2] == "-Command" for c in calls))

    def test_failure_stops_remaining_actions(self):
        calls = []
        def runner(argv):
            calls.append(list(argv))
            return RunResult(1, "", "boom")
        result = muse_rex.apply_setup_plan(
            self._plan(), runner, assume_yes=True,
            print_fn=lambda msg: None, elevated=True)
        self.assertEqual(result["failed"], "sshd_missing")
        self.assertEqual(len(calls), 1)

    def test_admin_without_elevation_relaunches(self):
        relaunched = []
        calls = []
        result = muse_rex.apply_setup_plan(
            self._plan(), lambda argv: calls.append(argv),
            assume_yes=True, print_fn=lambda msg: None, elevated=False,
            relaunch=lambda: relaunched.append(True))
        self.assertTrue(result["relaunched"])
        self.assertEqual(relaunched, [True])
        self.assertEqual(calls, [])

    def test_elevation_command_uses_runas(self):
        command = muse_rex.elevation_command(
            ["muse-rex", "setup", "--apply", "--yes"])
        self.assertIn("Start-Process powershell -Verb RunAs", command)
        self.assertIn("--apply", command)

    def test_cli_mock_apply_and_json_guard(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(
                muse_rex.main(["--mock", "setup", "--apply", "--yes"]), 0)
            self.assertEqual(
                muse_rex.main(["--json", "--mock", "setup", "--apply"]), 2)
            self.assertEqual(
                muse_rex.main(["--mock", "setup", "--apply", "--yes",
                               "--public-key", "not a key"]), 2)
        self.assertIn("nothing to apply", out.getvalue())


class TmuxBackendTest(unittest.TestCase):
    def test_tmux_send_guarded_and_literal(self):
        calls=[]
        def runner(argv):
            calls.append(list(argv))
            if "list-sessions" in argv:
                return RunResult(0, "work\n", "")
            return RunResult(0, "", "")
        client = muse_rex.TmuxClient(runner=runner)
        with self.assertRaises(ApprovalRequired):
            client.send("work", "ls")
        client.send("work", "echo hi", approved=True)
        self.assertIn(["tmux", "send-keys", "-t", "work", "-l", "echo hi"], calls)
        self.assertIn(["tmux", "send-keys", "-t", "work", "Enter"], calls)

    def test_tmux_unknown_session_refused(self):
        client = muse_rex.TmuxClient(runner=lambda a: RunResult(0, "work\n", ""))
        with self.assertRaises(RexError):
            client.capture("nope")


class MockModeTest(unittest.TestCase):
    def setUp(self):
        self.client = RexClient(runner=MockRunner(), mock=True)

    def test_mock_doctor(self):
        report = self.client.doctor()
        self.assertTrue(report["ok"])
        self.assertTrue(report["mock"])
        self.assertIn("mock", str(report["version"]))

    def test_mock_sessions(self):
        labels = [s["label"] for s in self.client.sessions()]
        self.assertIn("pandas-fix", labels)
        self.assertIn("ski-dashboard", labels)

    def test_mock_capture(self):
        screen = self.client.capture(
            "block:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
        self.assertIn("passed", screen)

    def test_mock_capture_by_session_label(self):
        # `sessions` lists labels, so capture must accept them directly
        # (regression: live Rex rejects `-b <session-label>`).
        screen = self.client.capture("pandas-fix")
        self.assertIn("passed", screen)

    def test_mock_capture_by_session_id(self):
        screen = self.client.capture(
            "session:11111111-1111-4111-8111-111111111111")
        self.assertIn("passed", screen)

    def test_mock_send_still_guarded(self):
        with self.assertRaises(ApprovalRequired):
            self.client.send("pandas-fix", "hello")
        self.client.send("pandas-fix", "hello", approved=True)  # no raise

    def test_mock_api(self):
        self.assertEqual(self.client.api("server.version")["mock"], True)
        view = self.client.api("session.view", session="pandas-fix")
        self.assertEqual(view["label"], "pandas-fix")
        block = view["windows"][0]["layers"][0]["blocks"][0]
        self.assertEqual(block["creator_name"], "com.superlogical.terminal")

    def test_cli_mock_end_to_end(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(muse_rex.main(["--mock", "doctor"]), 0)
            self.assertEqual(muse_rex.main(["--mock", "sessions"]), 0)
            self.assertEqual(
                muse_rex.main(["--mock", "--json", "sessions"]), 0)
            self.assertEqual(
                muse_rex.main(["--mock", "capture", "block:whatever"]), 0)
            self.assertEqual(
                muse_rex.main(
                    ["--mock", "send", "pandas-fix", "hi", "--yes"]), 0)
            self.assertEqual(
                muse_rex.main(["--mock", "api", "server.version"]), 0)
        text = out.getvalue()
        self.assertIn("pandas-fix", text)
        self.assertIn("mock", text.lower())


class WatchTest(unittest.TestCase):
    def fake_clock(self):
        state = {"now": 0.0}
        return state, (lambda: state["now"]), (
            lambda secs: state.__setitem__("now", state["now"] + secs))

    def test_classify_waiting_prompts(self):
        for screen in (
            "tests passed\nPush the branch? [y/n]\n",
            "Overwrite file (y/n)\n",
            "Do you want to proceed?\n",
            "agent: fix the failing tests or revert?\n",
            "Press Enter to continue\n",
        ):
            self.assertEqual(muse_rex.classify_screen(screen), "waiting",
                             screen)

    def test_classify_waiting_numbered_menu(self):
        # Numbered selection menu as the final block, cursor on one
        # option (#22).
        for screen in (
            "Do you want to make this edit?\n"
            "\u276f 1. Yes\n"
            "  2. Yes, allow all edits this session\n"
            "  3. No, tell the agent what to do differently\n",
            "Run this command?\n"
            "  1. Yes\n"
            "\u276f 2. No\n",
            "Pick one\n> 1) keep\n  2) discard\n",
        ):
            self.assertEqual(muse_rex.classify_screen(screen), "waiting",
                             screen)

    def test_classify_numbered_menu_negative_controls(self):
        for screen in (
            # A numbered list with no cursor is just output.
            "Plan:\n  1. Read the tests\n  2. Fix the bug\n"
            "  3. Run the suite\n",
            # A menu in scrollback with output after it was answered.
            "Do you want to make this edit?\n"
            "\u276f 1. Yes\n  2. No\n"
            "Editing app/core.py\n",
            # A running indicator under the menu: the agent is working.
            "\u276f 1. Yes\n  2. No\n"
            "\u2733 Thinking\u2026 (esc to interrupt)\n",
            # One option is not a menu.
            "\u276f 1. Yes\n",
            # Two cursors is not a single selection.
            "\u276f 1. Yes\n\u276f 2. No\n",
        ):
            self.assertEqual(muse_rex.classify_screen(screen), "running",
                             screen)

    def test_classify_no_false_waiting_on_scrollback(self):
        # A prompt quoted in older output, with work continuing after
        # it, is not the agent blocked on input.
        screen = ("docs say answer [y/n] at the prompt\n"
                   "compiling module 12 of 40...\n")
        self.assertEqual(muse_rex.classify_screen(screen), "running")

    def test_classify_error_and_running(self):
        self.assertEqual(muse_rex.classify_screen(
            "Traceback (most recent call last):\n"
            "  File \"x.py\", line 1\nValueError: boom\n"), "error")
        self.assertEqual(muse_rex.classify_screen(
            "142 passed, 2 failed in 9.1s\n"), "error")
        self.assertEqual(muse_rex.classify_screen(
            "building... 40%\n"), "running")
        # Waiting wins over error: it is the actionable state.
        self.assertEqual(muse_rex.classify_screen(
            "2 failed\nFix them? [y/n]\n"), "waiting")

    def test_watch_done_after_idle_polls(self):
        _, clock, sleep = self.fake_clock()
        result = muse_rex.watch_pane(
            lambda: "done building\n$ \n", "work",
            interval=5, idle_polls=2, sleep=sleep, clock=clock)
        self.assertEqual(result["state"], "done")
        self.assertEqual(result["polls"], 3)  # first sight + 2 unchanged
        self.assertEqual(muse_rex.WATCH_EXIT_CODES["done"], 0)

    def test_watch_waiting_and_error_exit_codes(self):
        _, clock, sleep = self.fake_clock()
        screens = iter(["working...\n", "still working...\n",
                        "Push? [y/n]\n"])
        result = muse_rex.watch_pane(
            lambda: next(screens), "work",
            interval=1, sleep=sleep, clock=clock)
        self.assertEqual((result["state"], result["polls"]),
                         ("waiting", 3))
        self.assertEqual(muse_rex.WATCH_EXIT_CODES["waiting"], 2)
        result = muse_rex.watch_pane(
            lambda: "fatal: not a git repository\n", "work",
            interval=1, sleep=sleep, clock=clock)
        self.assertEqual(result["state"], "error")
        self.assertEqual(muse_rex.WATCH_EXIT_CODES["error"], 3)

    def test_watch_timeout(self):
        _, clock, sleep = self.fake_clock()
        counter = {"n": 0}

        def changing():
            counter["n"] += 1
            return f"progress {counter['n']}\n"

        result = muse_rex.watch_pane(
            changing, "work", interval=1, timeout=2,
            sleep=sleep, clock=clock)
        self.assertEqual(result["state"], "timeout")
        self.assertEqual(muse_rex.WATCH_EXIT_CODES["timeout"], 4)

    def test_watch_rejects_bad_options(self):
        for kwargs in ({"interval": 0}, {"timeout": -1},
                       {"idle_polls": 0}):
            with self.assertRaises(RexError):
                muse_rex.watch_pane(lambda: "x\n", "work", **kwargs)

    def test_watch_capture_failure_propagates(self):
        def gone():
            raise RexError("session not found", exit_code=3)

        with self.assertRaises(RexError):
            muse_rex.watch_pane(gone, "work", interval=1,
                                sleep=lambda s: None)

    def test_cli_mock_watch_waits(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = muse_rex.main(
                ["--mock", "watch", "pandas-fix", "--interval", "0.01"])
        self.assertEqual(code, 2)
        self.assertIn("state=waiting", out.getvalue())

    def test_cli_mock_watch_json_and_tmux(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = muse_rex.main(
                ["--mock", "--json", "watch", "pandas-fix",
                 "--interval", "0.01"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out.getvalue())["state"], "waiting")
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = muse_rex.main(
                ["--mock", "--backend", "tmux", "watch", "pandas-fix",
                 "--interval", "0.01"])
        self.assertEqual(code, 2)
        self.assertIn("state=waiting", out.getvalue())



class PackagingTest(unittest.TestCase):
    def test_pyproject_version_matches_module_version(self):
        # A drift here means pip serves a stale cached build under an
        # old version number (bit us at 0.2.0); keep them locked.
        pyproject = (Path(__file__).parent / "pyproject.toml").read_text(
            encoding="utf-8")
        match = re.search(r'^version = "([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), muse_rex.__version__)


if __name__ == "__main__":
    unittest.main()
