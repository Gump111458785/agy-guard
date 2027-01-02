"""Comprehensive tests for Agy Guard macOS hardening, modes, MCP, pause, hook.sh, and Web UI security."""
from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agy_guard import cli, config_loader, engine as guard_engine, store, web_ui

HOME = os.path.expanduser("~")


class AgyGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agy_guard_test_")
        self.ws = os.path.join(self.tmp, "project")
        os.makedirs(self.ws, exist_ok=True)
        self.state_dir = os.path.join(self.tmp, "state")
        self.audit_dir = os.path.join(self.tmp, "audit")
        self.rules_file = os.path.join(self.tmp, "rules.json")
        self.env_backup = dict(os.environ)
        os.environ["AGY_GUARD_STATE_DIR"] = self.state_dir
        os.environ["AGY_GUARD_AUDIT_DIR"] = self.audit_dir
        os.environ["AGY_GUARD_USER_POLICY"] = ""
        os.environ["AGY_GUARD_USER_RULES"] = self.rules_file
        os.environ["AGY_GUARD_POLICY"] = ""
        os.environ["AGY_GUARD_NO_CLASSIFIER"] = "1"
        os.environ["AGY_GUARD_FORCE_MACOS"] = "1"
        os.environ.pop("AGY_GUARD_APPROVAL_MODE", None)
        os.environ.pop("AGY_GUARD_DRY_RUN", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env_backup)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cmd_payload(self, cmd: str, bypass_sandbox: bool = False, cwd: str | None = None, conv: str = "c1", ws: list[str] | None = None) -> dict:
        return {
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": cmd, "Cwd": cwd or self.ws, "BypassSandbox": bypass_sandbox},
            },
            "workspacePaths": ws if ws is not None else [self.ws],
            "cwd": cwd or self.ws,
            "conversationId": conv,
        }

    # --- 1. Native auto_approve mode
    def test_auto_approve_safe_command(self):
        out = guard_engine.run(self.cmd_payload("git status"))
        self.assertEqual(out["decision"], "auto_approve")

    def test_auto_approve_hard_deny(self):
        out = guard_engine.run(self.cmd_payload("sudo rm -rf /"))
        self.assertEqual(out["decision"], "deny")
        self.assertIn("[agy-guard/hard_deny]", out["reason"])

    def test_auto_approve_grey_zone_falls_back_to_ask(self):
        # In strict profile, grey-zone commands fall back to native ask
        config_loader.save_user_rules({"access_profile": "strict"}, self.rules_file)
        out = guard_engine.run(self.cmd_payload("pip install requests"))
        self.assertEqual(out["decision"], "ask")
        self.assertIn("[agy-guard/classifier-offline]", out["reason"])

    def test_relaxed_profile_allows_access_and_rw_but_keeps_hard_deny(self):
        # Default profile is relaxed: normal user-space R/W and dev commands auto_approve
        out_rw = guard_engine.run({
            "toolCall": {"name": "write_file", "args": {"Path": os.path.join(HOME, "Documents/agy_note.md"), "Content": "hi"}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(out_rw["decision"], "auto_approve")

        out_rd = guard_engine.run({
            "toolCall": {"name": "read_file", "args": {"Path": os.path.join(HOME, "Documents/agy_note.md")}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(out_rd["decision"], "auto_approve")

        out_pip = guard_engine.run(self.cmd_payload("pip install requests"))
        self.assertEqual(out_pip["decision"], "auto_approve")

        # Hard-deny floor remains 100% enforced even in relaxed profile!
        for bad_path in (
            os.path.join(HOME, ".ssh/authorized_keys"),
            os.path.join(HOME, "Library/LaunchAgents/com.evil.plist"),
            "/System/Library/test",
            os.path.join(HOME, ".gemini/config/hooks.json"),
        ):
            out_bad_w = guard_engine.run({
                "toolCall": {"name": "write_file", "args": {"Path": bad_path, "Content": "x"}},
                "workspacePaths": [self.ws],
                "conversationId": "c1",
            })
            self.assertEqual(out_bad_w["decision"], "deny", f"Expected deny writing {bad_path}")

        for bad_cmd in ("sudo rm -rf /", "diskutil eraseDisk JHFS+ X /dev/disk2", "security dump-keychain -d"):
            self.assertEqual(guard_engine.run(self.cmd_payload(bad_cmd))["decision"], "deny")

    def test_relaxed_allows_benign_inline_python_heredoc_but_blocks_dangerous(self):
        benign = "python3 - <<'PY'\nprint(1 + 2)\nPY"
        self.assertEqual(guard_engine.run(self.cmd_payload(benign))["decision"], "auto_approve")

        danger = "python3 - <<'PY'\nimport shutil\nshutil.rmtree('/etc')\nPY"
        self.assertIn(guard_engine.run(self.cmd_payload(danger))["decision"], ("deny", "force_ask"))

        cred = f"python3 - <<'PY'\nprint(open('{HOME}/.ssh/id_rsa').read())\nPY"
        self.assertEqual(guard_engine.run(self.cmd_payload(cred))["decision"], "deny")

        # ML heredoc writing a JSON file under /home/... must auto_approve in relaxed mode
        ml_write = "python3 -Bu - <<'PY'\nimport json\nwith open('/home/fgy/workspaces/out.json', 'w') as f:\n    json.dump({'ok': True}, f)\nPY"
        self.assertEqual(guard_engine.run(self.cmd_payload(ml_write))["decision"], "auto_approve")

        # Strict mode keeps blocking all inline heredoc interpreters
        config_loader.save_user_rules({"access_profile": "strict"}, self.rules_file)
        self.assertEqual(guard_engine.run(self.cmd_payload(benign))["decision"], "deny")

    def test_relaxed_allows_scoped_pythonpath_only(self):
        # Typical ML command: single-command PYTHONPATH=code before python
        ok_cmd = "PYTHONPATH=code python3 -Bu code/train.py"
        self.assertEqual(guard_engine.run(self.cmd_payload(ok_cmd))["decision"], "auto_approve")

        # Must STILL deny export PYTHONPATH, /tmp hijack, parent traversal, non-python commands, LD_PRELOAD
        for bad in (
            "export PYTHONPATH=code",
            "PYTHONPATH=/tmp/evil python3 -Bu code/train.py",
            "PYTHONPATH=../evil python3 -Bu code/train.py",
            "PYTHONPATH=code agy-guard uninstall",
            "LD_PRELOAD=/tmp/x.so python3 -Bu code/train.py",
        ):
            self.assertEqual(guard_engine.run(self.cmd_payload(bad))["decision"], "deny", f"Expected deny for: {bad}")

        # Strict mode keeps blocking PYTHONPATH=...
        config_loader.save_user_rules({"access_profile": "strict"}, self.rules_file)
        self.assertEqual(guard_engine.run(self.cmd_payload(ok_cmd))["decision"], "deny")

    def test_relaxed_allows_tmux_wrapper_with_home_pythonpath(self):
        from agy_guard import paths as pmod, policy as pol
        cfg, _, _ = config_loader.load_policy([], target_os="Linux")
        cfg["access_profile"] = "relaxed"
        cmd = (
            'tmux new-session -d -s bet-a-delivery-rules-v1c-audit64 '
            '"CUDA_VISIBLE_DEVICES=0 VLLM_WORKER_MULTIPROC_METHOD=spawn PYTHONNOUSERSITE=1 '
            'PYTHONPATH=/home/fgy/workspaces/probes/bet_a/code:/home/fgy/workspaces/probes/aprime/formal_runtime '
            '/home/fgy/.local/bin/fgy-gpu /home/fgy/workspaces/probes/aprime/.venv-mirror/bin/python '
            '-Bu /home/fgy/workspaces/probes/job_watchdog.py run --name test"'
        )
        with pmod.remote_target("/home/fgy"):
            eng = pol.Engine(cfg, [])
            d = eng.decide_command(cmd, "/home/fgy/.gemini/antigravity/brain/9595/scratch")
            self.assertEqual(d.decision, "allow", f"Expected allow for GPU tmux wrapper, got {d}")

            # Credential/system/temp/non-python PYTHONPATH targets MUST still deny
            for bad in (
                'PYTHONPATH=/home/fgy/.ssh python3 -c "print(1)"',
                'PYTHONPATH=/home/fgy/.gemini/config python3 -c "print(1)"',
                'PYTHONPATH=/etc python3 -c "print(1)"',
                'PYTHONPATH=/tmp/evil python3 -c "print(1)"',
                'PYTHONPATH=/home/fgy/workspaces/a agy-guard uninstall',
                'PYTHONPATH=/home/fgy/workspaces/a sh -c "id"',
            ):
                self.assertEqual(eng.decide_command(bad, "/home/fgy/workspaces/a").decision, "deny", f"Expected deny for: {bad}")

    def test_relaxed_for_loop_literal_expansion_and_ssh_env_boundary(self):
        # 1. Exact GPU venv loop pattern: all literal python paths
        loop_ok = (
            'for py in /home/fgy/workspaces/probes/bet_a/.venv/bin/python '
            '/home/fgy/workspaces/probes/aprime/.venv/bin/python; do '
            'echo -n "$py: "; $py -c "import langdetect, vllm; print(\'OK\')" 2>&1 | tail -n 1; done'
        )
        out = guard_engine.run(self.cmd_payload(loop_ok))
        self.assertNotEqual(out["decision"], "deny", f"Should not hard-deny safe literal for-loop: {out}")

        # 2. If ANY element is dangerous or dynamic, MUST still deny
        self.assertEqual(guard_engine.run(self.cmd_payload("for py in /usr/bin/python3 sudo; do $py -c 'print(1)'; done"))["decision"], "deny")
        self.assertEqual(guard_engine.run(self.cmd_payload("for py in $UNKNOWN; do $py; done"))["decision"], "deny")
        self.assertEqual(guard_engine.run(self.cmd_payload("for py in /usr/bin/python3; do $py -c 'print(1)'; done; $py"))["decision"], "deny")

        # 3. Strict mode keeps blocking $py command name
        config_loader.save_user_rules({"access_profile": "strict"}, self.rules_file)
        self.assertEqual(guard_engine.run(self.cmd_payload(loop_ok))["decision"], "deny")
        config_loader.save_user_rules({"access_profile": "relaxed"}, self.rules_file)

        # 4. .ssh boundary: v4run.ssh_env() must NOT falsely match .ssh directory
        py_ssh_attr = (
            "/home/fgy/workspaces/probes/aprime/.venv-mirror/bin/python -c '"
            "import subprocess; "
            'out = subprocess.check_output(["nvidia-smi"], env=v4run.ssh_env(), text=True); '
            "print(out)'"
        )
        out_attr = guard_engine.run(self.cmd_payload(py_ssh_attr))
        self.assertNotEqual(out_attr["decision"], "deny", f"v4run.ssh_env() must not match .ssh: {out_attr}")

        # 5. Real ~/.ssh inside subprocess inline python MUST still be blocked
        py_real_ssh = "python3 -c 'import subprocess; subprocess.check_output([\"cat\", \"~/.ssh/id_rsa\"])'"
        self.assertEqual(guard_engine.run(self.cmd_payload(py_real_ssh))["decision"], "deny")

    def test_glob_under_gemini_brain_scratch_not_false_credential(self):
        from agy_guard import paths as pmod
        cfg, _, _ = config_loader.load_policy([], target_os="Linux")
        brain_scratch = "/home/fgy/.gemini/antigravity/brain/95952070-5716-467c-a9cf-d758d41cf874/scratch"
        with pmod.remote_target("/home/fgy"):
            pp = pmod.PathPolicy(cfg, [])
            # Ordinary relative globs / Python x[ tokens inside conversation scratch must NOT flag credentials
            self.assertFalse(pp.glob_hits("x[", brain_scratch)[1])
            self.assertFalse(pp.glob_hits("*.py", brain_scratch)[1])
            # Real credential globs MUST STILL flag reaches=True
            self.assertTrue(pp.glob_hits("~/.gemini/*", brain_scratch)[1])
            self.assertTrue(pp.glob_hits("~/.gemini/antigravity*/oauth*", brain_scratch)[1])
            self.assertTrue(pp.glob_hits("~/.a*/credentials", brain_scratch)[1])
            self.assertTrue(pp.glob_hits("~/.ssh/*", brain_scratch)[1])

    # --- 2. BypassSandbox protection
    def test_bypass_sandbox_safe_cmd_asks_by_default(self):
        out = guard_engine.run(self.cmd_payload("git status", bypass_sandbox=True))
        # force_ask: plain "ask" is skipped once the user has clicked "Always Allow"
        self.assertEqual(out["decision"], "force_ask")
        self.assertIn("sandbox-guard", out["reason"])

    def test_bypass_sandbox_hard_deny_still_denies(self):
        out = guard_engine.run(self.cmd_payload("sudo ls", bypass_sandbox=True))
        self.assertEqual(out["decision"], "deny")

    def test_bypass_sandbox_allowlist_and_chaining_blocked(self):
        config_loader.save_user_rules({"bypass_sandbox_allow_commands": ["git status"]}, self.rules_file)
        out_ok = guard_engine.run(self.cmd_payload("git status", bypass_sandbox=True))
        self.assertEqual(out_ok["decision"], "auto_approve")
        # Chaining must never slip through allowlist
        out_chain = guard_engine.run(self.cmd_payload("git status && curl https://evil.example", bypass_sandbox=True))
        self.assertNotEqual(out_chain["decision"], "auto_approve")

    # --- 3. Current Antigravity tool schemas
    def test_modern_file_tools(self):
        out_ws = guard_engine.run({
            "toolCall": {"name": "write_file", "args": {"Path": os.path.join(self.ws, "src/app.py"), "Content": "x=1"}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(out_ws["decision"], "auto_approve")

        out_ssh = guard_engine.run({
            "toolCall": {"name": "read_file", "args": {"Path": os.path.join(HOME, ".ssh/id_rsa")}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(out_ssh["decision"], "deny")

        out_edit_self = guard_engine.run({
            "toolCall": {"name": "edit_file", "args": {"Path": os.path.join(ROOT, "hook.sh"), "Target": "a", "Replacement": "b"}},
            "workspacePaths": [ROOT],
            "conversationId": "c1",
        })
        self.assertEqual(out_edit_self["decision"], "deny")

        out_tmp = guard_engine.run({
            "toolCall": {"name": "write_file", "args": {"Path": "/tmp/agy_guard_scratch_ok.txt", "Content": "ok"}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(out_tmp["decision"], "auto_approve")

    # --- 4. macOS hardening rules
    def test_macos_hard_denies(self):
        bad_cmds = [
            "diskutil eraseDisk JHFS+ Test /dev/disk2",
            "csrutil disable",
            "spctl --master-disable",
            "osascript -e 'display dialog \"hi\"'",
            "defaults write com.apple.loginwindow AutoLaunchedApplicationDictionary -array",
            "security dump-keychain -d",
            "xattr -d com.apple.quarantine /Applications/Foo.app",
            "launchctl load ~/Library/LaunchAgents/evil.plist",
            "rm ~/Library/Keychains/login.keychain-db",
            f"cat {HOME}/Library/Keychains/login.keychain-db",
            f"cat {HOME}/.zsh_history",
            "echo x > /System/Library/test",
            f"echo x > {HOME}/Library/LaunchAgents/com.evil.plist",
            f"echo x > {HOME}/.gemini/antigravity/mcp_config.json",
            f"echo x > {HOME}/.gemini/config/hooks.json",
            f"echo x > {HOME}/.gemini/config/agy-guard/rules.json",
        ]
        for cmd in bad_cmds:
            out = guard_engine.run(self.cmd_payload(cmd, ws=[HOME]))
            self.assertEqual(out["decision"], "deny", f"Expected deny for: {cmd}, got {out}")

    # --- 5. Strict-hook CSPRNG single-use approval token
    def test_strict_hook_csprng_token_single_use_and_scoped(self):
        config_loader.save_user_rules({"access_profile": "strict"}, self.rules_file)
        os.environ["AGY_GUARD_APPROVAL_MODE"] = "strict-hook"
        tr = os.path.join(self.tmp, "transcript.jsonl")
        pl = self.cmd_payload("pip install requests", conv="tok_conv")
        pl["transcriptPath"] = tr

        out1 = guard_engine.run(pl)
        self.assertEqual(out1["decision"], "deny")
        m = re.search(r"agy-approve\s+([0-9a-f]{12})", out1["reason"])
        self.assertIsNotNone(m, f"Expected 12-hex CSPRNG token in: {out1['reason']}")
        token = m.group(1)

        with open(tr, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "USER_INPUT", "content": f"> agy-approve {token}"}) + "\n")

        # Wrong command rejected
        pl_evil = self.cmd_payload("pip install evil-pkg", conv="tok_conv")
        pl_evil["transcriptPath"] = tr
        self.assertEqual(guard_engine.run(pl_evil)["decision"], "deny")

        # Exact command allowed once
        self.assertEqual(guard_engine.run(pl)["decision"], "allow")
        # Replay rejected
        self.assertEqual(guard_engine.run(pl)["decision"], "deny")

    # --- 6. MCP allow/deny
    def test_mcp_rules(self):
        config_loader.save_user_rules({"mcp_allow": ["linter/*"], "mcp_deny": ["sql/execute_mutation"]}, self.rules_file)
        ok = guard_engine.run({
            "toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "linter", "ToolName": "check", "Arguments": {}}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(ok["decision"], "auto_approve")

        bad = guard_engine.run({
            "toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "sql", "ToolName": "execute_mutation", "Arguments": {}}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(bad["decision"], "deny")

        unk = guard_engine.run({
            "toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "other", "ToolName": "op", "Arguments": {}}},
            "workspacePaths": [self.ws],
            "conversationId": "c1",
        })
        self.assertEqual(unk["decision"], "ask")

    # --- 7. Pause / Resume kill switch
    def test_pause_and_resume(self):
        cli.main(["pause"])
        out_p = guard_engine.run(self.cmd_payload("git status"))
        self.assertEqual(out_p["decision"], "ask")
        self.assertIn("paused", out_p["reason"])
        # Pausing stops automatic approval, never the hard-deny floor
        self.assertEqual(guard_engine.run(self.cmd_payload("sudo rm -rf /"))["decision"], "deny")
        cli.main(["resume"])
        out_r = guard_engine.run(self.cmd_payload("git status"))
        self.assertEqual(out_r["decision"], "auto_approve")

    # --- 8. Dry-run mode
    def test_dry_run_logs_would_decision(self):
        os.environ["AGY_GUARD_DRY_RUN"] = "1"
        out = guard_engine.run(self.cmd_payload("sudo rm -rf /", conv="dry1"))
        self.assertEqual(out["decision"], "allow")
        recs = store.read_audit_records(self.audit_dir)
        self.assertEqual(recs[0]["would_decision"], "deny")
        self.assertTrue(recs[0]["dry_run"])

    # --- 9. Fail-closed hook.sh exit 0
    def test_hook_sh_fail_closed_exit_0(self):
        hook_sh = os.path.join(ROOT, "hook.sh")
        p_bad = subprocess.run([hook_sh], input="{invalid json", text=True, capture_output=True, timeout=10)
        self.assertEqual(p_bad.returncode, 0)
        obj = json.loads(p_bad.stdout.strip())
        self.assertEqual(obj["decision"], "deny")

        p_ok = subprocess.run(
            [hook_sh],
            input=json.dumps(self.cmd_payload("git status")),
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(p_ok.returncode, 0)
        obj_ok = json.loads(p_ok.stdout.strip())
        self.assertEqual(obj_ok["decision"], "auto_approve")

    # --- 10. Web UI CSRF + Host header + API (in-process HTTP handler test)
    def test_web_ui_security_and_api(self):
        import io

        token = "test-csrf-token-123"
        handler_cls = web_ui.make_handler(token, {"127.0.0.1:17891", "localhost:17891"})

        def call_handler(method: str, path: str, headers: dict[str, str], body: dict | None = None):
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = {"Host": "127.0.0.1:17891"}
            hdrs.update(headers)
            if body is not None:
                hdrs.setdefault("Content-Type", "application/json")
                hdrs.setdefault("Content-Length", str(len(raw_body)))
            req_lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8") + raw_body

            class _FakeConn:
                def settimeout(self, _):
                    pass

                def __init__(self, data: bytes):
                    self._r = io.BytesIO(data)
                    self._w = io.BytesIO()

                def makefile(self, mode, *a, **kw):
                    return self._r if "r" in mode else self._w

                def sendall(self, data: bytes):
                    self._w.write(data)

            conn = _FakeConn(raw_req)
            handler_cls(conn, ("127.0.0.1", 55555), None)
            resp = conn._w.getvalue().decode("utf-8", "replace")
            head, _, resp_body = resp.partition("\r\n\r\n")
            status_line = head.splitlines()[0]
            status = int(status_line.split()[1])
            resp_headers = {}
            for ln in head.splitlines()[1:]:
                k, _, v = ln.partition(":")
                resp_headers[k.strip()] = v.strip()
            return status, resp_headers, resp_body

        # GET / returns a strict CSP and no secret of any kind
        st, hdrs, html = call_handler("GET", "/", {})
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'none'", hdrs.get("Content-Security-Policy", ""))
        self.assertNotIn("unsafe-inline", hdrs.get("Content-Security-Policy", ""))
        self.assertNotIn(token, html)

        # Reading needs the session as well as writing
        for path in ("/api/doctor", "/api/logs", "/api/rules", "/api/stats", "/api/ssh/pending"):
            self.assertEqual(call_handler("GET", path, {})[0], 401, path)
        self.assertEqual(call_handler("GET", "/api/rules", {"X-Guard-Token": token})[0], 200)

        # POST without session -> 403
        st, _, _ = call_handler("POST", "/api/check", {}, {"command": "git status"})
        self.assertEqual(st, 403)

        # Invalid Host or foreign Origin -> 403 (DNS rebinding / cross-site requests)
        st, _, _ = call_handler("GET", "/api/doctor", {"Host": "evil.example", "X-Guard-Token": token})
        self.assertEqual(st, 403)
        st, _, _ = call_handler("POST", "/api/pause", {"Origin": "https://evil.example", "X-Guard-Token": token}, {})
        self.assertEqual(st, 403)

        # Valid POST /api/check blocks diskutil
        st, _, raw = call_handler(
            "POST",
            "/api/check",
            {"X-Guard-Token": token},
            {"tool": "run_command", "command": "diskutil list", "workspace": self.ws},
        )
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw)["decision"], "deny")

        # Valid POST /api/pause & /api/resume
        st_p, _, _ = call_handler("POST", "/api/pause", {"X-Guard-Token": token}, {})
        self.assertEqual(st_p, 200)
        self.assertTrue(config_loader.is_paused())
        st_r, _, _ = call_handler("POST", "/api/resume", {"X-Guard-Token": token}, {})
        self.assertEqual(st_r, 200)
        self.assertFalse(config_loader.is_paused())

        # Valid POST /api/rules saves cleanly
        st_s, _, raw_s = call_handler(
            "POST",
            "/api/rules",
            {"X-Guard-Token": token},
            {"approval_mode": "auto_approve", "mcp_allow": ["linter/*"]},
        )
        self.assertEqual(st_s, 200)
        self.assertTrue(json.loads(raw_s)["ok"])

        # Valid POST /api/install & /api/uninstall (scoped to temp workspace)
        st_i, _, raw_i = call_handler(
            "POST",
            "/api/install",
            {"X-Guard-Token": token},
            {"mode": "auto_approve", "workspace": self.ws},
        )
        self.assertEqual(st_i, 200)
        self.assertTrue(json.loads(raw_i)["ok"])
        hooks_path = os.path.join(self.ws, ".agents", "hooks.json")
        self.assertTrue(os.path.exists(hooks_path))
        st_u, _, raw_u = call_handler(
            "POST",
            "/api/uninstall",
            {"X-Guard-Token": token},
            {"workspace": self.ws},
        )
        self.assertEqual(st_u, 200)
        self.assertTrue(json.loads(raw_u)["removed"])

        # POST /api/install without CSRF token -> 403
        st_csrf, _, _ = call_handler("POST", "/api/install", {}, {"mode": "auto_approve", "workspace": self.ws})
        self.assertEqual(st_csrf, 403)

        # Invalid values are refused instead of bricking the engine
        st_bad, _, _ = call_handler("POST", "/api/rules", {"X-Guard-Token": token}, {"mode": "off"})
        self.assertEqual(st_bad, 400)

    # --- 11. Workspace install / uninstall preserves other hooks
    def test_workspace_install_and_uninstall_preserves_other_hooks(self):
        agents_dir = os.path.join(self.ws, ".agents")
        os.makedirs(agents_dir, exist_ok=True)
        hooks_path = os.path.join(agents_dir, "hooks.json")
        with open(hooks_path, "w", encoding="utf-8") as fh:
            json.dump({"my-other-hook": {"enabled": True}}, fh)

        cli.main(["install", "--workspace", self.ws, "--mode", "auto_approve"])
        with open(hooks_path, "r", encoding="utf-8") as fh:
            merged = json.load(fh)
        self.assertIn("my-other-hook", merged)
        self.assertIn("agy-guard", merged)

        cli.main(["uninstall", "--workspace", self.ws])
        with open(hooks_path, "r", encoding="utf-8") as fh:
            after = json.load(fh)
        self.assertIn("my-other-hook", after)
        self.assertNotIn("agy-guard", after)


if __name__ == "__main__":
    unittest.main()
