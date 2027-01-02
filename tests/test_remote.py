"""Tests for SSH remote deployment, reverse tunnel approval queue, and token security."""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agy_guard import engine as guard_engine, remote, tunnel_server, web_ui


class RemoteTunnelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agy_guard_remote_")
        self.ws = os.path.join(self.tmp, "proj")
        os.makedirs(self.ws, exist_ok=True)
        self.state_dir = os.path.join(self.tmp, "state")
        self.audit_dir = os.path.join(self.tmp, "audit")
        self.tunnel_cfg = os.path.join(self.tmp, "tunnel.json")
        self.env_backup = dict(os.environ)
        os.environ["AGY_GUARD_STATE_DIR"] = self.state_dir
        os.environ["AGY_GUARD_AUDIT_DIR"] = self.audit_dir
        os.environ["AGY_GUARD_USER_POLICY"] = ""
        os.environ["AGY_GUARD_USER_RULES"] = os.path.join(self.tmp, "rules.json")
        with open(os.environ["AGY_GUARD_USER_RULES"], "w", encoding="utf-8") as fh:
            json.dump({"access_profile": "strict"}, fh)
        os.environ["AGY_GUARD_POLICY"] = ""
        os.environ["AGY_GUARD_NO_CLASSIFIER"] = "1"
        os.environ["AGY_GUARD_TUNNEL_CONFIG"] = self.tunnel_cfg
        os.environ.pop("AGY_GUARD_NO_TUNNEL", None)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env_backup)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_validate_ssh_host_blocks_injection(self):
        self.assertEqual(remote.validate_ssh_host("gpu-box"), "gpu-box")
        self.assertEqual(remote.validate_ssh_host("ubuntu@10.0.0.5"), "ubuntu@10.0.0.5")
        for bad in ("", "-oProxyCommand=id", "host;rm -rf /", "host && id", "user@h$(id)", "a b"):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                remote.validate_ssh_host(bad)

    def test_validate_port(self):
        self.assertEqual(remote.validate_port(17921), 17921)
        for bad in (80, 0, 70000, -1):
            with self.assertRaises(ValueError):
                remote.validate_port(bad)

    def test_list_ssh_hosts_parses_config(self):
        cfg = os.path.join(self.tmp, "ssh_config")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write(
                "# comment\n"
                "Host *\n"
                "  ServerAliveInterval 30\n"
                "Host dev-gpu prod-1\n"
                "  HostName 10.0.0.2\n"
                "Host staging-*\n"
                "Host dev-gpu\n"
            )
        hosts = remote.list_ssh_hosts(cfg)
        self.assertEqual(hosts, ["dev-gpu", "prod-1"])

    def test_runtime_tarball_contains_core_no_cache(self):
        raw = remote.build_runtime_tarball(ROOT)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
            names = tf.getnames()
        self.assertIn("hook.sh", names)
        self.assertIn("agy-guard", names)
        self.assertIn("agy_guard/remote.py", names)
        self.assertIn("policy/default.toml", names)
        self.assertFalse(any("__pycache__" in n or n.endswith(".pyc") for n in names))

    def test_tunnel_manager_approve_deny_timeout(self):
        mgr = remote.TunnelManager(lambda: 12345)
        mgr.register_test_token("gpu-1", "tok-secret")
        self.assertEqual(mgr.verify_token("tok-secret"), "gpu-1")
        self.assertIsNone(mgr.verify_token("wrong"))

        # Approve flow
        result = {}
        t = threading.Thread(
            target=lambda: result.update(mgr.create_and_wait("gpu-1", {"tool": "run_command", "args": {"CommandLine": "pip install numpy"}}, timeout_s=5.0))
        )
        t.start()
        time.sleep(0.1)
        pending = mgr.list_pending()
        self.assertEqual(len(pending), 1)
        self.assertTrue(mgr.resolve(pending[0]["id"], "allow", "ok"))
        t.join(timeout=3)
        self.assertEqual(result["decision"], "allow")

        # Deny flow
        result2 = {}
        t2 = threading.Thread(
            target=lambda: result2.update(mgr.create_and_wait("gpu-1", {"tool": "run_command", "args": {"CommandLine": "pip install foo"}}, timeout_s=5.0))
        )
        t2.start()
        time.sleep(0.1)
        pending2 = mgr.list_pending()
        self.assertTrue(mgr.resolve(pending2[0]["id"], "deny", "no"))
        t2.join(timeout=3)
        self.assertEqual(result2["decision"], "deny")

        # Timeout flow
        res_to = mgr.create_and_wait("gpu-1", {"tool": "run_command", "args": {}}, timeout_s=1.0)
        self.assertEqual(res_to["decision"], "timeout")

    def test_engine_never_forwards_hard_deny_to_tunnel(self):
        with open(self.tunnel_cfg, "w", encoding="utf-8") as fh:
            json.dump({"enabled": True, "port": 17921, "token": "t", "host_label": "gpu-1"}, fh)

        with mock.patch("agy_guard.engine.request_tunnel_approval") as m_req, \
             mock.patch("agy_guard.engine.send_tunnel_audit_event"):
            out = guard_engine.run({
                "toolCall": {"name": "run_command", "args": {"CommandLine": "sudo rm -rf /", "Cwd": self.ws}},
                "workspacePaths": [self.ws],
                "conversationId": "c1",
            })
            self.assertEqual(out["decision"], "deny")
            m_req.assert_not_called()

    def test_engine_forwards_grey_zone_to_tunnel_and_honors_allow_deny(self):
        with open(self.tunnel_cfg, "w", encoding="utf-8") as fh:
            json.dump({"enabled": True, "port": 17921, "token": "t", "host_label": "gpu-1"}, fh)

        with mock.patch("agy_guard.engine.request_tunnel_approval", return_value={"decision": "allow", "reason": "Mac OK"}) as m_req, \
             mock.patch("agy_guard.engine.send_tunnel_audit_event"):
            out = guard_engine.run({
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pip install requests", "Cwd": self.ws}},
                "workspacePaths": [self.ws],
                "conversationId": "c1",
            })
            self.assertEqual(out["decision"], "auto_approve")
            m_req.assert_called_once()

        with mock.patch("agy_guard.engine.request_tunnel_approval", return_value={"decision": "deny", "reason": "nope"}), \
             mock.patch("agy_guard.engine.send_tunnel_audit_event"):
            out2 = guard_engine.run({
                "toolCall": {"name": "run_command", "args": {"CommandLine": "pip install requests", "Cwd": self.ws}},
                "workspacePaths": [self.ws],
                "conversationId": "c1",
            })
            self.assertEqual(out2["decision"], "deny")
            self.assertIn("remote_approval", out2["reason"])

    def test_web_ui_tunnel_auth_and_audit_endpoint(self):
        mgr = remote.TunnelManager(lambda: 12345)
        mgr.register_test_token("gpu-box", "tunnel-tok-abc")
        ui_cls = web_ui.make_handler("csrf-1", {"127.0.0.1:17891"}, tunnel_mgr=mgr)
        tunnel_cls = tunnel_server.make_tunnel_handler(mgr)

        def call(method: str, path: str, headers: dict[str, str], body: dict | None = None, via_tunnel: bool = False):
            raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
            hdrs = {"Host": "127.0.0.1:17891"}
            hdrs.update(headers)
            if body is not None:
                hdrs["Content-Type"] = "application/json"
                hdrs["Content-Length"] = str(len(raw_body))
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
            (tunnel_cls if via_tunnel else ui_cls)(conn, ("127.0.0.1", 55555), None)
            head, _, resp_body = conn._w.getvalue().decode("utf-8", "replace").partition("\r\n\r\n")
            return int(head.splitlines()[0].split()[1]), resp_body

        event = {"tool": "run_command", "decision": "deny", "layer": "hard_deny", "conversation_id": "remote-1"}
        good = {"X-Tunnel-Token": "tunnel-tok-abc"}

        # Missing or wrong X-Tunnel-Token -> 403, valid one -> 200
        self.assertEqual(call("POST", "/tunnel/event", {}, event, via_tunnel=True)[0], 403)
        self.assertEqual(call("POST", "/tunnel/event", {"X-Tunnel-Token": "bad"}, event, via_tunnel=True)[0], 403)
        self.assertEqual(call("POST", "/tunnel/event", good, event, via_tunnel=True)[0], 200)

        # Nothing but /tunnel/* exists at the remote end, not even with the console's own token
        for method, path in (("GET", "/"), ("GET", "/api/logs"), ("GET", "/api/ssh/pending"), ("POST", "/api/ssh/resolve"), ("POST", "/api/pause"), ("POST", "/api/rules")):
            st, _ = call(method, path, {**good, "X-Guard-Token": "csrf-1"}, {} if method == "POST" else None, via_tunnel=True)
            self.assertEqual(st, 404, path)
        # ... and the console does not answer tunnel calls
        self.assertEqual(call("POST", "/tunnel/event", good, event)[0], 403)

        # Local UI endpoints require the session
        self.assertEqual(call("POST", "/api/ssh/resolve", {}, {"id": "x", "decision": "allow"})[0], 403)
        self.assertEqual(call("GET", "/api/ssh/status", {})[0], 401)
        st_ok, raw = call("GET", "/api/ssh/status", {"X-Guard-Token": "csrf-1"})
        self.assertEqual(st_ok, 200)
        self.assertEqual(json.loads(raw)["tunnels"][0]["host"], "gpu-box")
        self.assertNotIn("tunnel-tok-abc", raw)

    def test_thin_forwarder_script_syntax_and_offline_fail_safe(self):
        import subprocess
        scpt = remote.generate_thin_forwarder_script()
        self.assertNotIn("agy_guard", scpt.lower().replace("agy-guard", "").replace("agy_guard_hdr", ""))
        sp = os.path.join(self.tmp, "fwd.sh")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(scpt)
        os.chmod(sp, 0o700)
        # Valid POSIX sh syntax
        chk = subprocess.run(["sh", "-n", sp], capture_output=True, text=True)
        self.assertEqual(chk.returncode, 0, chk.stderr)
        # Offline (no env file) -> exit 0 with valid JSON ask
        env = dict(os.environ)
        env["HOME"] = self.tmp
        run = subprocess.run([sp], input='{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}', text=True, capture_output=True, env=env)
        self.assertEqual(run.returncode, 0)
        obj = json.loads(run.stdout.strip())
        self.assertEqual(obj["decision"], "ask")

    def test_tunnel_evaluate_full_flow_and_linux_os(self):
        from agy_guard import config_loader, store as st_mod

        # Linux target_os must skip macos.toml
        cfg_lnx, _, srcs_lnx = config_loader.load_policy([self.ws], target_os="Linux")
        self.assertFalse(any("macos.toml" in s for s in srcs_lnx))
        cfg_mac, _, srcs_mac = config_loader.load_policy([self.ws], target_os="Darwin")
        self.assertTrue(any("macos.toml" in s for s in srcs_mac))

        mgr = remote.TunnelManager(lambda: 12345)
        mgr.register_test_token("linux-gpu", "tok-eval-999")
        handler_cls = tunnel_server.make_tunnel_handler(mgr)

        def call(path: str, headers: dict[str, str], body: dict):
            raw_body = json.dumps(body).encode("utf-8")
            hdrs = {
                "Host": "127.0.0.1:17921",
                "Content-Type": "application/json",
                "Content-Length": str(len(raw_body)),
            }
            hdrs.update(headers)
            req_lines = [f"POST {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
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
            head, _, resp_body = conn._w.getvalue().decode("utf-8", "replace").partition("\r\n\r\n")
            return int(head.splitlines()[0].split()[1]), json.loads(resp_body)

        hdr = {"X-Tunnel-Token": "tok-eval-999", "X-Remote-OS": "Linux"}
        lnx_ws = "/home/ubuntu/proj"

        # 1. Missing token -> 403
        st_bad, _ = call("/tunnel/evaluate", {"X-Remote-OS": "Linux"}, {"toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}}})
        self.assertEqual(st_bad, 403)

        # 2. Safe command -> instant auto_approve (never queued)
        st_ok, obj_ok = call("/tunnel/evaluate", hdr, {"toolCall": {"name": "run_command", "args": {"CommandLine": "git status", "Cwd": lnx_ws}}, "workspacePaths": [lnx_ws], "conversationId": "lnx1"})
        self.assertEqual(st_ok, 200)
        self.assertEqual(obj_ok["decision"], "auto_approve")
        self.assertEqual(mgr.list_pending(), [])

        # 3. Hard-deny command -> instant deny (never queued!)
        st_dn, obj_dn = call("/tunnel/evaluate", hdr, {"toolCall": {"name": "run_command", "args": {"CommandLine": "sudo rm -rf /", "Cwd": lnx_ws}}, "workspacePaths": [lnx_ws], "conversationId": "lnx1"})
        self.assertEqual(st_dn, 200)
        self.assertEqual(obj_dn["decision"], "deny")
        self.assertEqual(mgr.list_pending(), [])

        # 4. Grey-zone command -> waits for Mac click -> allow -> auto_approve
        res_holder = {}
        t = threading.Thread(
            target=lambda: res_holder.update({
                "out": call("/tunnel/evaluate", hdr, {"toolCall": {"name": "run_command", "args": {"CommandLine": "pip install torch", "Cwd": lnx_ws}}, "workspacePaths": [lnx_ws], "conversationId": "lnx1"})
            })
        )
        t.start()
        time.sleep(0.15)
        pend = mgr.list_pending()
        self.assertEqual(len(pend), 1)
        self.assertEqual(pend[0]["host"], "linux-gpu")
        self.assertTrue(mgr.resolve(pend[0]["id"], "allow", "ok"))
        t.join(timeout=3)
        self.assertEqual(res_holder["out"][0], 200)
        self.assertEqual(res_holder["out"][1]["decision"], "auto_approve")

        # Audit log recorded with remote_host tag
        recs = st_mod.read_audit_records(self.audit_dir)
        self.assertTrue(any(r.get("remote_host") == "linux-gpu" and r.get("layer") == "remote_approval" for r in recs))

    def test_tunnel_evaluate_uses_unified_classifier_when_ready(self):
        from agy_guard import tunnel_server

        mgr = remote.TunnelManager(lambda: 12345)
        mgr.register_test_token("linux-gpu", "tok-cls")
        body = {
            "toolCall": {"name": "run_command", "args": {"CommandLine": "curl https://pypi.org/simple/requests/", "Cwd": "/home/ubuntu/proj", "BypassSandbox": True}},
            "workspacePaths": ["/home/ubuntu/proj"],
            "conversationId": "lnx-cls",
        }
        with open(os.environ["AGY_GUARD_USER_RULES"], "w", encoding="utf-8") as fh:
            json.dump({"access_profile": "relaxed", "bypass_sandbox_policy": "classify"}, fh)

        with mock.patch("agy_guard.tunnel_server._classifier_ready", return_value=True), \
             mock.patch("agy_guard.engine.llm_classify", return_value=("allow", "safe read-only fetch", {"model": "deepseek-flash"})) as m_cls:
            res = tunnel_server.evaluate(mgr, "linux-gpu", body, "Linux", "/home/ubuntu")
            self.assertEqual(res["decision"], "auto_approve")
            m_cls.assert_called_once()
            self.assertEqual(mgr.list_pending(), [])

    def test_stale_tunnel_reaper_verifies_cmdline_before_killing(self):
        # Unrelated process must NEVER be killed even if PID was recorded
        fake_ps_unrelated = mock.Mock(returncode=0, stdout="/usr/bin/python3 my_app.py\n")
        with mock.patch("subprocess.run", return_value=fake_ps_unrelated), \
             mock.patch("os.kill") as m_kill:
            self.assertFalse(remote._reap_pid_if_tunnel(99999, "cad-3-5090-fgy", 17921))
            m_kill.assert_not_called()

        # Matching ssh -R tunnel PID IS safely terminated
        fake_ps_match = mock.Mock(
            returncode=0,
            stdout="/usr/bin/ssh -N -R 127.0.0.1:17921:127.0.0.1:62432 -- cad-3-5090-fgy\n",
        )
        with mock.patch("subprocess.run", return_value=fake_ps_match), \
             mock.patch("os.kill", side_effect=[None, OSError("gone")]) as m_kill:
            self.assertTrue(remote._reap_pid_if_tunnel(99998, "cad-3-5090-fgy", 17921))
            self.assertEqual(m_kill.call_count, 2)

    def test_ssh_prefs_roundtrip_and_validation(self):
        self.assertEqual(remote.read_ssh_prefs(), {})
        saved = remote.save_ssh_prefs("cad-3-5090-fgy", 17921, "ask")
        self.assertEqual(saved["host"], "cad-3-5090-fgy")
        self.assertEqual(remote.read_ssh_prefs(), {"host": "cad-3-5090-fgy", "remote_port": 17921, "fail_mode": "ask"})
        with self.assertRaises(ValueError):
            remote.save_ssh_prefs("bad;host", 17921, "ask")


if __name__ == "__main__":
    unittest.main()
