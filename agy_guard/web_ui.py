"""Localhost-only Web Console for Agy Guard.

Security posture:
- Binds strictly to 127.0.0.1 and validates the Host header (DNS rebinding).
- The page contains no secret. Reading or changing anything needs a session token that is only
  handed out in exchange for a one-time launch code; the code is printed to whoever started the
  console (the app window or the user's terminal), never served over HTTP.
- The token travels in a custom header, not a cookie: cookies ignore ports, so any other
  dev server on 127.0.0.1 would receive them.
- Strict CSP without 'unsafe-inline'; zero external CDN/npm dependencies.
- SSH reverse tunnels end at tunnel_server.py on a different port, never here.
"""
from __future__ import annotations

import hmac
import http.server
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from typing import Any

from . import __version__
from .cli import _hook_entry, install_hook, run_doctor, uninstall_hook
from .config_loader import (
    AUDIT_DIR_DEFAULT,
    ROOT_DIR,
    console_state_path,
    get_pause_flag_path,
    load_policy,
    load_user_rules,
    read_console_state,
    update_user_rules,
    write_private_file,
)
from .engine import _map_output_decision, decide
from .remote import (
    TunnelManager,
    control_remote,
    deploy_remote,
    list_ssh_hosts,
    read_ssh_prefs,
    save_ssh_prefs,
    uninstall_thin_forwarder,
)
from .store import compute_stats, read_audit_records
from .tunnel_server import BoundedServer, make_tunnel_handler, read_json_body

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
LAUNCH_CODE_TTL = 120.0


class SessionGate:
    """One-time launch codes in, session token out."""

    def __init__(self, token: str | None = None, secret: str | None = None):
        self.token = token or secrets.token_urlsafe(32)
        self.secret = secret or secrets.token_urlsafe(32)
        self._codes: dict[str, float] = {}
        self._lock = threading.Lock()

    def new_code(self) -> str:
        code = secrets.token_urlsafe(24)
        with self._lock:
            now = time.monotonic()
            self._codes = {c: t for c, t in self._codes.items() if t > now}
            self._codes[code] = now + LAUNCH_CODE_TTL
        return code

    def redeem(self, code: str) -> str | None:
        with self._lock:
            expires = self._codes.pop(code, 0.0)
        return self.token if expires > time.monotonic() else None

    @staticmethod
    def _same(a: str, b: str) -> bool:
        return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))

    def check_token(self, given: str) -> bool:
        return bool(given) and self._same(given, self.token)

    def check_secret(self, given: str) -> bool:
        return bool(given) and self._same(given, self.secret)


def _audit_dir() -> str:
    cfg, _, _ = load_policy([])
    return os.environ.get("AGY_GUARD_AUDIT_DIR") or cfg.get("audit", {}).get("dir", AUDIT_DIR_DEFAULT)


def _int(value: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(value), high))
    except ValueError:
        return default


def _check_call(body: dict[str, Any]) -> dict[str, Any]:
    tool = str(body.get("tool") or "run_command")
    ws_raw = str(body.get("workspace") or "").strip()
    ws = [ws_raw] if ws_raw else [ROOT_DIR]
    if tool == "run_command":
        args: dict[str, Any] = {
            "CommandLine": str(body.get("command") or ""),
            "Cwd": ws[0],
            "BypassSandbox": bool(body.get("bypass_sandbox")),
        }
    elif tool == "call_mcp_tool":
        args = {"ServerName": str(body.get("server") or ""), "ToolName": str(body.get("mcp_tool") or ""), "Arguments": {}}
    else:
        args = {"Path": str(body.get("path") or "")}
    payload = {"toolCall": {"name": tool, "args": args}, "workspacePaths": ws, "cwd": ws[0], "conversationId": "web-check"}
    cfg, version, _ = load_policy(ws)
    d, details = decide(payload, cfg, version, store=None, use_classifier=False, allow_tunnel=False)
    return {
        "decision": _map_output_decision(d, cfg.get("approval_mode", "auto_approve")),
        "raw_decision": d.decision,
        "layer": d.layer,
        "category": d.category,
        "reason": d.reason,
        "bypass_sandbox": details.get("bypass_sandbox", False),
        "approval_mode": details.get("approval_mode"),
        "access_profile": cfg.get("access_profile"),
        "mode": cfg.get("mode"),
    }


def _set_paused(paused: bool) -> None:
    cfg, _, _ = load_policy([])
    flag = get_pause_flag_path(cfg)
    if paused:
        write_private_file(flag, "paused\n")
    elif os.path.exists(flag):
        os.remove(flag)


def make_handler(csrf_token: str, allowed_hosts: set[str], shutdown_cb=None, tunnel_mgr: TunnelManager | None = None, gate: SessionGate | None = None):
    mgr = tunnel_mgr or TunnelManager(lambda: 0)
    session = gate or SessionGate(csrf_token)

    class GuardHandler(http.server.BaseHTTPRequestHandler):
        server_version = "AgyGuard"
        sys_version = ""
        timeout = 30

        def log_message(self, format, *args):
            return  # quiet

        # ------------------------------------------------------------ plumbing
        def _send(self, data: bytes, ctype: str, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, obj: Any, status: int = 200) -> None:
            self._send(json.dumps(obj, ensure_ascii=False).encode("utf-8", "replace"), "application/json; charset=utf-8", status)

        def _trusted_origin(self) -> bool:
            """Right Host, and not a request some other web page is making on the user's behalf."""
            if (self.headers.get("Host") or "").lower() not in allowed_hosts:
                return False
            origin = self.headers.get("Origin")
            if origin and origin.lower() not in {f"http://{h}" for h in allowed_hosts}:
                return False
            return (self.headers.get("Sec-Fetch-Site") or "none") in ("none", "same-origin")

        def _guarded(self, fn) -> None:
            try:
                fn()
            except (BrokenPipeError, ConnectionResetError, socket.timeout):
                self.close_connection = True
            except Exception as e:
                try:
                    self._send_json({"ok": False, "error": f"{type(e).__name__}: {str(e)[:300]}"}, 500)
                except OSError:
                    pass

        # ------------------------------------------------------------ GET
        def do_GET(self):
            self._guarded(self._get)

        def _get(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            host_ok = (self.headers.get("Host") or "").lower() in allowed_hosts
            if not host_ok:
                return self._send_json({"error": "invalid host"}, 403)
            if path in STATIC:
                name, ctype = STATIC[path]
                with open(os.path.join(WEB_DIR, name), "rb") as fh:
                    data = fh.read()
                if name == "index.html":
                    data = data.replace(b"__VERSION__", __version__.encode("ascii"))
                return self._send(data, ctype)
            if not path.startswith("/api/"):
                return self._send_json({"error": "not found"}, 404)
            if not self._trusted_origin():
                return self._send_json({"error": "cross-origin request refused"}, 403)
            if not session.check_token(self.headers.get("X-Guard-Token") or ""):
                return self._send_json({"error": "session required"}, 401)
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/doctor":
                rep = run_doctor([])
                rep["root_dir"] = ROOT_DIR
                rep["hook_entry"] = _hook_entry()
                return self._send_json(rep)
            if path == "/api/stats":
                return self._send_json(compute_stats(_audit_dir(), days=_int((qs.get("days") or ["7"])[0], 7, 1, 365)))
            if path == "/api/logs":
                tail = _int((qs.get("tail") or ["50"])[0], 50, 1, 500)
                dec = (qs.get("decision") or [""])[0] or None
                return self._send_json(read_audit_records(_audit_dir(), limit=tail, decision_filter=dec))
            if path == "/api/rules":
                return self._send_json(load_user_rules())
            if path == "/api/ssh/hosts":
                return self._send_json({"hosts": list_ssh_hosts(), "last": read_ssh_prefs()})
            if path == "/api/ssh/status":
                return self._send_json({"tunnels": mgr.status()})
            if path == "/api/ssh/pending":
                return self._send_json({"pending": mgr.list_pending()})
            return self._send_json({"error": "not found"}, 404)

        # ------------------------------------------------------------ POST
        def do_POST(self):
            self._guarded(self._post)

        def _post(self):
            path = urllib.parse.urlsplit(self.path).path
            if not self._trusted_origin():
                return self._send_json({"error": "invalid host or origin"}, 403)
            if path == "/api/launch":
                # A second `agy-guard ui` proves it can read the 0600 state file, and gets a code.
                if not session.check_secret(self.headers.get("X-Guard-Secret") or ""):
                    return self._send_json({"error": "forbidden"}, 403)
                return self._send_json({"code": session.new_code()})
            if path != "/api/session" and not session.check_token(self.headers.get("X-Guard-Token") or ""):
                return self._send_json({"error": "session required"}, 403)
            if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
                return self._send_json({"error": "Content-Type must be application/json"}, 415)
            body, status, msg = read_json_body(self, 200_000)
            if body is None:
                return self._send_json({"error": msg}, status)

            if path == "/api/session":
                token = session.redeem(str(body.get("code") or ""))
                return self._send_json({"token": token}) if token else self._send_json({"error": "launch code expired or already used"}, 403)
            if path == "/api/check":
                return self._send_json(_check_call(body))
            if path == "/api/pause":
                _set_paused(True)
                return self._send_json({"ok": True, "paused": True})
            if path == "/api/resume":
                _set_paused(False)
                return self._send_json({"ok": True, "paused": False})
            if path == "/api/shutdown":
                mgr.stop_all()
                if shutdown_cb is not None:
                    threading.Thread(target=shutdown_cb, daemon=True).start()
                return self._send_json({"ok": True})

            action = {
                "/api/rules": self._rules,
                "/api/install": self._install,
                "/api/uninstall": lambda b: uninstall_hook(workspace=str(b.get("workspace") or "").strip() or None),
                "/api/ssh/resolve": lambda b: {"ok": mgr.resolve(str(b.get("id") or ""), str(b.get("decision") or ""), str(b.get("note") or "")[:300])},
                "/api/ssh/tunnel/stop": lambda b: mgr.stop_tunnel(str(b.get("host") or "")),
                "/api/ssh/tunnel/start": self._tunnel_start,
                "/api/ssh/deploy": lambda b: deploy_remote(str(b.get("host") or ""), mode=str(b.get("mode") or "auto_approve"), remote_port=int(b.get("remote_port") or 17921)),
                "/api/ssh/control": self._ssh_control,
            }.get(path)
            if action is None:
                return self._send_json({"error": "not found"}, 404)
            try:
                return self._send_json(action(body))
            except Exception as e:
                return self._send_json({"ok": False, "error": str(e)[:600]}, 400)

        # ------------------------------------------------------------ actions
        @staticmethod
        def _rules(body: dict[str, Any]) -> dict[str, Any]:
            return {"ok": True, "path": update_user_rules(body)}

        @staticmethod
        def _install(body: dict[str, Any]) -> dict[str, Any]:
            mode = str(body.get("mode") or "auto_approve")
            if mode not in ("auto_approve", "strict-hook"):
                raise ValueError("invalid mode")
            return install_hook(workspace=str(body.get("workspace") or "").strip() or None, mode=mode, dry_run=False)

        @staticmethod
        def _tunnel_start(body: dict[str, Any]) -> dict[str, Any]:
            host = str(body.get("host") or "")
            remote_port = int(body.get("remote_port") or 17921)
            fail_mode = str(body.get("fail_mode") or "ask")
            try:
                save_ssh_prefs(host, remote_port, fail_mode)
            except Exception:
                pass
            return mgr.start_tunnel(
                host,
                remote_port=remote_port,
                auto_deploy=bool(body.get("auto_deploy")),
                mode=str(body.get("mode") or "auto_approve"),
                thin=bool(body.get("thin", True)),
                fail_mode=fail_mode,
            )

        @staticmethod
        def _ssh_control(body: dict[str, Any]) -> dict[str, Any]:
            action, host = str(body.get("action") or ""), str(body.get("host") or "")
            return uninstall_thin_forwarder(host) if action == "uninstall-thin" else control_remote(host, action)

    return GuardHandler


# --------------------------------------------------------------------------- launching
def _is_port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _code_from_running_console(port: int) -> str | None:
    """Ask the console already on `port` for a launch code. None if it is not ours."""
    st = read_console_state()
    if st.get("port") != port or not st.get("secret"):
        return None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/launch", data=b"{}", method="POST",
        headers={"X-Guard-Secret": str(st["secret"]), "Content-Type": "application/json"},
    )
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=2) as resp:
            code = json.loads(resp.read(10_000).decode("utf-8")).get("code")
            return code if isinstance(code, str) else None
    except (OSError, ValueError, AttributeError):
        return None


def _announce(url: str, open_browser: bool, print_ready: bool, note: str) -> None:
    if print_ready:
        print(f"READY_URL={url}", flush=True)
    else:
        print(note)
        print(f"  {url}")
        print("  链接只能用一次，2 分钟内有效；再次打开请重新运行 agy-guard ui --open")
    if open_browser:
        webbrowser.open(url)


def serve_ui(port: int = 17891, open_browser: bool = False, print_ready: bool = False) -> None:
    if port > 0 and _is_port_open(port):
        code = _code_from_running_console(port)
        if code:
            _announce(f"http://127.0.0.1:{port}/#launch={code}", open_browser, print_ready, "Agy Guard 控制台已在运行：")
            return
        # Someone else owns the port. Never point the user's browser at it.
        print(f"端口 {port} 被其他程序占用，改用随机端口。", file=sys.stderr)
        port = 0

    gate = SessionGate()
    holder: list[http.server.HTTPServer] = []
    allowed_hosts: set[str] = set()
    tunnel_port = [0]
    mgr = TunnelManager(lambda: tunnel_port[0])
    server = BoundedServer(
        ("127.0.0.1", port),
        make_handler(gate.token, allowed_hosts, shutdown_cb=lambda: holder and holder[0].shutdown(), tunnel_mgr=mgr, gate=gate),
    )
    tunnel = BoundedServer(("127.0.0.1", 0), make_tunnel_handler(mgr))
    holder.append(server)
    actual = server.server_address[1]
    tunnel_port[0] = tunnel.server_address[1]
    allowed_hosts.update({f"127.0.0.1:{actual}", f"localhost:{actual}"})
    threading.Thread(target=tunnel.serve_forever, daemon=True).start()

    # Lets a second launch attach, and tells the policy engine which ports the agent must not touch.
    previous = [p for p in (read_console_state().get("ports") or []) if isinstance(p, int) and _is_port_open(p)]
    write_private_file(console_state_path(), json.dumps({
        "port": actual, "secret": gate.secret, "pid": os.getpid(), "ports": [actual, tunnel_port[0], *previous][:12],
    }) + "\n")

    def _stop(*_):
        raise KeyboardInterrupt

    # Without this, SIGTERM (what the app sends on quit) would leave orphaned ssh processes behind.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)

    _announce(f"http://127.0.0.1:{actual}/#launch={gate.new_code()}", open_browser, print_ready, "Agy Guard 控制台已启动（Ctrl+C 停止）：")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在关闭 Agy Guard 控制台。")
    finally:
        mgr.stop_all()
        tunnel.shutdown()
        tunnel.server_close()
        server.server_close()
        if read_console_state().get("pid") == os.getpid():
            try:
                os.unlink(console_state_path())
            except OSError:
                pass
