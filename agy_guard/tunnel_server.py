"""Listener at the Mac end of the SSH reverse tunnel.

Everything a remote host can reach lives in this file. It is deliberately a different port from the
web console: a tunnel that ended at the console would let anyone on the remote machine read its
page, change the rules and approve their own requests.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any

from .config_loader import AUDIT_DIR_DEFAULT, STATE_DIR_DEFAULT, load_policy
from .engine import _classifier_ready, _map_output_decision, decide
from .paths import REMOTE_HOME_RE, remote_target
from .policy import Decision
from .remote import TunnelManager
from .store import Store

MAX_BODY = 400_000
MAX_CONNECTIONS = 48
KNOWN_DECISIONS = {"allow", "auto_approve", "ask", "force_ask", "deny"}


class BoundedServer(http.server.ThreadingHTTPServer):
    """Thread-per-request server that refuses work beyond a fixed number of open connections."""

    daemon_threads = True

    def __init__(self, *a, **kw):
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*a, **kw)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        return  # a dropped connection is not worth a traceback on the user's terminal


def read_json_body(handler, limit: int) -> tuple[dict[str, Any] | None, int, str]:
    """Returns (body, 0, "") or (None, status, message)."""
    raw_len = handler.headers.get("Content-Length") or "0"
    if not re.fullmatch(r"\d{1,9}", raw_len.strip()):
        return None, 400, "invalid Content-Length"
    length = int(raw_len)
    if length > limit:
        return None, 413, "payload too large"
    raw = handler.rfile.read(length) if length else b"{}"
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, 400, "invalid JSON"
    if not isinstance(body, dict):
        return None, 400, "JSON object expected"
    return body, 0, ""


def open_store(cfg: dict[str, Any], version: str) -> Store:
    audit_dir = os.environ.get("AGY_GUARD_AUDIT_DIR") or cfg.get("audit", {}).get("dir", AUDIT_DIR_DEFAULT)
    state_dir = os.environ.get("AGY_GUARD_STATE_DIR") or cfg.get("cache", {}).get("dir", STATE_DIR_DEFAULT)
    return Store(state_dir, audit_dir, float(cfg.get("cache", {}).get("ttl_hours", 24)), version)


def guess_remote_home(header: str, ws_roots: list[str]) -> str:
    """The forwarder reports $HOME; otherwise infer it so "~/.ssh" rules still land on the right place."""
    if header and REMOTE_HOME_RE.match(header) and "/../" not in header + "/":
        return header
    for ws in ws_roots:
        m = re.match(r"^(/(?:home|Users)/[^/]+|/root)(?:/|$)", ws)
        if m:
            return m.group(1)
    return "/home/user"


def _audit_name(host: str, conv: Any) -> str:
    # Prefix with the host: a remote machine must not be able to append to a local conversation's log.
    return f"ssh-{host}-{conv or 'no-conversation'}"


def evaluate(mgr: TunnelManager, host: str, body: dict[str, Any], remote_os: str, remote_home: str) -> dict[str, Any]:
    t0 = time.time()
    ws_roots = [w for w in (body.get("workspacePaths") or []) if isinstance(w, str)] if isinstance(body.get("workspacePaths"), list) else []
    tool_call = body.get("toolCall") if isinstance(body.get("toolCall"), dict) else {}
    tool = str(tool_call.get("name") or "")
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    body = {**body, "toolCall": {"name": tool, "args": args}, "workspacePaths": ws_roots, "conversationId": str(body.get("conversationId") or "")}
    conv = body["conversationId"]
    details: dict[str, Any] = {}
    store = None
    mode = "auto_approve"
    try:
        # No workspace overlay: the remote paths mean nothing on this Mac's disk.
        cfg, version, _ = load_policy([], target_os=remote_os)
        mode = cfg.get("approval_mode", "auto_approve")
        store = open_store(cfg, version)
        use_cls = _classifier_ready(cfg)
        with remote_target(guess_remote_home(remote_home, ws_roots)):
            d, details = decide(body, cfg, version, store=store, use_classifier=use_cls, allow_tunnel=False)
        if d.decision in ("ask", "force_ask"):
            res = mgr.create_and_wait(
                host,
                {
                    "tool": tool,
                    "args": args,
                    "cwd": details.get("cwd") or body.get("cwd") or "",
                    "workspace": ws_roots,
                    "reason": d.reason,
                    "layer": d.layer,
                    "category": d.category,
                    "also": details.get("also", ""),
                    "bypass_sandbox": details.get("bypass_sandbox", False),
                    "conversation_id": conv,
                },
                # Leave headroom for classifier latency before remote curl --max-time 52
                timeout_s=35.0 if use_cls else 45.0,
            )
            if res.get("decision") == "allow":
                d = Decision("allow", "remote_approval", f"approved on Mac: {d.reason}", d.category, d.intent)
            elif res.get("decision") == "deny":
                d = Decision("deny", "remote_approval", f"denied on Mac: {res.get('reason') or d.reason}", "remote-deny", d.intent)
    except Exception as e:  # fail closed: a broken evaluation must not look like an offline Mac
        d = Decision("deny", "engine", f"policy engine error: {type(e).__name__}", "engine-error", "engine-error")

    mapped = _map_output_decision(d, mode)
    if store is not None:
        try:
            store.audit(_audit_name(host, conv), {
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "conversation_id": _audit_name(host, conv),
                "remote_host": host,
                "remote_os": remote_os,
                "tool": tool,
                "args": args,
                "workspace": ws_roots[:20],
                "cwd": str(details.get("cwd") or body.get("cwd") or "")[:500],
                "layer": d.layer,
                "category": d.category,
                "decision": mapped,
                "reason": d.reason,
                "bypass_sandbox": details.get("bypass_sandbox", False),
                "latency_ms": int((time.time() - t0) * 1000),
            })
        except OSError:
            pass
    out: dict[str, Any] = {"decision": mapped}
    if mapped not in ("allow", "auto_approve"):
        out["reason"] = f"[agy-guard/{d.layer}] {d.reason}"
    return out


def record_event(host: str, body: dict[str, Any]) -> None:
    """Audit entry reported by a remote engine: copy known fields only, stamp host and time here."""
    decision = str(body.get("decision") or "")
    if decision not in KNOWN_DECISIONS:
        return
    cfg, version, _ = load_policy([])
    latency = body.get("latency_ms")
    open_store(cfg, version).audit(_audit_name(host, body.get("conversation_id")), {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "conversation_id": _audit_name(host, body.get("conversation_id")),
        "remote_host": host,
        "tool": str(body.get("tool") or "")[:120],
        "args": body.get("args") if isinstance(body.get("args"), dict) else {},
        "layer": str(body.get("layer") or "")[:60],
        "category": str(body.get("category") or "")[:60],
        "decision": decision,
        "reason": str(body.get("reason") or "")[:500],
        "bypass_sandbox": bool(body.get("bypass_sandbox")),
        "latency_ms": latency if isinstance(latency, (int, float)) else None,
        "reported_by_remote": True,
    })


def make_tunnel_handler(mgr: TunnelManager):
    class TunnelHandler(http.server.BaseHTTPRequestHandler):
        server_version = "AgyGuard"
        sys_version = ""
        timeout = 20  # seconds to send a request; waiting for a click happens after it was read

        def log_message(self, format, *args):
            return

        def _reply(self, obj: Any, status: int = 200, proof: str = "") -> None:
            data = json.dumps(obj, ensure_ascii=True).encode("ascii")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if proof:
                self.send_header("X-Guard-Proof", proof)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._reply({"error": "not found"}, 404)

        def do_POST(self):
            if self.path not in ("/tunnel/evaluate", "/tunnel/request_approval", "/tunnel/event"):
                return self._reply({"error": "not found"}, 404)
            host = mgr.verify_token(self.headers.get("X-Tunnel-Token") or "")
            if not host:
                return self._reply({"error": "invalid tunnel token"}, 403)
            body, status, msg = read_json_body(self, MAX_BODY)
            if body is None:
                return self._reply({"error": msg}, status)
            proof = mgr.proof_for(host)
            if self.path == "/tunnel/evaluate":
                remote_os = re.sub(r"[^A-Za-z0-9_-]", "", self.headers.get("X-Remote-OS") or "")[:20] or "Linux"
                return self._reply(evaluate(mgr, host, body, remote_os, (self.headers.get("X-Remote-Home") or "").strip()), proof=proof)
            if self.path == "/tunnel/event":
                try:
                    record_event(host, body)
                except (OSError, ValueError):
                    pass
                return self._reply({"ok": True}, proof=proof)
            try:
                timeout_s = min(max(float(body.get("timeout_s", 45)), 1.0), 45.0)
            except (TypeError, ValueError):
                timeout_s = 45.0
            return self._reply(mgr.create_and_wait(host, body, timeout_s=timeout_s), proof=proof)

    return TunnelHandler
