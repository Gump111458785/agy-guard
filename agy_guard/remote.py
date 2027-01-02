"""SSH remote deployment, reverse tunnel manager (隧道反串), and remote approval bridge.

Security guarantees:
- Reverse tunnel binds strictly to 127.0.0.1 on BOTH local Mac and remote host.
- The tunnel ends at a listener that only knows /tunnel/*; the console itself is not reachable.
- Per-tunnel 192-bit CSPRNG token verified with hmac.compare_digest on every request.
- Replies carry a second secret, so whoever grabs the remote port after a disconnect cannot
  hand out approvals.
- Strict SSH host validation + argv-only subprocess calls (never shell=True).
- Never bypasses remote Layer 1 hard-deny rules; only grey-zone/ask calls consult the Mac.
- Safe fallback on disconnect or timeout (never blindly allows).
"""
from __future__ import annotations

import hmac
import io
import json
import os
import re
import secrets
import shlex
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from .config_loader import ROOT_DIR, USER_CONFIG_DIR

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]{0,127}$")
TUNNEL_CONFIG_DEFAULT = os.path.join(USER_CONFIG_DIR, "state", "tunnel.json")
LOCAL_TUNNELS_STATE = os.path.join(USER_CONFIG_DIR, "state", "ssh_tunnels.json")


def _active_tunnels_path() -> str:
    st = os.environ.get("AGY_GUARD_STATE_DIR") or os.path.dirname(LOCAL_TUNNELS_STATE)
    return os.path.join(os.path.expanduser(st), "active_tunnels.json")


def _ssh_prefs_path() -> str:
    st = os.environ.get("AGY_GUARD_STATE_DIR") or os.path.dirname(LOCAL_TUNNELS_STATE)
    return os.path.join(os.path.expanduser(st), "ssh_prefs.json")


def read_ssh_prefs() -> dict[str, Any]:
    path = _ssh_prefs_path()
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def save_ssh_prefs(host: str, remote_port: int = 17921, fail_mode: str = "ask") -> dict[str, Any]:
    safe_host = validate_ssh_host(host)
    rport = validate_port(remote_port)
    fm = fail_mode if fail_mode in ("ask", "deny") else "ask"
    data = {"host": safe_host, "remote_port": rport, "fail_mode": fm}
    path = _ssh_prefs_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    return data


def _read_active_tunnels() -> dict[str, dict[str, Any]]:
    path = _active_tunnels_path()
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _write_active_tunnels(data: dict[str, dict[str, Any]]) -> None:
    path = _active_tunnels_path()
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = f"{path}.tmp.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    except OSError:
        pass


def _is_matching_ssh_tunnel_pid(pid: int, host: str, remote_port: int) -> bool:
    """Only reap a recorded PID if its live command line is unambiguously our ssh -R tunnel."""
    if pid <= 1:
        return False
    try:
        res = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, timeout=3)
        cmdline = (res.stdout or "").strip()
        if res.returncode != 0 or not cmdline:
            return False
        marker = f"127.0.0.1:{int(remote_port)}:"
        return ("ssh" in cmdline.split()[0]) and (marker in cmdline) and (host in cmdline)
    except Exception:
        return False


def _reap_pid_if_tunnel(pid: int, host: str, remote_port: int) -> bool:
    import signal as _sig
    if not _is_matching_ssh_tunnel_pid(pid, host, remote_port):
        return False
    try:
        os.kill(pid, _sig.SIGTERM)
        for _ in range(15):
            time.sleep(0.1)
            try:
                os.kill(pid, 0)
            except OSError:
                return True
        os.kill(pid, _sig.SIGKILL)
        return True
    except OSError:
        return False
REMOTE_RUNTIME_DIR = "~/.gemini/config/agy-guard/runtime"
REMOTE_STATE_DIR = "~/.gemini/config/agy-guard/state"
REMOTE_TUNNEL_JSON = "~/.gemini/config/agy-guard/state/tunnel.json"
REMOTE_FORWARDER_SH = "~/.gemini/config/agy-guard-forward.sh"
REMOTE_FORWARDER_ENV = "~/.gemini/config/agy-guard-tunnel.env"
REMOTE_HOOKS_JSON = "~/.gemini/config/hooks.json"


MAX_PENDING_PER_HOST = 8


def generate_thin_forwarder_script(fail_mode: str = "ask") -> str:
    """Zero-Python POSIX sh forwarder that sends PreToolUse stdin over SSH reverse tunnel to Mac.

    Reads port/token from ~/.gemini/config/agy-guard-tunnel.env (0600) so the secret never
    appears in hooks.json or process argv (`ps`). Fails safely (exit 0 + valid JSON).
    """
    return _FORWARDER_TEMPLATE.replace("__DEFAULT_FAIL__", "deny" if fail_mode == "deny" else "ask")


_FORWARDER_TEMPLATE = r"""#!/bin/sh
# Agy Guard Thin Forwarder (极简反传模式 — zero engine on remote)
ENV_FILE="$HOME/.gemini/config/agy-guard-tunnel.env"
FAIL_MODE="__DEFAULT_FAIL__"

fallback() {
  printf '{"decision":"%s","reason":"[agy-guard/tunnel-offline] %s"}\n' "$FAIL_MODE" "$1"
  exit 0
}

[ -f "$ENV_FILE" ] || fallback "Mac tunnel not active"

# Read key=value safely without executing arbitrary shell code
PORT=""; TOKEN=""; PROOF=""
while IFS='=' read -r key value; do
  case "$key" in
    PORT) PORT=$value ;;
    TOKEN) TOKEN=$value ;;
    PROOF) PROOF=$value ;;
    FAIL_MODE) case "$value" in deny|ask) FAIL_MODE=$value ;; esac ;;
  esac
done < "$ENV_FILE"

case "$PORT" in ''|*[!0-9]*) fallback "incomplete tunnel config" ;; esac
[ -n "$TOKEN" ] && [ -n "$PROOF" ] || fallback "incomplete tunnel config"
command -v curl >/dev/null 2>&1 || fallback "curl not found on remote"

umask 077
WORK=$(mktemp -d "${TMPDIR:-/tmp}/agy-guard.XXXXXX") || fallback "cannot create temp dir"
trap 'rm -rf "$WORK"' EXIT
OS_NAME=$(uname -s 2>/dev/null || printf 'Linux')
case "$HOME" in *[!A-Za-z0-9._@+/-]*) R_HOME="" ;; *) R_HOME=$HOME ;; esac
printf 'header = "X-Tunnel-Token: %s"\nheader = "X-Remote-OS: %s"\nheader = "X-Remote-Home: %s"\nheader = "Content-Type: application/json"\n' \
  "$TOKEN" "$OS_NAME" "$R_HOME" > "$WORK/cfg"

# -q ignores ~/.curlrc and --noproxy keeps the token and the command off any http_proxy.
# stdin is streamed (no ARG_MAX limit) and the token never appears in process argv.
RESP=$(curl -q -sS --noproxy 127.0.0.1 --max-time 52 -K "$WORK/cfg" -D "$WORK/head" --data-binary @- \
  "http://127.0.0.1:${PORT}/tunnel/evaluate" 2>/dev/null) || fallback "Mac Agy Guard unreachable"

# Only the real Mac knows PROOF. Another user on this host could be listening on the port instead.
GENUINE=""
CR=$(printf '\r')
while IFS= read -r line; do
  [ "${line%"$CR"}" = "X-Guard-Proof: $PROOF" ] && GENUINE=1
done < "$WORK/head"
[ -n "$GENUINE" ] || fallback "reply did not come from your Mac"

case "$RESP" in
  '{"decision": "'*'}') printf '%s\n' "$RESP" ;;
  *) fallback "invalid response from Mac" ;;
esac
exit 0
"""


def install_thin_forwarder(host: str, remote_port: int, token: str, fail_mode: str = "ask", proof: str = "") -> dict[str, Any]:
    """Install ONLY the tiny curl forwarder script + hooks.json entry (no Python engine copied)."""
    safe_host = validate_ssh_host(host)
    rport = validate_port(remote_port)
    fm = fail_mode if fail_mode in ("ask", "deny") else "ask"
    script_text = generate_thin_forwarder_script(fm)

    bundle = {
        "script": script_text,
        "port": rport,
        "token": token,
        "proof": proof,
        "fail_mode": fm,
    }
    remote_py = r"""
import json, os, shutil, sys
from datetime import datetime

data = json.load(sys.stdin)
cfg_dir = os.path.expanduser("~/.gemini/config")
os.makedirs(cfg_dir, mode=0o700, exist_ok=True)

def put(path, text, mode):
    tmp = path + ".tmp." + str(os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)

fwd = os.path.join(cfg_dir, "agy-guard-forward.sh")
put(fwd, data["script"], 0o700)
put(os.path.join(cfg_dir, "agy-guard-tunnel.env"),
    f"PORT={int(data['port'])}\nTOKEN={data['token']}\nPROOF={data['proof']}\nFAIL_MODE={data['fail_mode']}\n", 0o600)

hooks_path = os.path.join(cfg_dir, "hooks.json")
existing = {}
if os.path.exists(hooks_path):
    with open(hooks_path, "r", encoding="utf-8") as fh:
        existing = json.load(fh)
    if not isinstance(existing, dict):
        raise SystemExit("hooks.json root must be a JSON object")
    bak = hooks_path + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    shutil.copy2(hooks_path, bak)

existing["agy-guard"] = {
    "enabled": True,
    "PreToolUse": [{
        "matcher": "*",
        "hooks": [{
            "type": "command",
            "command": f'"{fwd}"',
            "timeout": 60
        }]
    }]
}
tmp = hooks_path + ".tmp." + str(os.getpid())
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(existing, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
os.replace(tmp, hooks_path)

print(json.dumps({"ok": True, "mode": "thin", "forwarder": fwd, "hooks": hooks_path}))
"""
    res = _run_ssh_cmd(
        safe_host,
        f"python3 -c {shlex.quote(remote_py)}",
        stdin_bytes=json.dumps(bundle).encode("utf-8"),
        timeout=25,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip() or res.stdout.decode("utf-8", "replace").strip()
        raise RuntimeError(f"安装极简反传脚本失败 ({res.returncode}): {err[:400]}")
    out = res.stdout.decode("utf-8", "replace").strip().splitlines()[-1]
    info = json.loads(out)
    info["host"] = safe_host
    info["remote_port"] = rport
    return info


def remove_thin_forwarder_token(host: str) -> None:
    safe_host = validate_ssh_host(host)
    _run_ssh_cmd(safe_host, "rm -f ~/.gemini/config/agy-guard-tunnel.env ~/.gemini/config/agy-guard/state/tunnel.json", timeout=10)


def uninstall_thin_forwarder(host: str) -> dict[str, Any]:
    safe_host = validate_ssh_host(host)
    remote_py = r"""
import json, os, shutil
from datetime import datetime

cfg_dir = os.path.expanduser("~/.gemini/config")
for fn in ("agy-guard-forward.sh", "agy-guard-tunnel.env"):
    p = os.path.join(cfg_dir, fn)
    if os.path.exists(p):
        os.remove(p)

hooks_path = os.path.join(cfg_dir, "hooks.json")
removed = False
if os.path.exists(hooks_path):
    with open(hooks_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if "agy-guard" in data:
        bak = hooks_path + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")
        shutil.copy2(hooks_path, bak)
        del data["agy-guard"]
        tmp = hooks_path + ".tmp." + str(os.getpid())
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, hooks_path)
        removed = True

print(json.dumps({"ok": True, "removed": removed}))
"""
    res = _run_ssh_cmd(safe_host, f"python3 -c {shlex.quote(remote_py)}", timeout=20)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"卸载远端转发失败: {err[:300]}")
    out = res.stdout.decode("utf-8", "replace").strip().splitlines()[-1]
    info = json.loads(out)
    info["host"] = safe_host
    return info


def validate_ssh_host(host: str) -> str:
    h = (host or "").strip()
    if not h or h.startswith("-") or not HOST_RE.fullmatch(h):
        raise ValueError(f"非法的 SSH 主机名: {host!r}")
    return h


def validate_port(port: int | str) -> int:
    p = int(port)
    if p < 1024 or p > 65535:
        raise ValueError("端口必须在 1024–65535 之间")
    return p


def list_ssh_hosts(config_path: str | None = None) -> list[str]:
    path = config_path or os.path.expanduser("~/.ssh/config")
    if not os.path.isfile(path):
        return []
    hosts: list[str] = []
    seen: set[str] = set()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split(None, 1)
                if len(parts) != 2 or parts[0].lower() != "host":
                    continue
                for tok in parts[1].split():
                    if any(ch in tok for ch in ("*", "?", "!")):
                        continue
                    if HOST_RE.fullmatch(tok) and tok not in seen:
                        seen.add(tok)
                        hosts.append(tok)
    except OSError:
        return []
    return hosts


def build_runtime_tarball(base_dir: str | None = None) -> bytes:
    """Pack agy_guard/, policy/, hook.sh, agy-guard into an in-memory tar.gz."""
    root = base_dir or ROOT_DIR
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for folder in ("agy_guard", "policy"):
            full = os.path.join(root, folder)
            if not os.path.isdir(full):
                continue
            for dirpath, dirnames, filenames in os.walk(full):
                dirnames[:] = [d for d in dirnames if d != "__pycache__" and not d.startswith(".")]
                for fn in filenames:
                    if fn.endswith((".pyc", ".pyo")) or fn == ".DS_Store":
                        continue
                    fp = os.path.join(dirpath, fn)
                    arcname = os.path.relpath(fp, root)
                    tf.add(fp, arcname=arcname)
        for fname in ("hook.sh", "agy-guard"):
            fp = os.path.join(root, fname)
            if os.path.isfile(fp):
                info = tf.gettarinfo(fp, arcname=fname)
                info.mode = 0o755
                with open(fp, "rb") as fh:
                    tf.addfile(info, fh)
    return buf.getvalue()


def _ssh_base_args(connect_timeout: int = 10) -> list[str]:
    return [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        # Whatever ~/.ssh/config says, the remote side gets no agent, display or local command.
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "PermitLocalCommand=no",
    ]


def _run_ssh_cmd(host: str, remote_script: str, stdin_bytes: bytes | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    safe_host = validate_ssh_host(host)
    cmd = _ssh_base_args() + ["-T", "-o", "ClearAllForwardings=yes", "--", safe_host, remote_script]
    return subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout)


def deploy_remote(
    host: str,
    mode: str = "auto_approve",
    remote_port: int = 17921,
    tunnel_token: str | None = None,
    enable_tunnel: bool = False,
    tunnel_proof: str = "",
) -> dict[str, Any]:
    """Stream Agy Guard runtime to a remote SSH host and safely merge hooks.json."""
    safe_host = validate_ssh_host(host)
    rport = validate_port(remote_port)
    if mode not in ("auto_approve", "strict-hook"):
        raise ValueError("invalid approval mode")

    tar_bytes = build_runtime_tarball()
    remote_py = f"""
import json, os, shutil, sys, tarfile, io
from datetime import datetime

home = os.path.expanduser("~")
rt = os.path.join(home, ".gemini", "config", "agy-guard", "runtime")
st = os.path.join(home, ".gemini", "config", "agy-guard", "state")
rules_path = os.path.join(home, ".gemini", "config", "agy-guard", "rules.json")
hooks_path = os.path.join(home, ".gemini", "config", "hooks.json")

os.makedirs(rt, mode=0o700, exist_ok=True)
os.makedirs(st, mode=0o700, exist_ok=True)

data = sys.stdin.buffer.read()
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
    tf.extractall(rt)

for fn in ("hook.sh", "agy-guard"):
    p = os.path.join(rt, fn)
    if os.path.exists(p):
        os.chmod(p, 0o755)

existing = {{}}
if os.path.exists(hooks_path):
    with open(hooks_path, "r", encoding="utf-8") as fh:
        existing = json.load(fh)
    bak = hooks_path + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    shutil.copy2(hooks_path, bak)

existing["agy-guard"] = {{
    "enabled": True,
    "PreToolUse": [{{
        "matcher": "*",
        "hooks": [{{
            "type": "command",
            "command": '"' + os.path.join(rt, "hook.sh") + '"',
            "timeout": 60
        }}]
    }}]
}}
tmp = hooks_path + ".tmp." + str(os.getpid())
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(existing, fh, indent=2, ensure_ascii=False)
    fh.write("\\n")
os.replace(tmp, hooks_path)

rules = {{}}
if os.path.exists(rules_path):
    try:
        with open(rules_path, "r", encoding="utf-8") as fh:
            rules = json.load(fh)
    except Exception:
        rules = {{}}
rules["approval_mode"] = {json.dumps(mode)}
with open(rules_path, "w", encoding="utf-8") as fh:
    json.dump(rules, fh, indent=2, ensure_ascii=False)
    fh.write("\\n")
os.chmod(rules_path, 0o600)

if {json.dumps(bool(enable_tunnel and tunnel_token))}:
    tcfg = {{
        "enabled": True,
        "port": {rport},
        "token": {json.dumps(tunnel_token or "")},
        "proof": {json.dumps(tunnel_proof)},
        "host_label": {json.dumps(safe_host)},
        "timeout_s": 45
    }}
    tp = os.path.join(st, "tunnel.json")
    with os.fdopen(os.open(tp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
        json.dump(tcfg, fh, indent=2)
    os.chmod(tp, 0o600)

print(json.dumps({{"ok": True, "runtime": rt, "hooks": hooks_path, "tunnel_enabled": {json.dumps(bool(enable_tunnel and tunnel_token))}}}))
"""
    cmd = f"python3 -c {shlex.quote(remote_py)}"
    res = _run_ssh_cmd(safe_host, cmd, stdin_bytes=tar_bytes, timeout=45)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip() or res.stdout.decode("utf-8", "replace").strip()
        raise RuntimeError(f"SSH 部署失败 ({res.returncode}): {err[:400]}")
    out = res.stdout.decode("utf-8", "replace").strip().splitlines()[-1]
    info = json.loads(out)
    info["host"] = safe_host
    info["remote_port"] = rport
    return info


def write_remote_tunnel_config(host: str, remote_port: int, token: str, enabled: bool = True, proof: str = "") -> None:
    safe_host = validate_ssh_host(host)
    rport = validate_port(remote_port)
    if enabled:
        py = (
            "import json, os; "
            "st=os.path.expanduser('~/.gemini/config/agy-guard/state'); "
            "os.makedirs(st, mode=0o700, exist_ok=True); "
            "p=os.path.join(st, 'tunnel.json'); "
            "cfg=json.load(__import__('sys').stdin); "
            "fh=os.fdopen(os.open(p, os.O_WRONLY|os.O_CREAT|os.O_TRUNC, 0o600), 'w'); json.dump(cfg, fh, indent=2); fh.close(); "
            "os.chmod(p, 0o600)"
        )
    else:
        py = (
            "import os; "
            "p=os.path.expanduser('~/.gemini/config/agy-guard/state/tunnel.json'); "
            "os.path.exists(p) and os.remove(p)"
        )
    # The secrets travel on stdin: anything in the command line is visible to `ps` on the remote host.
    cfg = {"enabled": True, "port": rport, "token": token, "proof": proof, "host_label": safe_host, "timeout_s": 45}
    res = _run_ssh_cmd(safe_host, f"python3 -c {shlex.quote(py)}", stdin_bytes=json.dumps(cfg).encode("utf-8"), timeout=15)
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"更新远端隧道配置失败: {err[:300]}")


def control_remote(host: str, action: str) -> dict[str, Any]:
    safe_host = validate_ssh_host(host)
    if action not in ("status", "pause", "resume", "uninstall"):
        raise ValueError(f"未知远端操作: {action}")
    if action == "status":
        script = "~/.gemini/config/agy-guard/runtime/agy-guard doctor --json"
    elif action == "pause":
        script = "~/.gemini/config/agy-guard/runtime/agy-guard pause"
    elif action == "resume":
        script = "~/.gemini/config/agy-guard/runtime/agy-guard resume"
    else:
        script = "~/.gemini/config/agy-guard/runtime/agy-guard uninstall"

    res = _run_ssh_cmd(safe_host, script, timeout=20)
    stdout = res.stdout.decode("utf-8", "replace").strip()
    stderr = res.stderr.decode("utf-8", "replace").strip()
    if res.returncode != 0:
        raise RuntimeError(f"远端操作 '{action}' 失败: {(stderr or stdout)[:400]}")
    if action == "status":
        try:
            return {"ok": True, "action": action, "host": safe_host, "doctor": json.loads(stdout)}
        except json.JSONDecodeError:
            pass
    return {"ok": True, "action": action, "host": safe_host, "output": stdout}


# --------------------------------------------------------------------------- remote hook client (runs on SSH server)
def load_local_tunnel_config(path: str | None = None) -> dict[str, Any] | None:
    tp = path or os.environ.get("AGY_GUARD_TUNNEL_CONFIG", TUNNEL_CONFIG_DEFAULT)
    if not os.path.isfile(tp):
        return None
    try:
        with open(tp, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict) or not obj.get("enabled"):
            return None
        if not obj.get("port") or not obj.get("token"):
            return None
        return obj
    except Exception:
        return None


def _tunnel_post(tcfg: dict[str, Any], path: str, body: dict[str, Any], timeout: float) -> dict[str, Any] | None:
    port = int(tcfg["port"])
    token = str(tcfg["token"])
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "X-Tunnel-Token": token,
        },
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            proof = str(tcfg.get("proof") or "")
            if not proof or not hmac.compare_digest(resp.headers.get("X-Guard-Proof") or "", proof):
                return None  # something else is listening on the port
            obj = json.loads(resp.read(1_000_000).decode("utf-8", "replace"))
            return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def send_tunnel_audit_event(tcfg: dict[str, Any], record: dict[str, Any]) -> None:
    rec = dict(record)
    rec["remote_host"] = tcfg.get("host_label") or "ssh-remote"
    _tunnel_post(tcfg, "/tunnel/event", rec, timeout=0.5)


def request_tunnel_approval(
    tcfg: dict[str, Any],
    *,
    tool: str,
    args: dict[str, Any],
    cwd: str | None,
    workspace: list[str],
    reason: str,
    layer: str,
    bypass_sandbox: bool,
    conversation_id: str,
) -> dict[str, Any] | None:
    """Blocks until Mac user clicks Approve/Deny over the SSH reverse tunnel, or times out."""
    timeout = min(float(tcfg.get("timeout_s", 45)), 45.0)
    payload = {
        "host": tcfg.get("host_label") or "ssh-remote",
        "tool": tool,
        "args": args,
        "cwd": cwd,
        "workspace": workspace,
        "reason": reason,
        "layer": layer,
        "bypass_sandbox": bypass_sandbox,
        "conversation_id": conversation_id,
        "timeout_s": timeout,
    }
    return _tunnel_post(tcfg, "/tunnel/request_approval", payload, timeout=timeout + 3.0)


# --------------------------------------------------------------------------- Mac-side tunnel & approval manager
class PendingApproval:
    def __init__(self, req_id: str, info: dict[str, Any], timeout_s: float):
        self.id = req_id
        self.info = info
        self.event = threading.Event()
        self.decision: str | None = None
        self.note: str = ""
        self.created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.expires_at = time.time() + timeout_s


class TunnelManager:
    """Manages active SSH reverse tunnels and live remote approval requests on the Mac."""

    def __init__(self, local_port_getter, reap_on_init: bool = True):
        self._local_port_getter = local_port_getter
        self._lock = threading.Lock()
        self._tunnels: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, PendingApproval] = {}
        self._on_pending_cb = None
        if reap_on_init:
            self.reap_stale_tunnels()

    def reap_stale_tunnels(self, only_host: str | None = None, only_port: int | None = None) -> int:
        saved = _read_active_tunnels()
        if not saved:
            return 0
        reaped = 0
        keep: dict[str, dict[str, Any]] = {}
        for h, info in saved.items():
            if not isinstance(info, dict):
                continue
            pid = int(info.get("pid") or 0)
            rport = int(info.get("remote_port") or 0)
            with self._lock:
                cur = self._tunnels.get(h)
                if cur and cur.get("proc") and cur["proc"].pid == pid:
                    keep[h] = info
                    continue
            if (only_host is None or h == only_host) or (only_port is not None and rport == only_port):
                if _reap_pid_if_tunnel(pid, h, rport):
                    reaped += 1
                continue
            keep[h] = info
        _write_active_tunnels(keep)
        return reaped

    def _record_active_tunnel(self, host: str, pid: int, remote_port: int) -> None:
        saved = _read_active_tunnels()
        saved[host] = {"pid": pid, "remote_port": remote_port, "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        _write_active_tunnels(saved)

    def _forget_active_tunnel(self, host: str) -> None:
        saved = _read_active_tunnels()
        if host in saved:
            saved.pop(host, None)
            _write_active_tunnels(saved)

    def set_pending_callback(self, cb) -> None:
        self._on_pending_cb = cb

    def verify_token(self, token: str) -> str | None:
        if not token:
            return None
        given = token.encode("utf-8", "replace")
        match = None
        with self._lock:
            for host, rec in self._tunnels.items():
                expected = (rec.get("token") or "").encode("utf-8")
                proc = rec.get("proc")
                if expected and hmac.compare_digest(given, expected) and (proc is None or proc.poll() is None):
                    match = host
        return match

    def proof_for(self, host: str) -> str:
        with self._lock:
            return str((self._tunnels.get(host) or {}).get("proof") or "")

    def register_test_token(self, host: str, token: str, proof: str = "") -> None:
        """For unit testing without spawning an external ssh process."""
        with self._lock:
            self._tunnels[host] = {
                "host": host,
                "remote_port": 0,
                "local_port": 0,
                "token": token,
                "proof": proof,
                "proc": None,
                "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }

    def start_tunnel(
        self,
        host: str,
        remote_port: int = 17921,
        auto_deploy: bool = False,
        mode: str = "auto_approve",
        thin: bool = True,
        fail_mode: str = "ask",
    ) -> dict[str, Any]:
        safe_host = validate_ssh_host(host)
        rport = validate_port(remote_port)
        lport = int(self._local_port_getter())
        if lport <= 0:
            raise RuntimeError("本地监听端口尚未就绪")

        # Stop any existing tunnel or stale orphan holding this host/port
        self.stop_tunnel(safe_host, cleanup_remote=False)
        self.reap_stale_tunnels(only_host=safe_host, only_port=rport)

        token = secrets.token_urlsafe(24)
        proof = secrets.token_urlsafe(24)

        deploy_info = None
        if thin:
            deploy_info = install_thin_forwarder(safe_host, remote_port=rport, token=token, fail_mode=fail_mode, proof=proof)
        elif auto_deploy:
            deploy_info = deploy_remote(safe_host, mode=mode, remote_port=rport, tunnel_token=token, enable_tunnel=True, tunnel_proof=proof)
        else:
            write_remote_tunnel_config(safe_host, rport, token, enabled=True, proof=proof)

        cmd = _ssh_base_args(connect_timeout=10) + [
            "-N",
            "-T",
            # A shared master connection would keep the port open after we stop this process.
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=15",
            "-o", "ServerAliveCountMax=3",
            "-R", f"127.0.0.1:{rport}:127.0.0.1:{lport}",
            "--",
            safe_host,
        ]
        # A file, not a pipe: nobody drains a pipe on a long-lived tunnel and ssh would block on it.
        errlog = tempfile.TemporaryFile()
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errlog)
        time.sleep(0.8)
        if proc.poll() is not None:
            errlog.seek(0)
            err = errlog.read(4000).decode("utf-8", "replace").strip()
            errlog.close()
            try:
                remove_thin_forwarder_token(safe_host)
            except Exception:
                pass
            raise RuntimeError(f"反向隧道建立失败: {err[:400] or 'ssh exited immediately'}")

        with self._lock:
            self._tunnels[safe_host] = {
                "host": safe_host,
                "remote_port": rport,
                "local_port": lport,
                "token": token,
                "proof": proof,
                "errlog": errlog,
                "thin": thin,
                "fail_mode": fail_mode,
                "proc": proc,
                "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        self._record_active_tunnel(safe_host, proc.pid, rport)
        return {
            "ok": True,
            "host": safe_host,
            "remote_port": rport,
            "local_port": lport,
            "thin": thin,
            "fail_mode": fail_mode,
            "pid": proc.pid,
            "deployed": deploy_info,
        }

    def stop_tunnel(self, host: str, cleanup_remote: bool = True) -> dict[str, Any]:
        safe_host = validate_ssh_host(host)
        with self._lock:
            rec = self._tunnels.pop(safe_host, None)
        if rec:
            proc = rec.get("proc")
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
            if rec.get("errlog"):
                rec["errlog"].close()
        self._forget_active_tunnel(safe_host)
        if cleanup_remote:
            try:
                remove_thin_forwarder_token(safe_host)
            except Exception:
                pass
        return {"ok": True, "host": safe_host, "stopped": rec is not None}

    def stop_all(self) -> None:
        with self._lock:
            hosts = list(self._tunnels.keys())
        for h in hosts:
            self.stop_tunnel(h, cleanup_remote=True)

    def status(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        dead: list[str] = []
        with self._lock:
            for host, rec in self._tunnels.items():
                proc = rec.get("proc")
                alive = True if proc is None else (proc.poll() is None)
                if not alive:
                    dead.append(host)
                    continue
                out.append({
                    "host": host,
                    "remote_port": rec["remote_port"],
                    "local_port": rec["local_port"],
                    "thin": bool(rec.get("thin", True)),
                    "fail_mode": rec.get("fail_mode") or "ask",
                    "pid": proc.pid if proc else None,
                    "started_at": rec["started_at"],
                    "alive": True,
                })
            for h in dead:
                self._tunnels.pop(h, None)
        return out

    # ---- live approval queue
    def create_and_wait(self, host: str, info: dict[str, Any], timeout_s: float = 45.0) -> dict[str, Any]:
        req_id = secrets.token_hex(6)
        item = PendingApproval(req_id, {
            "id": req_id,
            "host": host,
            "tool": info.get("tool") or "",
            "args": info.get("args") or {},
            "cwd": info.get("cwd") or "",
            "workspace": info.get("workspace") or [],
            "reason": info.get("reason") or "",
            "layer": info.get("layer") or "",
            "category": info.get("category") or "",
            "also": info.get("also") or "",
            "bypass_sandbox": bool(info.get("bypass_sandbox")),
            "conversation_id": info.get("conversation_id") or "",
        }, timeout_s)
        with self._lock:
            if sum(1 for p in self._pending.values() if p.info["host"] == host) >= MAX_PENDING_PER_HOST:
                return {"decision": "timeout", "reason": "too many requests are already waiting for this host"}
            self._pending[req_id] = item
        if self._on_pending_cb:
            try:
                self._on_pending_cb(item.info)
            except Exception:
                pass
        signaled = item.event.wait(timeout=max(1.0, min(timeout_s, 50.0)))
        with self._lock:
            self._pending.pop(req_id, None)
        if not signaled or item.decision is None:
            return {"decision": "timeout", "reason": "Mac console did not respond in time"}
        return {"decision": item.decision, "reason": item.note or f"decided on Mac ({item.decision})"}

    def list_pending(self) -> list[dict[str, Any]]:
        now = time.time()
        out: list[dict[str, Any]] = []
        with self._lock:
            for item in self._pending.values():
                rem = max(0, int(item.expires_at - now))
                d = dict(item.info)
                d["created_at"] = item.created_at
                d["remaining_s"] = rem
                out.append(d)
        return out

    def resolve(self, req_id: str, decision: str, note: str = "") -> bool:
        if decision not in ("allow", "deny"):
            raise ValueError("decision must be 'allow' or 'deny'")
        with self._lock:
            item = self._pending.get(req_id)
            if not item or item.decision is not None or time.time() >= item.expires_at:
                return False
            item.decision = decision
            item.note = note
            item.event.set()
            return True
