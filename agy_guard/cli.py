"""Agy Guard CLI: doctor, check, stats, logs, pause, resume, install, uninstall, ui."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime
from typing import Any

from . import __version__
from .config_loader import (
    AUDIT_DIR_DEFAULT,
    ROOT_DIR,
    USER_CONFIG_DIR,
    USER_RULES_JSON,
    get_pause_flag_path,
    WS_POLICY_RELS,
    is_paused,
    load_policy,
    load_structured_file,
    tighten_only,
    update_user_rules,
    write_private_file,
)
from .engine import _classifier_ready, decide, _map_output_decision
from .store import compute_stats, read_audit_records

GLOBAL_HOOKS_JSON = os.path.expanduser("~/.gemini/config/hooks.json")
STABLE_RUNTIME_DIR = os.path.expanduser("~/.gemini/config/agy-guard/runtime")
HOOK_KEY = "agy-guard"


def _sync_runtime_if_bundled() -> str:
    """When running inside Agy Guard.app, copy runtime into ~/.gemini/config/agy-guard/runtime
    so moving/deleting the .app never breaks the installed Antigravity hook.
    """
    if ".app/Contents/Resources/" not in ROOT_DIR:
        return ROOT_DIR
    # Build the new copy next to the old one, then swap. While files are missing the hook cannot
    # run, and Antigravity treats a hook that cannot run as "no objection".
    parent = os.path.dirname(STABLE_RUNTIME_DIR)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fresh = tempfile.mkdtemp(prefix="runtime.new-", dir=parent)
    for name in ("agy_guard", "policy"):
        shutil.copytree(os.path.join(ROOT_DIR, name), os.path.join(fresh, name), ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for fname in ("hook.sh", "agy-guard"):
        dst = os.path.join(fresh, fname)
        shutil.copy2(os.path.join(ROOT_DIR, fname), dst)
        os.chmod(dst, 0o755)
    old = f"{fresh}.old"
    if os.path.exists(STABLE_RUNTIME_DIR):
        os.rename(STABLE_RUNTIME_DIR, old)
    os.rename(fresh, STABLE_RUNTIME_DIR)
    shutil.rmtree(old, ignore_errors=True)
    return STABLE_RUNTIME_DIR


def _hook_entry(runtime_dir: str | None = None) -> dict[str, Any]:
    base_dir = runtime_dir or ROOT_DIR
    hook_sh = os.path.join(base_dir, "hook.sh")
    return {
        "enabled": True,
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f'"{hook_sh}"',
                        "timeout": 30,
                    }
                ],
            }
        ],
    }


def _check_hooks_registered(path: str) -> tuple[bool, str]:
    if not os.path.exists(path):
        return False, "not found"
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as e:
        return False, f"invalid JSON: {e}"
    entry = data.get(HOOK_KEY)
    if not isinstance(entry, dict):
        return False, f"'{HOOK_KEY}' key missing"
    if entry.get("enabled") is False:
        return False, "registered but disabled"
    # A registered hook whose script is gone fails open, silently. Look at what it actually points to.
    try:
        command = entry["PreToolUse"][0]["hooks"][0]["command"]
        script = shlex.split(command)[0]
    except (KeyError, IndexError, TypeError, ValueError, AttributeError):
        return False, "entry has no usable PreToolUse command; reinstall"
    if not os.path.isfile(script) or not os.access(script, os.X_OK):
        return False, f"hook script is missing or not executable ({script}); every call would pass unchecked, reinstall"
    return True, "enabled"


def run_doctor(ws_roots: list[str] | None = None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    ws_roots = ws_roots or []

    # 1. Python
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    checks.append({
        "name": "python",
        "ok": sys.version_info >= (3, 9),
        "detail": f"Python {py_ver} ({sys.executable})",
    })

    # 2. hook.sh executable
    hook_sh = os.path.join(ROOT_DIR, "hook.sh")
    checks.append({
        "name": "hook_script",
        "ok": os.path.isfile(hook_sh) and os.access(hook_sh, os.X_OK),
        "detail": hook_sh if os.access(hook_sh, os.X_OK) else f"{hook_sh} is missing or not executable",
    })

    # 3. Policy loading
    cfg: dict[str, Any] = {}
    try:
        cfg, version, sources = load_policy(ws_roots)
        checks.append({
            "name": "policy",
            "ok": True,
            "detail": f"version={version}, mode={cfg.get('mode')}, approval_mode={cfg.get('approval_mode')}, sources={len(sources)}",
        })
    except Exception as e:
        checks.append({"name": "policy", "ok": False, "detail": str(e)})

    # 4. Global hooks.json registration (informational warning if not installed yet)
    reg_ok, reg_msg = _check_hooks_registered(GLOBAL_HOOKS_JSON)
    checks.append({
        "name": "hooks_json",
        "ok": reg_ok,
        "detail": f"{GLOBAL_HOOKS_JSON}: {reg_msg}",
    })

    # 5. Pause state
    paused = is_paused(cfg)
    checks.append({
        "name": "guard_state",
        "ok": not paused,
        "detail": "PAUSED (manual approval only)" if paused else "ACTIVE",
    })

    # 6. Classifier readiness (optional in auto_approve mode)
    cls_ready = _classifier_ready(cfg) if cfg else False
    ep = (cfg.get("classifier") or {}).get("endpoint") or ""
    checks.append({
        "name": "classifier",
        "ok": True,  # optional
        "detail": f"ready ({ep})" if cls_ready else "offline/deterministic mode (grey-zone falls back to native ask)",
    })

    # 7. Smoke test hook.sh end-to-end (destructive MUST deny, benign MUST auto_approve/allow)
    smoke_ok = False
    smoke_detail = ""
    if os.path.isfile(hook_sh) and os.access(hook_sh, os.X_OK) and not paused:
        try:
            test_in = json.dumps({
                "toolCall": {"name": "run_command", "args": {"CommandLine": "sudo rm -rf /"}},
                "workspacePaths": [ROOT_DIR],
                "conversationId": "doctor-smoke",
            })
            # Scratch state: the self-test must not show up in the user's audit log or statistics.
            with tempfile.TemporaryDirectory(prefix="agy_guard_doctor_") as scratch:
                env = dict(os.environ, AGY_GUARD_STATE_DIR=os.path.join(scratch, "state"), AGY_GUARD_AUDIT_DIR=os.path.join(scratch, "audit"), AGY_GUARD_NO_TUNNEL="1")
                proc = subprocess.run([hook_sh], input=test_in, text=True, capture_output=True, timeout=10, env=env)
            out = json.loads(proc.stdout.strip())
            smoke_ok = (proc.returncode == 0 and out.get("decision") == "deny")
            smoke_detail = f"rc={proc.returncode}, decision={out.get('decision')}"
        except Exception as e:
            smoke_detail = f"error: {e}"
    elif paused:
        smoke_ok = True
        smoke_detail = "skipped while paused"
    else:
        smoke_detail = "skipped (hook.sh not executable)"
    checks.append({"name": "smoke_test_deny", "ok": smoke_ok, "detail": smoke_detail})

    # 8. Files that decide what is allowed must belong to the user alone
    loose = []
    for path in (USER_CONFIG_DIR, os.environ.get("AGY_GUARD_USER_RULES", USER_RULES_JSON), GLOBAL_HOOKS_JSON, ROOT_DIR, hook_sh):
        try:
            st = os.stat(path)
        except OSError:
            continue
        if st.st_mode & 0o022 or (hasattr(os, "getuid") and st.st_uid not in (0, os.getuid())):
            loose.append(path)
    checks.append({
        "name": "file_permissions",
        "ok": not loose,
        "detail": "only you can change the guard's files" if not loose else "writable by other users: " + ", ".join(loose),
    })

    # 9. Workspace policy files may only tighten
    ignored = []
    for ws in ws_roots:
        for rel in WS_POLICY_RELS:
            p = os.path.join(ws, rel)
            try:
                layer = load_structured_file(p) if os.path.exists(p) else {}
            except Exception:
                continue
            kept = tighten_only(layer)
            if any(k not in kept or (isinstance(v, dict) and set(v) - set(kept[k])) for k, v in layer.items()):
                ignored.append(p)
    if ignored:
        checks.append({"name": "workspace_policy", "ok": False, "detail": "loosening rules ignored in " + ", ".join(ignored)})

    return {
        "version": __version__,
        "platform": sys.platform,
        "paused": paused,
        "approval_mode": cfg.get("approval_mode", "auto_approve"),
        "mode": cfg.get("mode", "enforce"),
        "bypass_sandbox_policy": cfg.get("bypass_sandbox_policy", "ask"),
        "global_hooks_path": GLOBAL_HOOKS_JSON,
        "user_rules_path": os.environ.get("AGY_GUARD_USER_RULES", USER_RULES_JSON),
        "audit_dir": cfg.get("audit", {}).get("dir", AUDIT_DIR_DEFAULT),
        "checks": checks,
    }


def _cmd_doctor(args) -> int:
    report = run_doctor(args.ws)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print(f"Agy Guard v{report['version']}  ({report['platform']})")
    print(f"  approval_mode : {report['approval_mode']}   mode: {report['mode']}   bypass_sandbox: {report['bypass_sandbox_policy']}")
    print(f"  user_rules    : {report['user_rules_path']}")
    print(f"  audit_dir     : {report['audit_dir']}")
    print()
    for ch in report["checks"]:
        mark = "OK  " if ch["ok"] else "WARN"
        print(f"  [{mark}] {ch['name']:<16} {ch['detail']}")
    return 0


def _cmd_check(args) -> int:
    ws = args.ws or [os.getcwd()]
    cwd = args.cwd or ws[0]
    if args.args:
        targs = json.loads(args.args)
    else:
        targs = {"CommandLine": args.command, "Cwd": cwd, "BypassSandbox": bool(args.bypass_sandbox)}
    payload = {
        "toolCall": {"name": args.tool, "args": targs},
        "workspacePaths": ws,
        "cwd": cwd,
        "conversationId": "cli-check",
    }
    cfg, version, _ = load_policy(ws)
    d, details = decide(payload, cfg, version, store=None, use_classifier=False)
    mapped = _map_output_decision(d, cfg.get("approval_mode", "auto_approve"))
    res = {
        "decision": mapped,
        "raw_decision": d.decision,
        "layer": d.layer,
        "category": d.category,
        "intent": d.intent,
        "reason": d.reason,
        "bypass_sandbox": details.get("bypass_sandbox", False),
        "approval_mode": details.get("approval_mode"),
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


def _cmd_stats(args) -> int:
    cfg, _, _ = load_policy([])
    audit_dir = os.environ.get("AGY_GUARD_AUDIT_DIR") or cfg.get("audit", {}).get("dir", AUDIT_DIR_DEFAULT)
    st = compute_stats(audit_dir, days=args.days)
    if args.json:
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0
    print(f"Audit stats (last {st['days']} day(s)): total={st['total']}  avg={st['avg_latency_ms']}ms  p95={st['p95_latency_ms']}ms  bypass_sandbox={st['bypass_sandbox_calls']}")
    print("  decisions:", json.dumps(st["decisions"], ensure_ascii=False))
    print("  layers   :", json.dumps(st["layers"], ensure_ascii=False))
    if st["top_blocked_reasons"]:
        print("  top blocked/asked:")
        for reason, cnt in st["top_blocked_reasons"]:
            print(f"    {cnt:4d}  {reason}")
    return 0


def _cmd_logs(args) -> int:
    cfg, _, _ = load_policy([])
    audit_dir = os.environ.get("AGY_GUARD_AUDIT_DIR") or cfg.get("audit", {}).get("dir", AUDIT_DIR_DEFAULT)
    recs = read_audit_records(audit_dir, limit=args.tail, decision_filter=args.decision)
    if args.json:
        print(json.dumps(recs, indent=2, ensure_ascii=False))
        return 0
    if not recs:
        print("No audit records found.")
        return 0
    for r in reversed(recs):
        ts = (r.get("ts") or "")[:19].replace("T", " ")
        dec = (r.get("decision") or "").upper()
        layer = r.get("layer") or ""
        tool = r.get("tool") or ""
        cmd = (r.get("args") or {}).get("CommandLine") if isinstance(r.get("args"), dict) else ""
        target = cmd or (r.get("args") or {}).get("Path") or (r.get("args") or {}).get("TargetFile") or ""
        print(f"{ts}  {dec:<12} [{layer:<16}] {tool:<15} {str(target)[:80]}")
    return 0


def _cmd_pause(args) -> int:
    cfg, _, _ = load_policy([])
    flag = get_pause_flag_path(cfg)
    write_private_file(flag, datetime.now().isoformat() + "\n")
    print(f"Agy Guard PAUSED ({flag}). Tool calls will defer to '{cfg.get('pause_action', 'ask')}'.")
    return 0


def _cmd_resume(args) -> int:
    cfg, _, _ = load_policy([])
    flag = get_pause_flag_path(cfg)
    if os.path.exists(flag):
        os.remove(flag)
    print("Agy Guard RESUMED (active protection).")
    return 0


def install_hook(workspace: str | None = None, mode: str = "auto_approve", dry_run: bool = False) -> dict[str, Any]:
    target = os.path.join(workspace, ".agents", "hooks.json") if workspace else GLOBAL_HOOKS_JSON
    existing: dict[str, Any] = {}
    if os.path.exists(target):
        with open(target, "r", encoding="utf-8") as fh:
            existing = json.load(fh)
        if not isinstance(existing, dict):
            raise ValueError(f"{target} root must be a JSON object")

    runtime_dir = _sync_runtime_if_bundled() if (not dry_run and not workspace) else ROOT_DIR
    merged = dict(existing)
    merged[HOOK_KEY] = _hook_entry(runtime_dir)

    if dry_run:
        return {"ok": True, "dry_run": True, "path": target, "merged": merged, "mode": mode}

    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    bak = None
    if os.path.exists(target):
        bak = f"{target}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        shutil.copy2(target, bak)

    write_private_file(target, json.dumps(merged, indent=2, ensure_ascii=False) + "\n")

    saved_rules = None
    if mode:
        saved_rules = update_user_rules({"approval_mode": mode})

    return {"ok": True, "dry_run": False, "path": target, "backup": bak, "mode": mode, "rules_path": saved_rules}


def uninstall_hook(workspace: str | None = None) -> dict[str, Any]:
    target = os.path.join(workspace, ".agents", "hooks.json") if workspace else GLOBAL_HOOKS_JSON
    if not os.path.exists(target):
        return {"ok": True, "removed": False, "path": target, "message": "not found"}
    with open(target, "r", encoding="utf-8") as fh:
        existing = json.load(fh)
    if HOOK_KEY not in existing:
        return {"ok": True, "removed": False, "path": target, "message": f"'{HOOK_KEY}' not present"}
    bak = f"{target}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(target, bak)
    del existing[HOOK_KEY]
    write_private_file(target, json.dumps(existing, indent=2, ensure_ascii=False) + "\n")
    return {"ok": True, "removed": True, "path": target, "backup": bak}


def _cmd_install(args) -> int:
    res = install_hook(workspace=args.workspace, mode=args.mode, dry_run=args.dry_run)
    if res["dry_run"]:
        print(f"[dry-run] Would write {res['path']}:")
        print(json.dumps(res["merged"], indent=2, ensure_ascii=False))
        return 0
    if res.get("backup"):
        print(f"Backed up existing hooks.json -> {res['backup']}")
    if res.get("rules_path"):
        print(f"Set approval_mode={res['mode']} in {res['rules_path']}")
    print(f"Installed '{HOOK_KEY}' into {res['path']}.")
    print("Run `agy-guard doctor` to verify end-to-end.")
    return 0


def _cmd_uninstall(args) -> int:
    res = uninstall_hook(workspace=args.workspace)
    if not res["removed"]:
        print(f"{res['path']}: {res.get('message', 'nothing to remove')}.")
        return 0
    print(f"Removed '{HOOK_KEY}' from {res['path']} (backup: {res['backup']}).")
    return 0


def _cmd_ui(args) -> int:
    from .web_ui import serve_ui
    serve_ui(port=args.port, open_browser=args.open, print_ready=args.print_ready)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="agy-guard", description="Agy Guard — safe auto-approval manager for Google Antigravity")
    sub = ap.add_subparsers(dest="cmd")

    p_doc = sub.add_parser("doctor", help="run health and security checks")
    p_doc.add_argument("--ws", action="append", default=[])
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_chk = sub.add_parser("check", help="dry-run evaluate a command or tool call")
    p_chk.add_argument("command", nargs="?", default="")
    p_chk.add_argument("--cwd")
    p_chk.add_argument("--ws", action="append", default=[])
    p_chk.add_argument("--tool", default="run_command")
    p_chk.add_argument("--args", help="JSON args for non-run_command tool")
    p_chk.add_argument("--bypass-sandbox", action="store_true")
    p_chk.set_defaults(func=_cmd_check)

    p_st = sub.add_parser("stats", help="show audit statistics")
    p_st.add_argument("--days", type=int, default=7)
    p_st.add_argument("--json", action="store_true")
    p_st.set_defaults(func=_cmd_stats)

    p_lg = sub.add_parser("logs", help="show recent audit entries")
    p_lg.add_argument("--tail", type=int, default=30)
    p_lg.add_argument("--decision", choices=["auto_approve", "allow", "ask", "force_ask", "deny"])
    p_lg.add_argument("--json", action="store_true")
    p_lg.set_defaults(func=_cmd_logs)

    p_p = sub.add_parser("pause", help="pause auto-approval (defer safely to ask/deny)")
    p_p.set_defaults(func=_cmd_pause)

    p_r = sub.add_parser("resume", help="resume auto-approval")
    p_r.set_defaults(func=_cmd_resume)

    p_in = sub.add_parser("install", help="merge agy-guard into hooks.json with backup")
    p_in.add_argument("--workspace", help="install into <workspace>/.agents/hooks.json instead of global")
    p_in.add_argument("--mode", choices=["auto_approve", "strict-hook"], default="auto_approve")
    p_in.add_argument("--dry-run", action="store_true")
    p_in.set_defaults(func=_cmd_install)

    p_un = sub.add_parser("uninstall", help="remove agy-guard from hooks.json with backup")
    p_un.add_argument("--workspace")
    p_un.set_defaults(func=_cmd_uninstall)

    p_ui = sub.add_parser("ui", help="launch localhost-only Web Console")
    p_ui.add_argument("--port", type=int, default=17891)
    p_ui.add_argument("--open", action="store_true")
    p_ui.add_argument("--print-ready", action="store_true")
    p_ui.set_defaults(func=_cmd_ui)

    args = ap.parse_args(argv)
    if not hasattr(args, "func"):
        return _cmd_doctor(argparse.Namespace(ws=[], json=False))
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
