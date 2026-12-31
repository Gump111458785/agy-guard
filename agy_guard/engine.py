"""Agy Guard PreToolUse hook engine.

Supports two approval modes:
- `auto_approve` (default, recommended): stay in Antigravity Auto mode (keeps macOS
  `sandbox-exec` + native `Deny > Ask > Allow` rules alive!).
    * Layer 1 hard deny -> `deny`
    * Layer 2 fast allow -> `auto_approve`
    * Layer 3 classifier allow -> `auto_approve`; classifier ask/unavailable -> `ask`
    * BypassSandbox: true -> hard deny always enforced; otherwise `force_ask` unless allowlisted
    * `ask` is skipped once the user clicked "Always Allow"; risky categories use `force_ask`
- `strict-hook` (legacy always-proceed mode compatible with upstream agy-auto):
    * emits `allow` / `deny` (never relies on `ask`), with CSPRNG single-use `agy-approve <token>`.

Fail-closed contract (current Antigravity hooks.md):
  User/workspace hooks fail open on crash/timeout/non-zero exit, so this entrypoint
  ALWAYS catches exceptions and exits 0 with valid JSON (`{"decision": "deny", ...}`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any

from .classifier import ClassifierError, classify as llm_classify
from .config_loader import (
    AUDIT_DIR_DEFAULT,
    STATE_DIR_DEFAULT,
    USER_RULES_JSON,
    is_paused,
    load_policy,
    read_console_state,
)
from .paths import home, is_local_target
from .policy import FORCE_ASK_CATEGORIES, Decision, Engine
from .remote import (
    load_local_tunnel_config,
    request_tunnel_approval,
    send_tunnel_audit_event,
)
from .shparse import ParseError, Simple, parse
from .store import Store

MAX_COMMAND_CHARS = 200_000


def normalize_cmd(cmd: str) -> str:
    """Identity of a command for approvals and caching. Whitespace is significant: a newline starts
    a second command, so "echo a rm x" and "echo a\\nrm x" must never share an approval."""
    return cmd.strip()


def resolve_cwd(args: dict, ws_roots: list[str], fallback_cwd: str | None = None) -> str | None:
    cwd = args.get("Cwd")
    if not isinstance(cwd, str) or not cwd:
        cwd = fallback_cwd
    if isinstance(cwd, str) and cwd:
        if os.path.isabs(cwd):
            return os.path.normpath(cwd)
        if ws_roots:
            return os.path.normpath(os.path.join(ws_roots[0], cwd))
        return None
    return ws_roots[0] if ws_roots else None


def read_context(transcript_path: str | None, max_chars: int) -> str:
    """Recent user requests and model messages only. Never tool results (type GENERIC)."""
    if not transcript_path or not os.path.exists(transcript_path):
        return ""
    try:
        with open(transcript_path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 200_000))
            lines = fh.read().decode("utf-8", "replace").splitlines()[-80:]
    except OSError:
        return ""
    items = []
    for ln in lines:
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        t = rec.get("type")
        if t == "USER_INPUT":
            c = rec.get("content") or ""
            m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", c, flags=re.S)
            c = m.group(1) if m else re.sub(r"<[A-Z_]+>.*?</[A-Z_]+>", "", c, flags=re.S)
            c = c.strip()
            if c:
                items.append(("user", c))
        elif t == "PLANNER_RESPONSE":
            c = (rec.get("content") or "").strip()
            if c:
                items.append(("model", c))
    items = items[-6:]
    out = []
    budget = max_chars
    for role, c in reversed(items):
        c = c[:600]
        if len(c) + 12 > budget:
            break
        out.append(f"[{role}] {c}")
        budget -= len(c) + 12
    return "\n".join(reversed(out))


def get_target_script_hash(tool: str, args: dict, cwd: str | None) -> str:
    """SHA256 content hash of the target local script to prevent TOCTOU cache poisoning."""
    if tool != "run_command" or not is_local_target():
        return ""
    cmd = args.get("CommandLine")
    if not isinstance(cmd, str) or not cmd.strip():
        return ""
    parts = cmd.strip().split()
    if not parts:
        return ""
    script_candidates = []
    base0 = os.path.basename(parts[0])
    if base0 in ("python", "python3", "bash", "sh", "zsh", "node", "perl", "ruby"):
        for tok in parts[1:]:
            if not tok.startswith("-"):
                script_candidates.append(tok)
                break
    elif parts[0].startswith("./") or parts[0].startswith("../") or "/" in parts[0]:
        script_candidates.append(parts[0])

    for target in script_candidates:
        resolved = os.path.normpath(os.path.join(cwd, target)) if cwd and not os.path.isabs(target) else os.path.abspath(target)
        if os.path.isfile(resolved):
            try:
                with open(resolved, "rb") as fh:
                    return hashlib.sha256(fh.read()).hexdigest()[:16]
            except OSError:
                pass
    return ""


def check_recent_user_approval(
    transcript_path: str | None,
    conv: str,
    tool: str,
    norm: str,
    cwd: str | None,
    store: Store | None,
    last_user_input: str | None = None,
) -> bool:
    """Accept ONLY explicit single-use `> agy-approve <token>` in the latest user message.

    Antigravity passes that message as `lastUserInput`; prefer it over the transcript file, which
    lives in the user's home and could be appended to by a process the agent started."""
    if isinstance(last_user_input, str) and last_user_input.strip():
        return _consume_token(last_user_input, conv, tool, norm, cwd, store)
    if not transcript_path or not is_local_target() or not os.path.exists(transcript_path):
        return False
    try:
        with open(transcript_path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - 100_000))
            lines = fh.read().decode("utf-8", "replace").splitlines()[-40:]
    except OSError:
        return False
    raw_msg = ""
    for ln in lines:
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and rec.get("type") == "USER_INPUT":
            raw_msg = str(rec.get("content") or "")
    return _consume_token(raw_msg, conv, tool, norm, cwd, store)


def _consume_token(message: str, conv: str, tool: str, norm: str, cwd: str | None, store: Store | None) -> bool:
    m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", message, flags=re.S)
    last_user_msg = (m.group(1) if m else re.sub(r"<[A-Z_]+>.*?</[A-Z_]+>", "", message, flags=re.S)).strip()
    m = re.search(r"(?:^|\s|>)\s*agy-approve\s+([0-9a-fA-F]{6,16})\b", last_user_msg)
    if not m:
        return False
    token = m.group(1).lower()
    if store:
        return store.consume_approval(token, conv, tool, norm, cwd)
    return False


def _is_bypass_sandbox_allowlisted(cmd: str, cfg: dict[str, Any]) -> bool:
    allow_cmds = [str(x).strip() for x in (cfg.get("bypass_sandbox_allow_commands") or []) if str(x).strip()]
    if not allow_cmds:
        return False
    # Exactly one plain command: no chaining, newline, pipe, redirect, assignment or substitution.
    try:
        items = parse(cmd).items
    except (ParseError, RecursionError):
        return False
    if len(items) != 1 or len(items[0][1].cmds) != 1 or items[0][1].background:
        return False
    only = items[0][1].cmds[0]
    if not isinstance(only, Simple) or only.assigns or only.redirects or any(w.dynamic for w in only.words):
        return False
    argv = [w.static() or "" for w in only.words]
    norm = " ".join(argv)
    for entry in allow_cmds:
        want = entry.split()
        # A bare name in the list means the program found on PATH, never /tmp/evil/git.
        if argv[: len(want)] == want or entry == norm:
            return True
    return False


def _map_output_decision(d: Decision, approval_mode: str) -> str:
    if d.decision == "deny":
        return "deny"
    if d.decision in ("ask", "force_ask"):
        return d.decision if approval_mode == "auto_approve" else "deny"
    if d.decision == "allow":
        return "auto_approve" if approval_mode == "auto_approve" else "allow"
    return "deny"


def _ask_kind(category: str) -> str:
    return "force_ask" if category in FORCE_ASK_CATEGORIES else "ask"


def _with_call_context(cfg: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    """Add what only this call knows: files the approval flow trusts, artifact folder, console ports."""
    cfg = dict(cfg)
    protected = []
    transcript = payload.get("transcriptPath")
    if isinstance(transcript, str) and os.path.isabs(transcript):
        protected.append(transcript)
        parent = os.path.dirname(transcript)
        if os.path.basename(parent) in ("logs", ".system_generated"):
            protected.append(parent)
    cfg["_write_protected"] = protected
    artifact = payload.get("artifactDirectoryPath")
    app_root = os.path.join(home(), ".gemini", "antigravity")
    if isinstance(artifact, str) and os.path.normpath(artifact).startswith(app_root) and ".." not in artifact:
        cfg["_artifact_dirs"] = [artifact]
    if is_local_target():
        st = read_console_state()
        ports = st.get("ports")
        cfg["_console_ports"] = [p for p in ports if isinstance(p, int)] if isinstance(ports, list) else []
    return cfg


def decide(
    payload: dict[str, Any],
    cfg: dict[str, Any],
    version: str,
    store: Store | None,
    use_classifier: bool,
    allow_tunnel: bool = True,
) -> tuple[Decision, dict[str, Any]]:
    tool_call = payload.get("toolCall") or {}
    tool = tool_call.get("name") or ""
    args = tool_call.get("args") or {}
    if not isinstance(args, dict):
        args = {}
    ws_roots = [w for w in (payload.get("workspacePaths") or []) if isinstance(w, str)]
    conv = payload.get("conversationId") or ""
    payload_cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    approval_mode = cfg.get("approval_mode", "auto_approve")
    bypass_sandbox = bool(args.get("BypassSandbox")) if tool == "run_command" else False
    details: dict[str, Any] = {
        "cache_hit": False,
        "classifier": None,
        "escalation": 0,
        "bypass_sandbox": bypass_sandbox,
        "approval_mode": approval_mode,
    }

    if tool == "run_command":
        cwd = resolve_cwd(args, ws_roots, payload_cwd)
        details["cwd"] = cwd
    else:
        cwd = resolve_cwd({}, ws_roots, payload_cwd)

    cfg = _with_call_context(cfg, payload)
    engine = Engine(cfg, ws_roots)

    # Pause stops automatic approval. The hard-deny floor stays: "ask" alone would let a cached
    # "Always Allow" wave through exactly the calls this guard exists to stop.
    if is_paused(cfg):
        cmd = args.get("CommandLine")
        if tool == "run_command":
            floor = engine.decide_command(cmd, cwd) if isinstance(cmd, str) and 0 < len(cmd) <= MAX_COMMAND_CHARS else None
        else:
            floor = engine.decide_tool(tool, args, cwd_hint=cwd)
        if floor is not None and floor.decision == "deny":
            return floor, details
        action = "deny" if cfg.get("pause_action") == "deny" else "ask"
        return Decision(action, "paused", "Agy Guard is paused; awaiting manual approval", "paused", "paused"), details

    if tool == "run_command":
        cmd = args.get("CommandLine")
        if not isinstance(cmd, str) or not cmd.strip():
            d = Decision("deny", "engine", "run_command without a CommandLine", "invalid", "invalid")
            norm = ""
        elif len(cmd) > MAX_COMMAND_CHARS:
            d = Decision("deny", "engine", "command is too long to check; write the content to a file with write_file", "too-long", "too-long")
            norm = cmd[:4000]
        else:
            d = engine.decide_command(cmd, cwd)
            norm = normalize_cmd(cmd)
            # Extra protection for BypassSandbox: true
            if bypass_sandbox and d.decision != "deny":
                if _is_bypass_sandbox_allowlisted(cmd, cfg):
                    pass  # explicitly allowlisted by user
                else:
                    bp_policy = cfg.get("bypass_sandbox_policy", "ask")
                    if d.category in FORCE_ASK_CATEGORIES:
                        details["also"] = d.category  # tell the approver about both concerns
                    if bp_policy == "deny":
                        d = Decision("deny", "sandbox-guard", "BypassSandbox=true is blocked by policy", "bypass-sandbox", "bypass-sandbox")
                    elif bp_policy == "classify":
                        d = Decision("classify", "sandbox-guard", "command requests BypassSandbox=true (host/network access outside sandbox)", "bypass-sandbox", "bypass-sandbox")
                    else:
                        d = Decision("force_ask" if approval_mode == "auto_approve" else "classify", "sandbox-guard", "command requests BypassSandbox=true (host/network access outside sandbox); requires manual confirmation", "bypass-sandbox", "bypass-sandbox")
    else:
        d = engine.decide_tool(tool, args, cwd_hint=cwd)
        # Hash the whole call: a prefix would let two long writes share one approval.
        norm = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode("utf-8", "replace")).hexdigest()

    # Check if user explicitly approved with a single-use token in chat
    transcript_path = payload.get("transcriptPath")
    if d.decision in ("classify", "ask", "force_ask"):
        if check_recent_user_approval(transcript_path, conv, tool, norm, cwd, store, payload.get("lastUserInput")):
            return Decision("allow", "user_approval", f"explicit single-use approval token: {d.reason}"), details

    if d.decision == "classify":
        why = d.reason
        if not use_classifier:
            if approval_mode == "auto_approve":
                d = Decision(_ask_kind(d.category), "classifier-offline", f"needs manual review ({why})", d.category, d.intent or "classify")
            else:
                token = store.create_approval(conv, tool, norm, cwd) if store else "TOKEN"
                d = Decision("deny", "classifier", f"needs classification ({why}) and no classifier is available; reply '> agy-approve {token}' in chat to proceed", d.category, d.intent or "classify")
        else:
            ccfg = cfg.get("classifier", {})
            script_hash = get_target_script_hash(tool, args, cwd)
            key = store.cache_key(tool, norm, cwd, engine.ws_roots, extra_hash=script_hash) if store else None
            cached = store.cache_get(key) if store else None
            if cached:
                details["cache_hit"] = True
                d = Decision(cached["decision"], "cache", cached["reason"], d.category, d.intent or "classifier")
            else:
                call = {
                    "tool": tool,
                    "command": args.get("CommandLine") if tool == "run_command" else None,
                    "bypass_sandbox": bypass_sandbox,
                    "args": None if tool == "run_command" else {k: (v[:800] if isinstance(v, str) else v) for k, v in args.items() if k not in ("toolAction", "toolSummary")},
                    "cwd": cwd,
                    "workspace": engine.ws_roots,
                    "why": why,
                    "context": read_context(transcript_path, int(ccfg.get("max_context_chars", 1500))),
                }
                t0 = time.time()
                try:
                    cd, creason, meta = llm_classify(ccfg, call)
                    meta["latency_ms"] = int((time.time() - t0) * 1000)
                    details["classifier"] = meta
                    if cd == "ask":
                        if approval_mode == "auto_approve":
                            d = Decision(_ask_kind(d.category), "classifier", f"needs human approval: {creason}", "classifier-ask", d.intent or "classifier")
                        else:
                            token = store.create_approval(conv, tool, norm, cwd) if store else "TOKEN"
                            d = Decision("deny", "classifier", f"needs human approval: {creason}. Reply '> agy-approve {token}' in chat to proceed.", "classifier-ask", d.intent or "classifier")
                    elif cd == "deny":
                        d = Decision("deny", "classifier", creason or "classifier denied", "classifier-deny", d.intent or "classifier")
                    else:
                        d = Decision("allow", "classifier", creason or "classifier allowed", d.category, d.intent)
                    if store and d.decision in ("allow", "deny"):
                        store.cache_put(key, d.decision, d.reason)
                except ClassifierError as e:
                    details["classifier"] = {"error": str(e)[:300], "latency_ms": int((time.time() - t0) * 1000)}
                    if approval_mode == "auto_approve" and ccfg.get("on_error", "ask") == "ask":
                        d = Decision(_ask_kind(d.category), "classifier-error", f"classifier unavailable ({str(e)[:100]}); asking user", "classifier-error", "classifier-error")
                    else:
                        token = store.create_approval(conv, tool, norm, cwd) if store else "TOKEN"
                        d = Decision("deny", "classifier-error", f"policy classifier unavailable ({str(e)[:100]}); reply '> agy-approve {token}' in chat to proceed", "classifier-error", "classifier-error")

    # Remote SSH reverse tunnel one-click approval (ONLY for ask/grey-zone; NEVER overrides hard_deny!)
    if d.decision in ("ask", "force_ask") and allow_tunnel and os.environ.get("AGY_GUARD_NO_TUNNEL") != "1":
        tcfg = load_local_tunnel_config()
        if tcfg is not None:
            tres = request_tunnel_approval(
                tcfg,
                tool=tool,
                args=args,
                cwd=cwd,
                workspace=engine.ws_roots,
                reason=d.reason,
                layer=d.layer,
                bypass_sandbox=bypass_sandbox,
                conversation_id=conv,
            )
            if isinstance(tres, dict):
                tdec = tres.get("decision")
                treason = str(tres.get("reason") or "")
                if tdec == "allow":
                    d = Decision("allow", "remote_approval", f"approved on Mac console: {treason or d.reason}", d.category, d.intent)
                    details["remote_decision"] = "allow"
                elif tdec == "deny":
                    d = Decision("deny", "remote_approval", f"denied on Mac console: {treason or d.reason}", "remote-deny", d.intent)
                    details["remote_decision"] = "deny"
                else:
                    details["remote_decision"] = tdec or "timeout"

    # Escalation on repeated hard denials in the same conversation
    if d.decision == "deny" and store is not None:
        esc = cfg.get("escalation", {})
        threshold = int(esc.get("threshold", 3))
        key = f"{tool}:{d.category}:{d.intent}"
        n = store.bump_denial(conv, key)
        details["escalation"] = n
        if n >= threshold:
            d = Decision(
                "deny",
                d.layer,
                f"ESCALATED after {n} blocked attempts: {d.reason}. Stop retrying variations of this action. "
                f"Explain clearly to the user what you wanted to run and why, and ask them to handle it or update rules in {USER_RULES_JSON}.",
                d.category,
                d.intent,
            )
    return d, details


def _classifier_ready(cfg: dict[str, Any]) -> bool:
    if os.environ.get("AGY_GUARD_NO_CLASSIFIER") == "1" or os.environ.get("AGY_AUTO_NO_CLASSIFIER") == "1":
        return False
    ccfg = cfg.get("classifier", {})
    endpoint = str(ccfg.get("endpoint") or "")
    if not endpoint:
        return False
    # If cloud endpoint has no API key set, treat as not configured (avoid slow network errors!)
    if any(h in endpoint for h in ("googleapis.com", "api.openai.com", "groq.com", "api.deepseek.com")):
        if not ccfg.get("api_key"):
            key_env = ccfg.get("api_key_env")
            if not key_env or not os.environ.get(key_env):
                return False
    return True


def run(payload: dict[str, Any]) -> dict[str, Any]:
    t0 = time.time()
    if not isinstance(payload, dict):
        return {"decision": "deny", "reason": "[agy-guard/engine] hook payload must be a JSON object"}
    ws_roots = [w for w in (payload.get("workspacePaths") or []) if isinstance(w, str)]
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    tool = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    conv = str(payload.get("conversationId") or "")
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "conversation_id": conv,
        "step_idx": payload.get("stepIdx"),
        "tool": tool,
        "args": args,
        "workspace": ws_roots,
        "model": payload.get("modelName"),
    }
    store = None
    approval_mode = "auto_approve"
    try:
        cfg, version, sources = load_policy(ws_roots)
        approval_mode = cfg.get("approval_mode", "auto_approve")
        record["policy_version"] = version
        record["policy_sources"] = sources
        state_dir = os.environ.get("AGY_GUARD_STATE_DIR") or os.environ.get("AGY_AUTO_STATE_DIR") or cfg.get("cache", {}).get("dir", STATE_DIR_DEFAULT)
        audit_dir = os.environ.get("AGY_GUARD_AUDIT_DIR") or os.environ.get("AGY_AUTO_AUDIT_DIR") or cfg.get("audit", {}).get("dir", AUDIT_DIR_DEFAULT)
        store = Store(state_dir, audit_dir, float(cfg.get("cache", {}).get("ttl_hours", 24)), version)
        use_classifier = _classifier_ready(cfg)
        d, details = decide(payload, cfg, version, store, use_classifier)
        record.update(details)
        dry = cfg.get("mode") == "dry-run"
    except Exception as e:  # fail closed!
        d = Decision("deny", "engine", f"policy engine error: {type(e).__name__}: {str(e)[:200]}", "engine-error", "engine-error")
        record["engine_error"] = repr(e)[:500]
        dry = False

    mapped = _map_output_decision(d, approval_mode)
    final = "allow" if dry else mapped
    record["layer"] = d.layer
    record["category"] = d.category
    record["would_decision"] = mapped
    record["reason"] = d.reason
    record["dry_run"] = dry
    record["decision"] = final
    record["latency_ms"] = int((time.time() - t0) * 1000)

    if store is not None:
        try:
            store.audit(conv, record)
        except Exception as e:
            sys.stderr.write(f"agy-guard: audit write failed: {e}\n")

    # Best-effort audit sync back to Mac over SSH reverse tunnel
    if os.environ.get("AGY_GUARD_NO_TUNNEL") != "1":
        try:
            tcfg = load_local_tunnel_config()
            if tcfg is not None:
                send_tunnel_audit_event(tcfg, record)
        except Exception:
            pass

    out: dict[str, Any] = {"decision": final}
    if final not in ("allow", "auto_approve") or dry:
        out["reason"] = f"[agy-guard/{d.layer}] {d.reason}"
    return out


def _deadline_seconds() -> float:
    """Stay under the timeout registered in hooks.json (30 s; 60 s where a tunnel may wait for a click)."""
    try:
        return max(0.2, float(os.environ["AGY_GUARD_DEADLINE_S"]))
    except (KeyError, ValueError):
        return 55.0 if load_local_tunnel_config() is not None else 25.0


def _start_watchdog(seconds: float):
    """A hook that times out fails open. Answer "deny" ourselves shortly before that happens."""

    def expire(*_):
        msg = json.dumps({"decision": "deny", "reason": "[agy-guard/watchdog] check took too long; fail-closed. Simplify the command."})
        os.write(1, (msg + "\n").encode("utf-8"))
        os._exit(0)

    if hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGALRM, expire)
        signal.setitimer(signal.ITIMER_REAL, seconds)
        return lambda: signal.setitimer(signal.ITIMER_REAL, 0)
    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    return timer.cancel


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Agy Guard PreToolUse hook entrypoint")
    ap.add_argument("--check", help="check a command against deterministic layers")
    ap.add_argument("--cwd")
    ap.add_argument("--ws", action="append", default=[])
    ap.add_argument("--tool", default="run_command")
    ap.add_argument("--args", help="JSON args for non-run_command tools")
    ap.add_argument("--bypass-sandbox", action="store_true")
    ap.add_argument("--payload", help="JSON file with a full hook payload")
    ns = ap.parse_args(argv)

    if ns.check is not None or ns.args:
        args_obj = json.loads(ns.args) if ns.args else {"CommandLine": ns.check, "Cwd": ns.cwd, "BypassSandbox": ns.bypass_sandbox}
        payload = {
            "toolCall": {"name": ns.tool, "args": args_obj},
            "workspacePaths": ns.ws,
            "cwd": ns.cwd,
            "conversationId": "cli-check",
        }
        cfg, version, _ = load_policy(ns.ws)
        d, details = decide(payload, cfg, version, store=None, use_classifier=False)
        mapped = _map_output_decision(d, cfg.get("approval_mode", "auto_approve"))
        print(json.dumps({
            "decision": mapped,
            "raw_decision": d.decision,
            "layer": d.layer,
            "reason": d.reason,
            "category": d.category,
            "intent": d.intent,
            "bypass_sandbox": details.get("bypass_sandbox", False),
            "approval_mode": details.get("approval_mode"),
        }, ensure_ascii=False))
        return 0

    stop_watchdog = _start_watchdog(_deadline_seconds())
    if ns.payload:
        with open(ns.payload, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    else:
        raw = sys.stdin.read()
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as e:
            stop_watchdog()
            sys.stdout.write(json.dumps({"decision": "deny", "reason": f"[agy-guard/engine] invalid hook payload: {e}"}) + "\n")
            sys.stdout.flush()
            return 0
    out = run(payload)
    stop_watchdog()
    sys.stdout.write(json.dumps(out, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as e:  # absolutely fail closed with exit 0!
        sys.stdout.write(json.dumps({"decision": "deny", "reason": f"[agy-guard/engine] fatal: {type(e).__name__}: {str(e)[:200]}"}) + "\n")
        sys.stdout.flush()
        sys.exit(0)
