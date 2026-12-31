"""Zero-dependency config & TOML loader (Python 3.9+ compatible).

Uses stdlib `tomllib` on Python 3.11+ and falls back to a strict minimal TOML
parser on Python 3.9/3.10 so the guard runs out of the box with macOS's
system Python and zero third-party packages.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from typing import Any

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_POLICY = os.path.join(ROOT_DIR, "policy", "default.toml")
MACOS_POLICY = os.path.join(ROOT_DIR, "policy", "macos.toml")
USER_CONFIG_DIR = os.path.expanduser("~/.gemini/config/agy-guard")
USER_POLICY_TOML = os.path.join(USER_CONFIG_DIR, "policy.toml")
USER_RULES_JSON = os.path.join(USER_CONFIG_DIR, "rules.json")
STATE_DIR_DEFAULT = os.path.join(USER_CONFIG_DIR, "state")
AUDIT_DIR_DEFAULT = os.path.join(USER_CONFIG_DIR, "audit")
PAUSE_FLAG_DEFAULT = os.path.join(STATE_DIR_DEFAULT, "paused")

WS_POLICY_RELS = (
    os.path.join(".agents", "agy-guard.json"),
    os.path.join(".agents", "agy-guard.toml"),
    os.path.join(".agents", "agy-auto.toml"),
)
# A workspace file comes with the repository (or is written by the agent), so it may only make the
# policy stricter. Allow lists, exceptions and tool mappings are never read from it.
WS_TIGHTEN_ONLY = {
    "hard_deny": ("commands", "command_patterns", "raw_patterns", "network_commands"),
    "paths": ("credential", "system_write", "device"),
    "workspace": ("protected", "sensitive"),
    "tools": ("denied_hosts",),
}
CONSOLE_STATE_DEFAULT = os.path.join(STATE_DIR_DEFAULT, "console.json")
RULE_CHOICES = {
    "access_profile": ("relaxed", "strict"),
    "approval_mode": ("auto_approve", "strict-hook"),
    "mode": ("enforce", "dry-run"),
    "unknown_tool": ("classify", "deny", "allow"),
    "bypass_sandbox_policy": ("ask", "deny", "classify"),
    "pause_action": ("ask", "deny"),
}
RULE_LISTS = ("bypass_sandbox_allow_commands", "mcp_allow", "mcp_deny")
USER_MUTABLE_KEYS = {
    "access_profile",
    "approval_mode",
    "mode",
    "unknown_tool",
    "bypass_sandbox_policy",
    "bypass_sandbox_allow_commands",
    "pause_action",
    "mcp_allow",
    "mcp_deny",
    "hard_deny",
    "fast_allow",
    "paths",
    "workspace",
    "tools",
    "classifier",
    "escalation",
}


# --------------------------------------------------------------------------- minimal TOML parser (Py 3.9/3.10 fallback)
def _strip_toml_comment(line: str) -> str:
    in_dq = False
    in_sq = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if in_dq:
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == "#":
                return line[:i]
    return line


def _split_top_level(s: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_br = 0
    in_dq = False
    in_sq = False
    esc = False
    for ch in s:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if in_dq:
            buf.append(ch)
            if ch == "\\":
                esc = True
            elif ch == '"':
                in_dq = False
            continue
        if in_sq:
            buf.append(ch)
            if ch == "'":
                in_sq = False
            continue
        if ch == '"':
            in_dq = True
            buf.append(ch)
        elif ch == "'":
            in_sq = True
            buf.append(ch)
        elif ch == "[":
            depth_sq += 1
            buf.append(ch)
        elif ch == "]":
            depth_sq -= 1
            buf.append(ch)
        elif ch == "{":
            depth_br += 1
            buf.append(ch)
        elif ch == "}":
            depth_br -= 1
            buf.append(ch)
        elif ch == sep and depth_sq == 0 and depth_br == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def _parse_toml_string(val: str) -> str:
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        inner = val[1:-1]
        out: list[str] = []
        i = 0
        escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "b": "\b", "f": "\f"}
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in escapes:
                    out.append(escapes[nxt])
                    i += 2
                    continue
                if nxt == "u" and i + 5 < len(inner):
                    out.append(chr(int(inner[i + 2 : i + 6], 16)))
                    i += 6
                    continue
                if nxt == "U" and i + 9 < len(inner):
                    out.append(chr(int(inner[i + 2 : i + 10], 16)))
                    i += 10
                    continue
            out.append(ch)
            i += 1
        return "".join(out)
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    raise ValueError(f"invalid TOML string: {val!r}")


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        raise ValueError("empty TOML value")
    if val[0] in ('"', "'"):
        return _parse_toml_string(val)
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_value(p) for p in _split_top_level(inner, ",") if p.strip()]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        d: dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            if not item.strip():
                continue
            k, v = _split_top_level(item, "=")
            key = k.strip()
            if key and key[0] in ('"', "'"):
                key = _parse_toml_string(key)
            d[key] = _parse_toml_value(v)
        return d
    if re.fullmatch(r"[+-]?\d+", val):
        return int(val)
    if re.fullmatch(r"[+-]?\d+\.\d+", val):
        return float(val)
    raise ValueError(f"unsupported TOML value: {val!r}")


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    root: dict[str, Any] = {}
    cur = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = _strip_toml_comment(lines[i]).strip()
        i += 1
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            cur = root
            for part in sec.split("."):
                part = part.strip()
                if part and part[0] in ('"', "'"):
                    part = _parse_toml_string(part)
                cur = cur.setdefault(part, {})
            continue
        # Accumulate multi-line arrays / inline tables
        buf = line
        while i < len(lines):
            sq = 0
            br = 0
            in_dq = False
            in_sq = False
            esc = False
            for ch in buf:
                if esc:
                    esc = False
                    continue
                if in_dq:
                    if ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_dq = False
                elif in_sq:
                    if ch == "'":
                        in_sq = False
                else:
                    if ch == '"':
                        in_dq = True
                    elif ch == "'":
                        in_sq = True
                    elif ch == "[":
                        sq += 1
                    elif ch == "]":
                        sq -= 1
                    elif ch == "{":
                        br += 1
                    elif ch == "}":
                        br -= 1
            if sq <= 0 and br <= 0 and not in_dq and not in_sq:
                break
            nxt = _strip_toml_comment(lines[i]).strip()
            i += 1
            if nxt:
                buf += " " + nxt
        parts = _split_top_level(buf, "=")
        if len(parts) < 2:
            raise ValueError(f"invalid TOML line: {buf!r}")
        key = parts[0].strip()
        val_raw = "=".join(parts[1:]).strip()
        if key and key[0] in ('"', "'"):
            key = _parse_toml_string(key)
        cur[key] = _parse_toml_value(val_raw)
    return root


def load_toml_file(path: str) -> dict[str, Any]:
    with open(path, "rb") as fh:
        data = fh.read()
    try:
        import tomllib  # type: ignore[import-not-found]
        return tomllib.loads(data.decode("utf-8"))
    except ImportError:
        return _parse_toml_fallback(data.decode("utf-8"))


def load_structured_file(path: str) -> dict[str, Any]:
    if path.endswith(".json"):
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        if not isinstance(obj, dict):
            raise ValueError(f"{path}: root JSON value must be an object")
        return obj
    return load_toml_file(path)


def merge_policy(base: Any, layer: Any) -> Any:
    if isinstance(base, dict) and isinstance(layer, dict):
        out = dict(base)
        for k, v in layer.items():
            out[k] = merge_policy(base[k], v) if k in base else v
        return out
    if isinstance(base, list) and isinstance(layer, list):
        seen = {json.dumps(x, sort_keys=True) for x in base}
        return list(base) + [x for x in layer if json.dumps(x, sort_keys=True) not in seen]
    return layer


def _default_guard_settings() -> dict[str, Any]:
    return {
        # "relaxed" (default, 宽松日常): allow normal Antigravity read/write/access & dev commands,
        #   while ALWAYS enforcing Layer 1 hard-deny for system, credentials, persistence & destructive ops.
        # "strict" (严格沙盒): only fast-allow read-only/workspace-scoped ops; ask for everything else.
        "access_profile": "relaxed",
        # "auto_approve" (recommended: stay in Antigravity Auto mode, keep sandbox-exec!)
        # or "strict-hook" (upstream always-proceed mode: allow/deny + token approval)
        "approval_mode": "auto_approve",
        # Never silently yield to --dangerously-skip-permissions unless user opts in
        "honor_dangerously_skip_permissions": False,
        # When run_command sets BypassSandbox: true: "ask" | "classify" | "deny"
        "bypass_sandbox_policy": "ask",
        # Exact bare command prefixes allowed to bypass sandbox (empty by default for safety)
        "bypass_sandbox_allow_commands": [],
        # When paused via `agy-guard pause` or Web Console: "ask" | "deny"
        "pause_action": "ask",
        # MCP tool rules: "server/tool" or "server/*"
        "mcp_allow": [],
        "mcp_deny": [],
    }


def tighten_only(layer: dict[str, Any]) -> dict[str, Any]:
    """Keep only the parts of a workspace policy that add restrictions."""
    out: dict[str, Any] = {}
    for section, keys in WS_TIGHTEN_ONLY.items():
        src = layer.get(section)
        if not isinstance(src, dict):
            continue
        kept = {k: src[k] for k in keys if isinstance(src.get(k), list)}
        if kept:
            out[section] = kept
    if isinstance(layer.get("mcp_deny"), list):
        out["mcp_deny"] = [str(x) for x in layer["mcp_deny"]]
    return out


def load_policy(ws_roots: list[str], target_os: str | None = None) -> tuple[dict[str, Any], str, list[str]]:
    sources: list[str] = [DEFAULT_POLICY]
    cfg = load_toml_file(DEFAULT_POLICY)

    # Apply safe Agy Guard defaults (override upstream defaults that targeted old agy 1.1.27)
    cfg = merge_policy(cfg, _default_guard_settings())
    cfg.setdefault("cache", {})["dir"] = STATE_DIR_DEFAULT
    cfg.setdefault("audit", {})["dir"] = AUDIT_DIR_DEFAULT
    # Classifier is opt-in if user exports API key or configures local Ollama/llama.cpp;
    # in auto_approve mode, grey-zone calls fall back to native `ask` prompt instead of blocking!
    cfg.setdefault("classifier", {})["on_error"] = "ask"

    # Load macOS hardening overlay only when target OS is macOS (or forced for testing)
    effective_os = (target_os or sys.platform).lower()
    is_macos_target = effective_os in ("darwin", "macos")
    if is_macos_target or (target_os is None and os.environ.get("AGY_GUARD_FORCE_MACOS") == "1"):
        if os.path.exists(MACOS_POLICY):
            cfg = merge_policy(cfg, load_toml_file(MACOS_POLICY))
            sources.append(MACOS_POLICY)

    # User overlays (TOML + JSON managed by Web Console / CLI)
    user_policy_env = os.environ.get("AGY_GUARD_USER_POLICY", os.environ.get("AGY_AUTO_USER_POLICY", USER_POLICY_TOML))
    user_rules_env = os.environ.get("AGY_GUARD_USER_RULES", USER_RULES_JSON)
    extra_env = os.environ.get("AGY_GUARD_POLICY", os.environ.get("AGY_AUTO_POLICY"))

    for path in (user_policy_env, user_rules_env, extra_env):
        if path and os.path.exists(path):
            layer = load_structured_file(path)
            cfg = merge_policy(cfg, layer)
            sources.append(path)

    # Workspace overlays (restricted to additive safety/allow sections)
    for ws in ws_roots:
        for rel in WS_POLICY_RELS:
            p = os.path.join(ws, rel)
            if os.path.exists(p):
                layer = load_structured_file(p)
                cfg = merge_policy(cfg, tighten_only(layer))
                sources.append(p)

    # Environment overrides
    if os.environ.get("AGY_GUARD_DRY_RUN") == "1" or os.environ.get("AGY_AUTO_DRY_RUN") == "1":
        cfg["mode"] = "dry-run"
    if os.environ.get("AGY_GUARD_APPROVAL_MODE") in ("auto_approve", "strict-hook"):
        cfg["approval_mode"] = os.environ["AGY_GUARD_APPROVAL_MODE"]
    ep = os.environ.get("AGY_GUARD_CLASSIFIER_ENDPOINT") or os.environ.get("AGY_AUTO_CLASSIFIER_ENDPOINT")
    if ep:
        cfg.setdefault("classifier", {})["endpoint"] = ep

    version_hash = hashlib.sha256(json.dumps(cfg, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:12]
    version = f"guard-{cfg.get('version', '1')}-{version_hash}"
    return cfg, version, sources


def get_pause_flag_path(cfg: dict[str, Any] | None = None) -> str:
    env = os.environ.get("AGY_GUARD_PAUSE_FLAG")
    if env:
        return env
    state_dir = os.environ.get("AGY_GUARD_STATE_DIR") or os.environ.get("AGY_AUTO_STATE_DIR")
    if state_dir:
        return os.path.join(os.path.expanduser(state_dir), "paused")
    if cfg and cfg.get("cache", {}).get("dir"):
        return os.path.join(os.path.expanduser(cfg["cache"]["dir"]), "paused")
    return PAUSE_FLAG_DEFAULT


def is_paused(cfg: dict[str, Any] | None = None) -> bool:
    return os.path.exists(get_pause_flag_path(cfg))


def load_user_rules(path: str | None = None) -> dict[str, Any]:
    target = path or os.environ.get("AGY_GUARD_USER_RULES", USER_RULES_JSON)
    if not os.path.exists(target):
        return {
            "access_profile": "relaxed",
            "approval_mode": "auto_approve",
            "mode": "enforce",
            "bypass_sandbox_policy": "ask",
            "bypass_sandbox_allow_commands": [],
            "pause_action": "ask",
            "mcp_allow": [],
            "mcp_deny": [],
            "hard_deny": {"commands": []},
            "fast_allow": {"readonly": [], "allowed_domains": []},
        }
    return load_structured_file(target)


def write_private_file(target: str, text: str) -> str:
    """Atomically replace `target`; the content is never readable by other users, not even briefly."""
    os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
    tmp = f"{target}.tmp.{os.getpid()}.{os.urandom(4).hex()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


def validate_user_rules(rules: dict[str, Any]) -> None:
    """Reject values the engine could not use: a malformed file would block every tool call."""
    for key, choices in RULE_CHOICES.items():
        if key in rules and rules[key] not in choices:
            raise ValueError(f"{key} 只能是 {' / '.join(choices)}")

    def check_list(name: str, value: Any) -> None:
        if not isinstance(value, list) or len(value) > 500:
            raise ValueError(f"{name} 必须是列表，且不超过 500 项")
        for item in value:
            if not isinstance(item, str) or len(item) > 300 or re.search(r"[\x00-\x1f]", item):
                raise ValueError(f"{name} 里有无效的条目")

    for key in RULE_LISTS:
        if key in rules:
            check_list(key, rules[key])
    for section in ("hard_deny", "fast_allow", "paths", "workspace", "tools", "classifier", "escalation"):
        if section in rules and not isinstance(rules[section], dict):
            raise ValueError(f"{section} 必须是对象")
    for section, keys in (("hard_deny", ("commands",)), ("fast_allow", ("readonly", "allowed_domains"))):
        for key in keys:
            if key in (rules.get(section) or {}):
                check_list(f"{section}.{key}", rules[section][key])


def update_user_rules(patch: dict[str, Any], path: str | None = None) -> str:
    """Apply a partial change. Keys the console does not show (paths, classifier, ...) are kept."""
    current = load_user_rules(path)
    for key, value in patch.items():
        if key not in USER_MUTABLE_KEYS:
            continue
        if isinstance(value, dict) and isinstance(current.get(key), dict):
            current[key] = {**current[key], **value}
        else:
            current[key] = value
    return save_user_rules(current, path)


def save_user_rules(rules: dict[str, Any], path: str | None = None) -> str:
    """Validate and save user rules JSON with atomic replace and 0600 permissions."""
    target = path or os.environ.get("AGY_GUARD_USER_RULES", USER_RULES_JSON)
    filtered = {k: v for k, v in rules.items() if k in USER_MUTABLE_KEYS}
    validate_user_rules(filtered)
    return write_private_file(target, json.dumps(filtered, indent=2, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- running console
def console_state_path() -> str:
    state_dir = os.environ.get("AGY_GUARD_STATE_DIR") or os.environ.get("AGY_AUTO_STATE_DIR")
    return os.path.join(os.path.expanduser(state_dir), "console.json") if state_dir else CONSOLE_STATE_DEFAULT


def read_console_state() -> dict[str, Any]:
    try:
        with open(console_state_path(), "r", encoding="utf-8") as fh:
            obj = json.load(fh)
        return obj if isinstance(obj, dict) else {}
    except (OSError, ValueError):
        return {}
