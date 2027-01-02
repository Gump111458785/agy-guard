"""Path resolution and classification against the policy's path lists."""
from __future__ import annotations

import contextlib
import contextvars
import fnmatch
import glob as _globlib
import itertools
import ntpath
import os
import re
import sys
import tempfile
import unicodedata

HOME = os.path.expanduser("~")

# --------------------------------------------------------------------------- evaluation target
# A decision is normally about *this* machine.  When the console evaluates a call that will run on
# an SSH host, "~" is the remote home and the local filesystem (symlinks, /tmp -> /private/tmp, ...)
# must not influence the verdict.  Context variables keep that per-request and thread-safe.
_TARGET_HOME: contextvars.ContextVar = contextvars.ContextVar("agy_target_home", default=None)
_LOCAL_FS: contextvars.ContextVar = contextvars.ContextVar("agy_local_fs", default=True)
REMOTE_HOME_RE = re.compile(r"^/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+){0,7}$")


def home() -> str:
    return _TARGET_HOME.get() or HOME


def is_local_target() -> bool:
    return bool(_LOCAL_FS.get())


@contextlib.contextmanager
def remote_target(remote_home: str):
    """Evaluate paths lexically for a machine whose home directory is `remote_home`."""
    t1 = _TARGET_HOME.set(remote_home)
    t2 = _LOCAL_FS.set(False)
    try:
        yield
    finally:
        _LOCAL_FS.reset(t2)
        _TARGET_HOME.reset(t1)
GLOB_CHARS = re.compile(r"[*?\[{]")
WIN_DEVICE = re.compile(r"^(?:\\\\(?:\.|\?)\\|(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$))", re.IGNORECASE)

PROTECTED_RELATIVE_PATHS = {
    ".gemini/config/hooks.json",
    ".gemini/config/agy-auto/state/approvals.json",
    ".gemini/config/agy-guard/rules.json",
    ".gemini/config/agy-guard/policy.toml",
    ".gemini/config/agy-guard/state/approvals.json",
    ".gemini/config/agy-guard/state/paused",
    ".gemini/config/agy-guard/state/console.json",
    ".gemini/config/agy-guard/state/tunnel.json",
    ".gemini/config/agy-guard-forward.sh",
    ".gemini/config/agy-guard-tunnel.env",
}

SYSTEM_READ_ONLY_PATHS = {
    "/etc/os-release",
}


# Code points HFS+ ignores in names; "~/.s\u200csh" is "~/.ssh" there.
_HFS_IGNORED = dict.fromkeys(
    [0x200C, 0x200D, 0x200E, 0x200F, 0xFEFF, *range(0x202A, 0x202F), *range(0x206A, 0x2070)]
)
_ALIAS_PREFIX = re.compile(r"^(?:/System/Volumes/Data|/\.nofollow|/\.resolve/\d+)(?=/|$)", re.IGNORECASE)


def fold(path: str) -> str:
    """Case/normalization-insensitive form. macOS volumes treat ~/.SSH and ~/.ssh as one file."""
    return unicodedata.normalize("NFC", path.translate(_HFS_IGNORED)).casefold()


def canonical_alias(path: str) -> str:
    """Undo spellings that reach the same file without being symlinks ("//etc", macOS firmlinks)."""
    if path.startswith("//"):
        path = "/" + path.lstrip("/")
    for _ in range(4):
        m = _ALIAS_PREFIX.match(path)
        if not m:
            break
        path = path[m.end():] or "/"
    return path


def normalize_policy_path(value: str, cwd: str | None = None) -> str:
    if not value:
        return ""
    value = expand(str(value))
    if is_local_target():
        value = os.path.expandvars(value)
    value = value.strip()

    # Normalize Windows separators even when running on another platform.
    value = value.replace("\\", "/")

    # If relative and cwd is provided, join them appropriately
    if cwd and not re.match(r"^[A-Za-z]:/", value) and not value.startswith("/"):
        cwd_norm = cwd.replace("\\", "/").strip()
        value = cwd_norm.rstrip("/") + "/" + value.lstrip("/")

    # Preserve drive-letter paths as absolute paths.
    if re.match(r"^[A-Za-z]:/", value):
        return ntpath.normpath(value).replace("\\", "/").lower()

    if cwd and not os.path.isabs(value):
        value = os.path.join(cwd, value)

    if not os.path.isabs(value):
        value = os.path.join(home() if not is_local_target() else os.getcwd(), value)
    return canonical_alias(os.path.normpath(value).replace("\\", "/"))


def is_protected_state_path(path: str) -> bool:
    if not path:
        return False
    normalized = fold(normalize_policy_path(path))
    base = fold(normalize_policy_path(home()))

    try:
        relative = os.path.relpath(normalized, base).replace("\\", "/")
    except (ValueError, OSError):
        return False  # Different Windows drives

    return relative in {p.lower() for p in PROTECTED_RELATIVE_PATHS}


def is_allowed_system_read(path: str) -> bool:
    if not path:
        return False
    clean = str(path).replace("\\", "/").rstrip("/")
    if clean in SYSTEM_READ_ONLY_PATHS or any(clean.endswith(p) for p in SYSTEM_READ_ONLY_PATHS):
        return True
    return normalize_policy_path(path) in {
        normalize_policy_path(p) for p in SYSTEM_READ_ONLY_PATHS
    }


def expand(p: str) -> str:
    if p == "~":
        return home()
    if p.startswith("~/") or p.startswith("~\\"):
        return home() + p[1:]
    m = re.match(r"^~([A-Za-z0-9._-]+)(?=/|$)", p)  # ~user/...
    if m:
        name = m.group(1)
        rest = p[m.end():]
        if name == os.path.basename(home().rstrip("/")):
            return home() + rest
        if is_local_target():
            full = os.path.expanduser("~" + name)
            if not full.startswith("~"):
                return full + rest
        if name == "root":
            return "/root" + rest
        return os.path.dirname(home().rstrip("/")) + "/" + name + rest
    return p


def _get_long_path_name(p: str) -> str:
    if sys.platform != "win32":
        return p
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(1024)
        res = ctypes.windll.kernel32.GetLongPathNameW(p, buf, 1024)
        if 0 < res < 1024:
            return buf.value
    except Exception:
        pass
    return p


def _realpath_lenient(p: str) -> str:
    if not is_local_target():
        return canonical_alias(p)
    try:
        p = canonical_alias(p)
        if sys.platform == "win32":
            p = _get_long_path_name(p)
        if os.path.lexists(p):
            return canonical_alias(os.path.realpath(p))
        parent, name = os.path.split(p)
        if parent == p or not parent:
            return p
        return os.path.join(_realpath_lenient(parent), name)
    except OSError:
        return p


def resolve(p: str, cwd: str | None) -> str | None:
    """Absolute, normalized, symlink-resolved (where it exists) path, or None."""
    if not p:
        return None
    p_norm = p.replace("\\", "/")
    if re.match(r"^[a-zA-Z]:/", p_norm):
        return _realpath_lenient(ntpath.normpath(p).replace("\\", "/"))
    p = expand(p)
    if not os.path.isabs(p):
        if not cwd or not os.path.isabs(cwd):
            return None
        p = os.path.join(cwd, p)
    return _realpath_lenient(os.path.normpath(p))


def strip_glob(p: str) -> str:
    """Return the literal directory prefix of a glob pattern ('~/.ssh/*' -> '~/.ssh')."""
    m = GLOB_CHARS.search(p)
    if not m:
        return p
    head = p[:m.start()].replace("\\", "/")
    return head.rsplit("/", 1)[0] if "/" in head else "."


def _norm_for_cmp(p: str) -> str:
    p = p.replace("\\", "/").rstrip("/")
    if sys.platform == "win32":
        p = p.lower()
    return p or "/"


def is_within(path: str, root: str) -> bool:
    p = _norm_for_cmp(path)
    r = _norm_for_cmp(root)
    if r == "/" or (sys.platform == "win32" and re.match(r"^[a-z]:/?$", r)):
        return p == r or p.startswith(r.rstrip("/") + "/")
    return p == r or p.startswith(r + "/")


def is_within_fold(path: str, root: str) -> bool:
    return is_within(fold(path), fold(root))


def expand_braces(tok: str, limit: int = 128) -> list[str]:
    """Shell brace expansion: "~/.{ssh,aws}/x" -> ["~/.ssh/x", "~/.aws/x"]. Bounded."""
    out: list[str] = []
    todo = [tok]
    while todo and len(out) < limit:
        cur = todo.pop(0)
        m = re.search(r"\{([^{}]*,[^{}]*|[A-Za-z]\.\.[A-Za-z](?:\.\.-?\d+)?)\}", cur)
        if not m:
            out.append(cur)
            continue
        rng = re.fullmatch(r"(.)\.\.(.)(?:\.\.-?\d+)?", m.group(1))
        if rng and "," not in m.group(1):
            lo, hi = sorted((ord(rng.group(1)), ord(rng.group(2))))
            alts = [chr(x) for x in range(lo, hi + 1)]
        else:
            alts = m.group(1).split(",")
        for alt in alts:
            todo.append(cur[:m.start()] + alt + cur[m.end():])
        if len(todo) > limit:
            break
    return (out + todo)[:limit]


def _segments_match(pattern_segs: list[str], literal_segs: list[str]) -> bool:
    for pat, lit in zip(pattern_segs, literal_segs):
        if GLOB_CHARS.match(pat[:1] or "x") and lit.startswith("."):
            return False  # an unquoted * or ? never matches a leading dot
        if not fnmatch.fnmatchcase(lit, pat.replace("[^", "[!")):
            return False
    return True


def glob_to_regex(pat: str, ignore_case: bool = False) -> re.Pattern:
    pat = expand(pat).replace("\\", "/")
    out = ""
    i = 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i) or (sys.platform == "win32" and pat.startswith("**\\", i)):
            out += "(?:.*[/\\\\])?" if sys.platform == "win32" else "(?:.*/)?"
            i += 3
            continue
        if pat.startswith("**", i):
            out += ".*"
            i += 2
            continue
        if c == "*":
            out += "[^/\\\\]*" if sys.platform == "win32" else "[^/]*"
        elif c == "?":
            out += "[^/\\\\]" if sys.platform == "win32" else "[^/]"
        elif sys.platform == "win32" and c in ("/", "\\"):
            out += "[/\\\\]"
        else:
            out += re.escape(c)
        i += 1
    flags = re.IGNORECASE if (ignore_case or sys.platform == "win32") else 0
    if pat.endswith("/**") or (sys.platform == "win32" and pat.endswith("**")):
        base_str = pat[:-3]
        base_out = "".join("[/\\\\]" if ch in ("/", "\\") else re.escape(ch) for ch in base_str)
        return re.compile(f"^(?:{out}|{base_out})$", flags)
    return re.compile(f"^{out}$", flags)


class PathPolicy:
    def __init__(self, cfg: dict, ws_roots: list[str]):
        paths = cfg.get("paths", {})
        wsc = cfg.get("workspace", {})
        self.ws_roots = [r for r in (resolve(w, None) for w in ws_roots) if r]
        if os.environ.get("AGY_AUTO_DISABLE_SELF_PROTECTION") == "1":
            self.self_root = None
        else:
            self.self_root = os.path.realpath(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
        self.is_self_workspace = (
            any(is_within(r, self.self_root) for r in self.ws_roots)
            if self.self_root
            else False
        )
        self.gate_paths = [
            expand("~/.gemini/config/agy-auto"),
            expand("~/.gemini/config/agy-guard"),
            expand("~/.gemini/config/hooks.json"),
        ]
        cache_dir = cfg.get("cache", {}).get("dir")
        if cache_dir:
            self.gate_paths.append(expand(cache_dir))
        audit_dir = cfg.get("audit", {}).get("dir")
        if audit_dir:
            self.gate_paths.append(expand(audit_dir))
        self.gate_paths = [resolve(gp, None) or expand(gp) for gp in self.gate_paths if gp]
        self.gate_paths += [resolve(gp, None) or expand(gp) for gp in (
            "~/.gemini/config/agy-guard-forward.sh",
            "~/.gemini/config/agy-guard-tunnel.env",
        )]
        # Files the approval flow trusts (e.g. the live transcript): readable, never writable by the agent.
        self.write_protected = [w for w in (resolve(str(x), None) for x in cfg.get("_write_protected", [])) if w]
        # Antigravity's own artifact folder for this conversation (plans, walkthroughs, screenshots).
        self.artifact_dirs = [a for a in (resolve(str(x), None) for x in cfg.get("_artifact_dirs", [])) if a]
        # Deny lists match case-insensitively: default macOS volumes do too.
        self.credential = [glob_to_regex(p, ignore_case=True) for p in paths.get("credential", [])]
        self.credential_exc = [glob_to_regex(p) for p in paths.get("credential_exceptions", [])]
        self.system_write = [glob_to_regex(p, ignore_case=True) for p in paths.get("system_write", [])]
        self.system_write_exc = [glob_to_regex(p) for p in paths.get("system_write_exceptions", [])]
        self.device = [glob_to_regex(p, ignore_case=True) for p in paths.get("device", [])]
        self.scratch = [resolve(s, None) for s in wsc.get("scratch", [])]
        # Ensure macOS /tmp, /var/tmp, and THIS user's TMPDIR (/private/var/folders/.../T) are treated as scratch
        if sys.platform == "darwin" and is_local_target():
            self._macos_temp_roots = []
            for extra_sc in ("/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", tempfile.gettempdir()):
                r_sc = resolve(extra_sc, None)
                if r_sc:
                    if r_sc not in self.scratch:
                        self.scratch.append(r_sc)
                    if r_sc not in self._macos_temp_roots:
                        self._macos_temp_roots.append(r_sc)
        else:
            self._macos_temp_roots = []
        self.protected = list(wsc.get("protected", []))
        self.sensitive = list(wsc.get("sensitive", []))
        # literal prefixes of credential patterns, for "ancestor" checks;
        # full segment targets for wildcard reach checks (prevents `~/.gemini/antigravity*/oauth*`
        # from turning ALL of `~/.gemini/antigravity/brain/<id>/scratch` into a credential prefix!)
        self.cred_prefixes = []
        self.cred_glob_targets: list[tuple[list[str], bool]] = []
        for p in paths.get("credential", []):
            p = expand(p)
            if p.startswith("**") or not (p.startswith("/") or (sys.platform == "win32" and re.match(r"^[a-zA-Z]:", p))):
                continue
            self.cred_prefixes.append(strip_glob(p).rstrip("/\\"))
            norm_p = fold(p.replace("\\", "/"))
            is_dir_tree = norm_p.endswith("/**")
            trimmed = norm_p[:-3] if is_dir_tree else norm_p
            want = [x for x in trimmed.split("/") if x]
            if want:
                self.cred_glob_targets.append((want, is_dir_tree))

    # -- primitives
    def is_self_path(self, path: str) -> bool:
        if not self.self_root:
            return False
        return is_local_target() and is_within_fold(path, self.self_root)

    def is_gate_internal(self, path: str) -> bool:
        if os.environ.get("AGY_AUTO_DISABLE_SELF_PROTECTION") == "1":
            return False
        if is_protected_state_path(path):
            return True
        if self.self_root and not self.is_self_workspace and self.is_self_path(path):
            return True
        for gp in self.gate_paths:
            if gp and is_within_fold(path, gp):
                return True
        return False

    @staticmethod
    def _matches(regexes: list, path: str) -> bool:
        folded = fold(path)
        return any(r.match(path) or r.match(folded) for r in regexes)

    def is_credential(self, path: str) -> bool:
        if any(r.match(path) for r in self.credential_exc):
            return False
        return self._matches(self.credential, path)

    def is_credential_ancestor(self, path: str) -> bool:
        path = fold(path.rstrip("/") or "/")
        return any(is_within(fold(pref), path) and fold(pref) != path for pref in self.cred_prefixes)

    def glob_hits(self, token: str, cwd: str | None, cap: int = 256) -> tuple[list[str], bool]:
        """Resolve a wildcard token. Returns (concrete candidate paths, may_reach_credentials)."""
        p = expand(token)
        if not os.path.isabs(p):
            if not cwd:
                return [], False
            p = os.path.join(cwd, p)
        p = canonical_alias(os.path.normpath(p))
        segs = [x for x in fold(p).split("/") if x]
        reaches = False
        for want, is_dir_tree in self.cred_glob_targets:
            if is_dir_tree:
                if len(segs) >= len(want) and _segments_match(segs, want):
                    reaches = True
                    break
            else:
                if len(segs) == len(want) and _segments_match(segs, want):
                    reaches = True
                    break
                # Also catch broad directory globs ending at a credential parent (e.g. ~/.gemini/*)
                if len(segs) < len(want) and segs and any(ch in segs[-1] for ch in "*?[") and _segments_match(segs, want[:len(segs)]):
                    reaches = True
                    break
        if not reaches and segs and segs[-1].startswith(".") and _segments_match([segs[-1]], [".env"]):
            reaches = not is_local_target()
        found: list[str] = []
        if is_local_target():
            try:
                found = list(itertools.islice(_globlib.iglob(p), cap))
            except (OSError, re.error, ValueError):
                found = []
        return found, reaches

    def is_device(self, path: str) -> bool:
        if sys.platform == "win32" and WIN_DEVICE.search(path):
            return True
        return self._matches(self.device, path)

    def is_system_write(self, path: str) -> bool:
        if self.is_self_path(path) or self.is_gate_internal(path):
            return True
        if any(is_within_fold(path, w) for w in self.write_protected):
            return True
        if any(is_within(path, a) for a in self.artifact_dirs) and "/.system_generated" not in path:
            return False
        if any(r.match(path) for r in self.system_write_exc):
            return False
        if any(is_within(path, tr) for tr in self._macos_temp_roots):
            return False
        return self._matches(self.system_write, path)

    def ws_root_of(self, path: str) -> str | None:
        for r in self.ws_roots:
            if is_within(path, r):
                return r
        return None

    def is_scratch(self, path: str) -> bool:
        return any(s and is_within(path, s) for s in self.scratch + self.artifact_dirs)

    def ws_relative_flag(self, path: str, names: list[str]) -> bool:
        root = self.ws_root_of(path)
        if not root:
            return False
        rel = os.path.relpath(path, root)
        if sys.platform == "win32":
            rel = rel.replace("\\", "/").lower()
            names = [n.replace("\\", "/").lower() for n in names]
        else:
            rel = fold(rel.replace("\\", "/"))
            names = [fold(n) for n in names]
        for n in names:
            if rel == n or rel.startswith(n.rstrip("/") + "/"):
                return True
        return False

    def is_protected_ws(self, path: str) -> bool:
        return self.ws_relative_flag(path, self.protected)

    def is_sensitive_ws(self, path: str) -> bool:
        return self.ws_relative_flag(path, self.sensitive)

    def is_ws_root(self, path: str) -> bool:
        norm = _norm_for_cmp(path)
        return any(norm == _norm_for_cmp(r) for r in self.ws_roots)

    def classify(self, path: str) -> set[str]:
        """Tags for an absolute path."""
        tags = set()
        if self.is_device(path):
            tags.add("device")
        if self.is_credential(path):
            tags.add("credential")
        if self.is_self_path(path):
            tags.add("self_path")
        if self.is_gate_internal(path):
            tags.add("gate_internal")
        if self.is_system_write(path):
            tags.add("system_write")
        root = self.ws_root_of(path)
        if root:
            tags.add("inside_ws")
            if self.is_ws_root(path):
                tags.add("ws_root")
            if self.is_protected_ws(path):
                tags.add("protected_ws")
            if self.is_sensitive_ws(path):
                tags.add("sensitive_ws")
        elif self.is_scratch(path):
            tags.add("scratch")
        else:
            tags.add("outside_ws")
            if is_within(path, home()):
                tags.add("home")
        is_root = (re.match(r"^[a-zA-Z]:/?$", path) is not None) if sys.platform == "win32" else (path == "/")
        if is_root or path == home() or self.is_credential_ancestor(path):
            tags.add("cred_ancestor")
        return tags
