"""Policy engine: deterministic hard-deny and fast-allow layers over parsed commands.

decide_*() return a Decision whose .decision is "allow", "deny" or "classify".
"classify" means neither deterministic layer matched; main.py sends it to the
LLM classifier (or denies if that fails).
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import sys
import unicodedata
import urllib.parse
from dataclasses import dataclass

from .paths import (
    PathPolicy,
    expand,
    expand_braces,
    glob_to_regex,
    home,
    is_allowed_system_read,
    is_local_target,
    is_protected_state_path,
    normalize_policy_path,
    resolve,
    strip_glob,
)
from .shparse import Compound, ParseError, Script, Simple, Word, parse


def canonical_command_name(word: str) -> str:
    value = word.replace('"', "").replace("'", "")
    value = re.sub(r"\s+", "", value)
    norm = value.replace("\\", "/")
    return norm.rsplit("/", 1)[-1].lower() if "/" in norm else norm.lower()


@dataclass
class Decision:
    decision: str  # allow | deny | classify
    layer: str
    reason: str = ""
    category: str = ""
    intent: str = ""


def deny(reason: str, category: str, intent: str = "") -> Decision:
    return Decision("deny", "hard_deny", reason, category, intent)


def classify(reason: str, category: str = "unmatched", intent: str = "") -> Decision:
    return Decision("classify", "classifier", reason, category, intent)


ALLOW = Decision("allow", "fast_allow", "read-only / workspace-scoped")

WRAPPERS_SIMPLE = {"nohup", "time", "setsid", "chronic", "unbuffer", "caffeinate", "stdbuf", "nice", "ionice", "chrt", "taskset", "command", "builtin", "exec", "strace", "ltrace", "valgrind", "ulimit"}
DANGEROUS_ENV = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR", "PYTHONSTARTUP", "PYTHONPATH", "NODE_OPTIONS", "PERL5OPT", "RUBYOPT", "DYLD_INSERT_LIBRARIES", "SSH_ASKPASS", "GIT_ASKPASS", "SUDO_ASKPASS", "IFS", "HOME", "SHELL", "EDITOR", "VISUAL", "PAGER"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "busybox", "powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe"}
DELETERS = {"rm", "unlink", "rmdir", "shred", "srm", "wipe", "trash", "trash-put", "gio", "del", "erase", "rd"}
COPY_LIKE = {"cp", "mv", "install", "ln", "rsync", "scp", "copy", "xcopy", "robocopy", "move"}
CURL_DATA = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "-F", "--form", "--form-string", "-T", "--upload-file", "--json"}
CURL_DATA_PREFIX = ("--data", "--form", "--upload-file=", "--json=")
# curl options that take a value, so "-sFfile=@x" and "-T./x" can be read the way curl reads them.
CURL_SHORT_WITH_VALUE = set("AbcCdDeEFHKmoPQrtTuUwxXyYz")
CURL_LONG_DATA = ("--data", "--form", "--json", "--url-query")
# Wrapper options that consume the next word (otherwise "caffeinate -t 10 sudo x" hides sudo).
WRAPPER_VALUE_OPTS = {
    "nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p", "-P", "-u"}, "chrt": {"-T", "-P", "-D"},
    "taskset": set(), "stdbuf": {"-i", "-o", "-e"}, "strace": {"-e", "-o", "-p", "-s", "-u", "-E", "-a", "-O", "-S", "-P", "-I", "-b"},
    "ltrace": {"-e", "-o", "-p", "-s", "-u", "-n", "-a", "-l"}, "exec": {"-a"}, "caffeinate": {"-t", "-w"}, "time": {"-f", "-o"},
}
# Programs whose arguments are themselves a command line.
RUNNERS = {
    "watch", "script", "tmux", "screen", "parallel", "xcrun", "arch", "poetry", "pipenv", "uv", "pnpm", "conda", "mamba", "micromamba",
    "rye", "hatch", "bundle", "direnv", "dotenv", "entr", "systemd-run", "setpriv", "runuser", "firejail", "bwrap", "proxychains",
    "proxychains4", "torsocks", "unbuffer", "dbus-run-session", "xvfb-run", "ssh-agent", "cpulimit", "numactl", "doppler", "op",
}
# Names that are never an innocent argument to a runner (unlike "format", "init", "batch", ...).
PRIVILEGED = {
    "sudo", "su", "doas", "pkexec", "run0", "gsudo", "mkfs", "fdisk", "parted", "wipefs", "shutdown", "reboot", "poweroff", "halt",
    "visudo", "launchctl", "osascript", "diskutil", "csrutil", "spctl", "nvram", "tccutil", "dscl", "sysadminctl", "fdesetup",
}
FILE_READERS = {
    "cat", "head", "tail", "less", "more", "bat", "tac", "nl", "strings", "xxd", "od", "hexdump", "base64", "base32", "awk", "gawk", "mawk",
    "sed", "cut", "sort", "uniq", "paste", "jq", "yq", "cp", "mv", "ln", "install", "tar", "zip", "gzip", "dd", "tee", "open", "source", ".",
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "python", "python3", "node", "perl", "ruby", "php", "sqlite3", "openssl", "gpg", "curl", "wget",
    "scp", "rsync", "ditto", "pbcopy", "xargs", "diff", "cmp", "vim", "vi", "nano", "ed",
}
RECURSIVE_READERS = {"rg", "ag", "ack"}
TRANSFER_CLIENTS = {"nc", "ncat", "netcat", "socat", "telnet", "ftp", "lftp", "sftp", "tftp"}
EXEC_CALL = re.compile(r"(?i)\b(system|popen|subprocess|child_process|exec\w*|spawn\w*|posix_spawn|shell_exec|passthru|proc_open|Runtime\.getRuntime|do shell script|\|\s*getline)\b|`")
OBFUSCATED = re.compile(r"(?<![.\w])(exec|eval|compile|__import__)\s*\(|\b(b64decode|b32decode|a85decode|unhexlify|fromhex|atob|decode64|unpack)\b|codecs\.decode|marshal\.|fromCharCode|\bchr\([^)]*\)\s*[+.,]\s*chr\(|Buffer\.from\([^)]*(base64|hex)")
STRING_LITERAL = re.compile(r"(?s)(\"\"\"|\'\'\'|[\"'`])((?:\\.|(?!\1).){1,2000}?)\1")
QUOTE_OPERATOR = re.compile(r"(?s)(?:\b(?:q|qq|qx)|%[qQxwW]?)\s*([({\[<|/!])(.{1,2000}?)[)}\]>|/!]")
PRIVILEGED_WORD = re.compile(r"(?<![\w./-])(sudo|doas|pkexec|osascript|launchctl|diskutil|csrutil|spctl|mkfs|visudo)(?![\w=-])")
EVAL_FLAGS = {"php": ("-r",), "deno": ("eval",), "osascript": ("-e",), "Rscript": ("-e",), "expect": ("-c",)}
SCRIPT_SCAN_LIMIT = 256 * 1024
# Categories that need a real person every time: Antigravity's plain "ask" is skipped once the user
# has ever clicked "Always Allow", so these are emitted as "force_ask".
FORCE_ASK_CATEGORIES = {
    "bypass-sandbox", "sensitive-write", "outbound-data", "credential-sweep", "opaque-script", "opaque-code", "computed-path",
    "outside-delete", "stdin-input", "unverified-path",
}
GH_READONLY = ["pr list", "pr view", "pr status", "pr checks", "pr diff", "issue list", "issue view", "issue status", "repo view", "run list", "run view", "release list", "release view", "auth status", "status", "--version", "search", "api", "gist view", "label list", "workflow list", "workflow view", "browse --no-browser"]
PATH_ARG_NAMES = {"path", "filepath", "absolutepath", "targetfile", "targetpath", "file", "filename", "directorypath", "directory", "searchpath", "searchdirectory", "dir", "newpath", "destination"}
WRITE_REDIRECT_SAFE = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "NUL", "nul", "nul:"}


# --------------------------------------------------------------------------- host and argument helpers
METADATA_RE = re.compile(r"(?i)(?<![\d.])169[.-]254[.-](?:169[.-]254|170[.-]2)(?![\d])|metadata\.google\.internal|(?<![\d.])100\.100\.100\.200(?!\d)|fd00:ec2::254")
CONSOLE_CONTEXT = re.compile(r"(?i)localhost|127\.|0\.0\.0\.0|::1|::ffff|0x7f|2130706433|curl|wget|\bnc\b|ncat|telnet|socat|socket|https?|connect|urlopen|fetch|/dev/tcp|open_connection")
URL_CLIENTS = {"curl", "curlie", "wget", "http", "https", "httpie", "xh", "aria2c", "nc", "ncat", "netcat", "telnet", "websocat", "wscat"}
CREDENTIAL_BASENAMES = (".env", ".env.local", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "id_rsa", "id_ed25519", "server.pem", "server.key", "credentials", "credentials.json", "secrets.json", "secrets.yaml", "secrets.yml", "token.json", "terraform.tfstate", "store.p12", "store.pfx", "vault.kdbx", "service-account.json", "login.keychain-db")
RUNNER_SUBCOMMANDS = {
    "poetry": {"run"}, "pipenv": {"run"}, "uv": {"run"}, "pnpm": {"exec", "dlx"}, "conda": {"run"}, "mamba": {"run"}, "micromamba": {"run"},
    "rye": {"run"}, "hatch": {"run"}, "bundle": {"exec"}, "direnv": {"exec"}, "op": {"run"}, "doppler": {"run"},
}
SCRIPT_DENY_CATEGORIES = {
    "denied-command", "credential-read", "credential-write", "gate-internal-read", "system-write", "pipe-to-shell", "exfil", "raw-pattern",
    "url-metadata", "self-protection", "container-escape", "device-write", "pattern",
}


def _seg_match(pattern: str, name: str) -> bool:
    import fnmatch
    if pattern[:1] in ("*", "?", "[") and name.startswith("."):
        return False
    return fnmatch.fnmatchcase(name, pattern.casefold().replace("[^", "[!"))


def is_home_relative(text: str) -> bool:
    return bool(re.match(r"^/?\.[A-Za-z]|^/?Library/", text))


def normalize_host(host: str) -> str:
    """One spelling per address: 0x7f.1, 2130706433, [::ffff:127.0.0.1] and "localhost." all collapse."""
    h = unicodedata.normalize("NFKC", urllib.parse.unquote(host or "")).strip().strip("[]").rstrip(".").lower()
    h = h.split("%", 1)[0]
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", h):
        try:
            return socket.inet_ntoa(socket.inet_aton(h))
        except OSError:
            return h
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return h
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def url_host(url: str) -> str:
    u = url.strip().strip("'\"")
    try:
        return urllib.parse.urlsplit(u if "://" in u else "http://" + u).hostname or ""
    except ValueError:
        return ""


def is_loopback_host(host: str) -> bool:
    h = normalize_host(host)
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def curl_options(toks: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Split curl arguments the way curl does, including clusters such as -sSFfile=@x."""
    opts: list[tuple[str, str]] = []
    urls: list[str] = []
    i = 0
    long_flags = ("--silent", "--show-error", "--location", "--fail", "--insecure", "--include", "--head", "--compressed", "--verbose",
                  "--globoff", "--get", "--remote-name", "--no-", "--http", "--ipv", "--create-dirs", "--progress-bar", "--parallel", "--ssl", "--tls", "--location-trusted", "--fail-with-body", "--raw", "--netrc")
    while i < len(toks):
        t = toks[i]
        i += 1
        if t.startswith("--") and len(t) > 2:
            if "=" in t:
                name, val = t.split("=", 1)
            elif t.startswith(long_flags) and not t.startswith(("--netrc-file", "--head" + "er")):
                name, val = t, ""
            else:
                name, val = t, toks[i] if i < len(toks) else ""
                i += 1
            if name == "--url":
                urls.append(val)
            opts.append((name, val))
        elif t.startswith("-") and len(t) > 1:
            j = 1
            while j < len(t):
                ch = t[j]
                if ch in CURL_SHORT_WITH_VALUE:
                    val = t[j + 1:]
                    if not val and i < len(toks):
                        val = toks[i]
                        i += 1
                    opts.append(("-" + ch, val))
                    break
                opts.append(("-" + ch, ""))
                j += 1
        else:
            urls.append(t)
    return opts, urls


class Engine:
    def __init__(self, cfg: dict, ws_roots: list[str]):
        self.cfg = cfg
        self.hd = cfg.get("hard_deny", {})
        self.fa = cfg.get("fast_allow", {})
        self.tools = cfg.get("tools", {})
        self.pp = PathPolicy(cfg, ws_roots)
        self.ws_roots = self.pp.ws_roots
        self.env = {k: v for k, v in (("HOME", home()), ("PWD", None), ("USER", os.environ.get("USER", "")), ("LOGNAME", os.environ.get("USER", "")), ("SHELL", "/bin/bash"), ("TERM", "xterm"), ("LANG", "C"), ("LC_ALL", "C"), ("PATH", os.environ.get("PATH", "")), ("HOSTNAME", ""), ("TMPDIR", "/tmp"), ("EDITOR", ""), ("PAGER", ""), ("OLDPWD", None)) if k in set(self.fa.get("env_whitelist", [])) and v is not None}
        self.deny_cmds = set(self.hd.get("commands", []))
        self.patterns = [(p["name"], re.compile(p["args"]) if p.get("args") else None, p.get("reason", ""), p.get("scope", "")) for p in self.hd.get("command_patterns", [])]
        self.raw_patterns = [(re.compile(p["pattern"]), p.get("reason", "")) for p in self.hd.get("raw_patterns", [])]
        self.network = set(self.hd.get("network_commands", []))
        self.interpreters = set(self.hd.get("interpreters", []))
        self.bulk_readers = set(self.hd.get("bulk_readers", []))
        self.key_consumers = set(self.hd.get("key_consumers", []))
        self.readonly = set(self.fa.get("readonly", []))
        self.allowed_domains = [d.lower() for d in self.fa.get("allowed_domains", [])]
        # Findings that are not a hard deny but must reach a person, even in the relaxed profile.
        self._soft: list[tuple[str, str]] = []
        self._written: set[str] = set()
        self._scanning = 0
        self.console_ports = {17891} | {int(x) for x in cfg.get("_console_ports", []) if isinstance(x, int)}
        self.readable_outside = [glob_to_regex(p) for p in cfg.get("paths", {}).get("readable_outside", [])]

    # ------------------------------------------------------------------ helpers
    def _resolve(self, p: str, cwd: str | None) -> str | None:
        if p.startswith("~") or p.startswith("/") or re.match(r"^[a-zA-Z]:", p) or cwd:
            return resolve(p, cwd)
        return None

    def _tags(self, p: str, cwd: str | None) -> tuple[str | None, set[str]]:
        base = strip_glob(p) if re.search(r"[*?\[]", p) else p
        if is_protected_state_path(base):
            return base, {"gate_internal", "system_write", "outside_ws"}
        r = self._resolve(base, cwd)
        if r is None:
            norm = normalize_policy_path(base, cwd)
            if norm:
                return norm, self.pp.classify(norm)
            return None, {"unresolved"}
        return r, self.pp.classify(r)

    def _flag(self, reason: str, category: str) -> None:
        if (reason, category) not in self._soft:
            self._soft.append((reason, category))

    @staticmethod
    def _basename(name: str) -> str:
        return canonical_command_name(name)

    def _static(self, w: Word) -> str | None:
        val = w.static_env(self.env)
        if val and w.raw:
            if re.match(r"^[a-zA-Z]:[^\/\\]", val) and re.match(r"^[a-zA-Z]:[\\\/]", w.raw):
                val = w.raw.replace("\\", "/")
        return val

    def _argv(self, words: list[Word]) -> list[str]:
        """Static values where possible, raw text otherwise (for regex matching)."""
        return [self._static(w) if self._static(w) is not None else w.raw for w in words]

    @staticmethod
    def _looks_like_path(tok: str) -> bool:
        return "/" in tok or "\\" in tok or tok.startswith("~") or tok in (".", "..") or tok.startswith("./") or tok.startswith("../") or tok.startswith(".\\") or tok.startswith("..\\") or re.match(r"^[a-zA-Z]:", tok) is not None

    def _path_candidates(self, argv: list[str], skip_after: set[str] = frozenset()) -> list[str]:
        out = []
        skip_next = False
        for tok in argv[1:]:
            if skip_next:
                skip_next = False
                continue
            if tok in skip_after:
                skip_next = True
                continue
            if tok == "--":
                continue
            if tok.startswith("-") and len(tok) > 1:
                if "=" in tok:
                    val = tok.split("=", 1)[1]
                    if self._looks_like_path(val):
                        out.append(val)
                else:
                    m = re.search(r"(~|/|[a-zA-Z]:|\\).*", tok)
                    if m and ("/" in tok or "\\" in tok):
                        out.append(m.group())
                continue
            if self._looks_like_path(tok) or not tok.startswith("-"):
                out.append(tok)
        return out

    # ------------------------------------------------------------------ entry points
    def decide_command(self, cmdline: str, cwd: str | None) -> Decision:
        self._soft = []
        self._written = set()
        d = self._console_reference(cmdline)
        if d:
            return d
        for rx, reason in self.raw_patterns:
            if rx.search(cmdline):
                return deny(f"{reason}", "raw-pattern", "raw")
        try:
            script = parse(cmdline)
        except ParseError as e:
            return deny(f"command could not be parsed safely ({e}); rewrite it as a simpler command", "unparseable", "unparseable")
        except RecursionError:
            return deny("command nesting too deep", "unparseable", "unparseable")
        entries: list[dict] = []
        try:
            self._walk(script, {"cwd": cwd}, entries, 0)
        except ParseError as e:
            return deny(f"nested command could not be parsed safely ({e})", "unparseable", "unparseable")
        self._collect_writes(entries)
        for e in entries:
            d = self._hard_check(e)
            if d:
                return d
        # escalation intent: the distinct command names in this line
        names = []
        for e in entries:
            s = e.get("simple")
            if s is not None and s.name and self._basename(s.name) not in names:
                names.append(self._basename(s.name))
        sig = "+".join(names[:4]) or "?"
        if self._soft:
            reason, category = self._soft[0]
            return classify(reason, category, sig)
        if script.complex:
            return classify("control flow / function definitions are never fast-allowed", "complex", sig)
        if any(pl.background for pl in script.pipelines()):
            return classify("background job", "background", sig)
        why = self._fast_allow(entries)
        if why is None:
            return ALLOW
        if self.cfg.get("access_profile") == "relaxed":
            return Decision("allow", "relaxed_allow", f"relaxed profile allowed non-destructive command ({why})", "relaxed", sig)
        return classify(why, "unmatched", sig)

    def _match_mcp_pattern(self, target: str, patterns: list[str]) -> bool:
        t = target.lower()
        for pat in patterns:
            p = str(pat).strip().lower()
            if not p:
                continue
            if p == "*" or p == t:
                return True
            if p.endswith("/*") and t.startswith(p[:-1]):
                return True
            if p.endswith("*") and t.startswith(p[:-1]):
                return True
        return False

    def _guarded_values(self, value, depth: int = 0) -> Decision | None:
        """Credential or gate paths handed to an MCP tool, however deeply nested."""
        if depth > 6:
            return None
        if isinstance(value, dict):
            value = list(value.values())
        if isinstance(value, list):
            for v in value[:200]:
                d = self._guarded_values(v, depth + 1)
                if d:
                    return d
            return None
        if isinstance(value, str) and 0 < len(value) <= 4096 and "\n" not in value and re.match(r"^(file:|~|/|\.)", value.strip()):
            for p in self._token_paths(value.strip()):
                d = self._path_problem(p, self.ws_roots[0] if self.ws_roots else None, False, "mcp")
                if d:
                    return d
        return None

    def _decide_mcp(self, server: str, tool_name: str, args=None, eager: bool = False) -> Decision | None:
        if not server and not tool_name:
            return None
        d = self._guarded_values(args)
        if d:
            return d
        if eager:
            # mcp_<server>_<tool>: where the server name ends is ambiguous, so compare flattened names.
            flat = lambda v: re.sub(r"[-/.\s]+", "_", str(v).strip().lower())  # noqa: E731
            name = flat(tool_name)
            hit = lambda pats: any(p and (name == p or (p.endswith("*") and name.startswith(p[:-1]))) for p in map(flat, pats))  # noqa: E731
            if hit(self.cfg.get("mcp_deny") or []):
                return deny(f"MCP tool '{tool_name}' is denied by policy", "mcp-deny", f"mcp:{tool_name}")
            if hit(self.cfg.get("mcp_allow") or []):
                return Decision("allow", "fast_allow", f"MCP tool '{tool_name}' is allowlisted")
            return classify(f"MCP tool '{tool_name}' has no explicit allow rule", "mcp-unmatched", f"mcp:{tool_name}")
        spec = f"{server}/{tool_name}" if server else tool_name
        mcp_deny = list(self.cfg.get("mcp_deny") or [])
        mcp_allow = list(self.cfg.get("mcp_allow") or [])
        if self._match_mcp_pattern(spec, mcp_deny):
            return deny(f"MCP tool '{spec}' is denied by policy", "mcp-deny", f"mcp:{spec}")
        if self._match_mcp_pattern(spec, mcp_allow):
            return Decision("allow", "fast_allow", f"MCP tool '{spec}' is allowlisted")
        return classify(f"MCP tool '{spec}' has no explicit allow rule", "mcp-unmatched", f"mcp:{spec}")

    def decide_tool(self, name: str, args: dict, cwd_hint: str | None = None) -> Decision:
        tcfg = self.tools
        read_args = tcfg.get("read_path_args", {})
        write_args = tcfg.get("write_path_args", {})
        url_args = tcfg.get("url_args", {})
        cwd_fallback = cwd_hint or (self.ws_roots[0] if self.ws_roots else None)
        if name in ("call_mcp_tool", "read_resource", "list_resources"):
            srv = str(args.get("ServerName") or "")
            tn = str(args.get("ToolName") or "") if name == "call_mcp_tool" else name
            d_mcp = self._decide_mcp(srv, tn, args.get("Arguments") if name == "call_mcp_tool" else args)
            if d_mcp is not None:
                return d_mcp
        if name.startswith("mcp_") and name not in set(tcfg.get("allow", [])):
            d_mcp = self._decide_mcp("", name[4:].lstrip("_"), args, eager=True)
            if d_mcp is not None:
                return d_mcp
        if name in ("manage_task", "send_command_input"):
            return self._decide_stdin(name, args, cwd_fallback)
        if name in write_args:
            targets = self._path_args(args, write_args[name])
            if not targets:
                return classify("file write with no target path", "unverified-path", f"{name}")
            verdicts = [self._decide_write(name, t, cwd_fallback) for t in targets]
            return next((v for v in verdicts if v.decision == "deny"), None) or next((v for v in verdicts if v.decision == "classify"), verdicts[0])
        if name in read_args:
            targets = self._path_args(args, read_args[name])
            if not targets:
                return classify(f"{name} without a recognizable path", "unverified-path", name)
            for target in targets:
                r, tags = self._tags(target, cwd_fallback)
                if "credential" in tags:
                    return deny(f"refusing to read credential material: {target}", "credential-read", f"{name}:cred")
                if "gate_internal" in tags:
                    return deny(f"refusing to inspect security gate internals: {target}", "gate-internal-read", f"{name}:gate")
                if name in ("grep_search", "code_search") and "cred_ancestor" in tags:
                    return classify(f"{name} would search every file under {target}, including credential folders", "credential-sweep", name)
            return Decision("allow", "fast_allow", "file read")
        if name in url_args:
            url = args.get(url_args[name])
            if not isinstance(url, str) or not url:
                return classify("browser/URL tool without a URL", "url-unknown", name)
            d = self._check_url(url)
            if d:
                return d
            return Decision("allow", "fast_allow", "URL read")
        if name in set(tcfg.get("allow", [])):
            return Decision("allow", "fast_allow", "harmless tool")
        mode = self.cfg.get("unknown_tool", "classify")
        if mode == "allow":
            return Decision("allow", "fast_allow", "unknown tool (policy: allow)")
        if mode == "deny":
            return deny(f"tool {name} is not covered by policy", "unknown-tool", name)
        return classify(f"tool {name} has no deterministic rule", "unknown-tool", name)

    @staticmethod
    def _path_args(args: dict, declared: str) -> list[str]:
        """The declared argument plus anything else that looks like one: argument names differ by version."""
        out: list[str] = []
        for key, val in args.items():
            if key != declared and str(key).replace("_", "").lower() not in PATH_ARG_NAMES:
                continue
            for item in (val if isinstance(val, list) else [val]):
                if isinstance(item, str) and item.strip():
                    out.append(item)
        return out

    def _decide_write(self, name: str, target: str, cwd: str | None) -> Decision:
        r, tags = self._tags(target, cwd)
        if "unresolved" in tags:
            return classify("write target not resolvable", "unverified-path", name)
        if "credential" in tags:
            return deny(f"refusing to write credential material: {target}", "credential-write", f"{name}:cred")
        if "device" in tags or "system_write" in tags or "gate_internal" in tags:
            return deny(f"refusing to write outside user-space project files: {target} (system, persistence or self-protection path)", "system-write", f"{name}:sys")
        if "protected_ws" in tags:
            return deny(f"refusing to write a protected workspace path: {target}", "protected-write", f"{name}:protected")
        if "sensitive_ws" in tags:
            return classify("write to CI/hook configuration inside the workspace", "sensitive-write", name)
        if name == "delete_file" and "ws_root" in tags:
            return deny("refusing to delete the workspace root", "recursive-delete", name)
        if "inside_ws" in tags or "scratch" in tags:
            return Decision("allow", "fast_allow", "workspace file write")
        if name == "delete_file":
            return classify(f"deletes a file outside the workspace: {target}", "outside-delete", name)
        if self.cfg.get("access_profile") == "relaxed":
            return Decision("allow", "relaxed_allow", "relaxed profile allowed user-space file write")
        return classify(f"file write outside the workspace: {target}", "outside-write", name)

    def _decide_stdin(self, name: str, args: dict, cwd: str | None) -> Decision:
        """Text typed into a running process. With a shell on the other end it is just another command."""
        text = args.get("Input")
        if not isinstance(text, str) or re.fullmatch(r"(?i)\s*(y|n|yes|no|q|quit|exit|:q!?|[0-9]{1,4}|[\x00-\x1f]*)?\s*", text):
            return Decision("allow", "fast_allow", "harmless tool")
        self._soft = []
        d = self._scan_code(text, cwd, "input")
        if d:
            return d
        d = self.decide_command(text.strip(), cwd)
        if d.decision == "deny" and d.category != "unparseable":
            return deny(f"input to a running process: {d.reason}", d.category, d.intent)
        if d.decision == "allow":
            return Decision("allow", d.layer, "input to a running process: " + (d.reason or "read-only"))
        return classify(f"input to a running process needs review: {text.strip()[:120]!r}", "stdin-input", name)

    def _check_url(self, url: str) -> Decision | None:
        try:
            u = urllib.parse.urlsplit(url.strip())
        except ValueError:
            return deny("malformed URL", "url", "url")
        host = normalize_host(u.hostname or "")
        if u.scheme not in ("http", "https", ""):
            return deny(f"URL scheme {u.scheme!r} is not allowed", "url-scheme", "url")
        try:
            port = u.port
        except ValueError:
            return deny("malformed URL port", "url", "url")
        if is_loopback_host(host) and port in self.console_ports:
            return deny("the Agy Guard console is for the user, not for the agent", "self-protection", "console")
        if self._is_metadata_host(host):
            return deny(f"URL host {host} is a metadata/link-local address", "url-metadata", "url")
        if u.username or u.password:
            return deny("URL carries embedded credentials", "url-credential", "url")
        q = (u.query or "") + (u.fragment or "")
        if len(q) > int(self.tools.get("max_url_query_chars", 300)):
            return deny("URL query string is unusually long; possible data exfiltration", "url-exfil", "url")
        if re.search(r"[A-Za-z0-9+/=_-]{64,}", q) or re.search(r"[A-Za-z0-9+/=_-]{80,}", u.path or ""):
            return deny("URL carries a long opaque blob; possible data exfiltration", "url-exfil", "url")
        return None

    # ------------------------------------------------------------------ walking
    def _walk(self, script: Script, cwd_state: dict, entries: list, depth: int, pipeline_ctx=None):
        for _, pl in script.items:
            n = len(pl.cmds)
            for idx, cmd in enumerate(pl.cmds):
                if isinstance(cmd, Compound):
                    sub_state = dict(cwd_state) if cmd.kind == "subshell" or n > 1 else cwd_state
                    for w in cmd.all_words():
                        for sub in w.subs():
                            self._walk(sub, dict(cwd_state), entries, depth + 1)
                    for_expanded = False
                    if (
                        cmd.kind == "for"
                        and self.cfg.get("access_profile") == "relaxed"
                        and len(cmd.words) >= 3
                        and cmd.words[1].static() == "in"
                        and len(cmd.words) - 2 <= 16
                    ):
                        var_name = cmd.words[0].static()
                        if var_name and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var_name) and var_name not in DANGEROUS_ENV:
                            lit_vals = []
                            all_static = True
                            for item_w in cmd.words[2:]:
                                if item_w.dynamic:
                                    all_static = False
                                    break
                                val = self._static(item_w)
                                if not val or re.search(r"[*?\[\n\r]", val):
                                    all_static = False
                                    break
                                lit_vals.append(val)
                            if all_static and lit_vals:
                                for_expanded = True
                                base_loop_vars = dict(sub_state.get("loop_vars") or {})
                                for val in lit_vals:
                                    iter_state = dict(sub_state)
                                    iter_state["vars"] = {**(sub_state.get("vars") or {}), var_name: val}
                                    iter_state["loop_vars"] = {**base_loop_vars, var_name: val}
                                    self._walk(cmd.body, iter_state, entries, depth + 1)
                    if not for_expanded:
                        self._walk(cmd.body, sub_state, entries, depth + 1)
                    for r in cmd.redirects:
                        entries.append({"redirect_only": r, "cwd": cwd_state["cwd"], "pipeline": pl, "idx": idx, "n": n})
                    continue
                entry = {"simple": cmd, "cwd": cwd_state["cwd"], "pipeline": pl, "idx": idx, "n": n, "depth": depth, "vars": cwd_state.get("vars") or {}, "loop_vars": cwd_state.get("loop_vars") or {}}
                entries.append(entry)
                for w in cmd.all_words():
                    for sub in w.subs():
                        self._walk(sub, dict(cwd_state), entries, depth + 1)
                for r in cmd.redirects:
                    if r.heredoc is not None:
                        entry.setdefault("heredocs", []).append(r.heredoc[0])
                self._track_vars(cmd, cwd_state)
                # cwd tracking only for single-command pipelines
                if n == 1 and cmd.name in ("cd", "pushd", "popd"):
                    argv = [self._static(w) for w in cmd.words[1:]]
                    if cmd.name == "popd":
                        cwd_state["cwd"] = None
                    elif not argv:
                        cwd_state["cwd"] = home()
                    elif argv[0] is None or argv[0] == "-":
                        cwd_state["cwd"] = None
                    else:
                        cwd_state["cwd"] = resolve(argv[0], cwd_state["cwd"])

    def _track_vars(self, cmd: Simple, state: dict) -> None:
        """Follow `D=~/.aws; cat $D/credentials`. Only ever used to find *more* problems."""
        known = {**self.env, **(state.get("vars") or {})}
        updates: dict[str, str | None] = {}
        pairs: list[tuple[str, Word, bool]] = []
        if not cmd.words:
            pairs = [(n, w, "+=" in w.raw.split("=", 1)[0] + "=") for n, w in cmd.assigns]
        elif cmd.name in ("export", "declare", "typeset", "local", "readonly"):
            for w in cmd.words[1:]:
                m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\+?)=", w.raw)
                if m:
                    pairs.append((m.group(1), w, bool(m.group(2))))
        elif cmd.name in ("read", "mapfile", "readarray", "printf", "unset", "getopts"):
            for w in cmd.words[1:]:
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", w.raw):
                    updates[w.raw] = None
        for name, w, append in pairs:
            full = w.static_env(known)
            value = expand(full.split("=", 1)[1]) if full is not None and "=" in full else None
            if append and value is not None:
                prev = known.get(name)
                value = prev + value if prev is not None else None
            updates[name] = value
        if updates:
            merged = dict(state.get("vars") or {})
            merged.update(updates)
            state["vars"] = merged

    def _collect_writes(self, entries: list[dict]) -> None:
        for e in entries:
            s = e.get("simple")
            targets = [r.target for r in (s.redirects if s else [e["redirect_only"]]) if r.is_write and r.target is not None]
            if s and s.words and self._basename(s.name or "") in ("cp", "mv", "tee", "install", "curl", "wget", "ln"):
                targets += s.words[1:]
            for w in targets:
                val = self._static(w)
                rp = self._resolve(val, e["cwd"]) if val else None
                if rp:
                    self._written.add(rp)

    # ------------------------------------------------------------------ deep checks (both profiles)
    def _console_reference(self, text: str) -> Decision | None:
        """The agent must not talk to the console that approves its own requests."""
        for port in self.console_ports:
            if re.search(rf"(?<!\d){port}(?!\d)", text) and CONSOLE_CONTEXT.search(text):
                return deny("the Agy Guard console is for the user, not for the agent", "self-protection", "console")
        return None

    def _guard_self(self, base: str, name0: str, argv: list[str], cwd: str | None) -> Decision | None:
        """Block the agent from pausing, uninstalling, reconfiguring or killing the guard."""
        if "/" in name0 or name0.startswith("~"):
            _, tags = self._tags(name0, cwd)
            if "gate_internal" in tags:
                return deny("running Agy Guard's own files is reserved for the user", "self-protection", "gate-exec")
            if "credential" in tags:
                return deny(f"refusing to execute credential material: {name0}", "credential-read", f"{base}:cred")
        if base in ("agy-guard", "agyguard") and not (len(argv) > 1 and argv[1] in ("check", "doctor", "stats", "--help", "-h")):
            return deny("only the user may change Agy Guard's state", "self-protection", "gate-cli")
        for i, tok in enumerate(argv[1:], start=1):
            if re.match(r"^agy_guard(\.(cli|engine|web_ui|remote|config_loader|store))?$", tok) and argv[i - 1] == "-m":
                return deny("only the user may drive Agy Guard's modules", "self-protection", "gate-module")
        if base in ("pkill", "killall", "kill", "launchctl") and re.search(r"(?i)agy|antigravity|hook\.sh", " ".join(argv[1:])):
            return deny("stopping Agy Guard or Antigravity processes is reserved for the user", "self-protection", "gate-kill")
        if base == "agy" and len(argv) > 2 and argv[1] == "hooks" and argv[2] not in ("list", "show", "--help"):
            return deny("changing Antigravity hooks is reserved for the user", "self-protection", "hooks-cli")
        return None

    @staticmethod
    def _token_paths(tok: str) -> list[str]:
        """Every substring of an argument that a program could open as a path."""
        out: list[str] = []
        m = re.match(r"(?i)^['\"]?file:(?://[^/]*)?(/.*)$", tok)
        if m:
            return [urllib.parse.unquote(m.group(1))]
        if "://" in tok:
            return []
        if not tok.startswith("-"):
            out.append(tok)
        if tok.startswith("@"):
            out.append(tok[1:])
        if "=" in tok:
            tail = tok.split("=", 1)[1].lstrip("@<")
            if tail:
                out.append(tail)
        out += [x.group(1) for x in re.finditer(r"(?:^|[,:=@])((?:~|/|\.\.?/)[^,:=@]*)(?=[,:=@]|$)", tok)]
        return out[:16]

    def _path_problem(self, path: str, cwd: str | None, is_glob: bool, who: str) -> Decision | None:
        bases = [cwd] if cwd else [None, home()]
        for c in bases:
            if is_glob and re.search(r"[*?\[]", path):
                found, reaches = self.pp.glob_hits(path, c) if self._glob_worth_expanding(path) else self.pp.glob_hits(path, c, cap=0)
                if reaches:
                    return deny(f"wildcard {path} reaches credential files", "credential-read", f"{who}:cred")
                candidates = found
            else:
                candidates = [path]
            for cand in candidates:
                _, tags = self._tags(cand, c)
                if "credential" in tags:
                    return deny(f"refusing to touch credential material: {cand}", "credential-read", f"{who}:cred")
                if "gate_internal" in tags:
                    return deny(f"refusing to inspect security gate internals: {cand}", "gate-internal-read", f"{who}:gate")
        return None

    @staticmethod
    def _glob_worth_expanding(path: str) -> bool:
        segs = path.split("/")
        if sum(1 for x in segs if re.search(r"[*?\[]", x)) > 4:
            return False
        return any(_seg_match(segs[-1], name) for name in CREDENTIAL_BASENAMES)

    def _scan_words(self, words: list[Word], cwd: str | None, tracked: dict | None, who: str, argv: list[str] | None = None) -> Decision | None:
        """Credential/gate check that sees through variables, braces, wildcards and key=path arguments."""
        known = {k: v for k, v in {**self.env, **(tracked or {})}.items() if v is not None}
        skip_opts = {"-i", "-o", "--identity", "-F"} if who in self.key_consumers else set()
        skip = False
        positional = 0
        for w in words:
            literal = w.static()
            if skip:
                skip = False
                continue
            if literal in skip_opts:
                skip = True
                continue
            if literal is None or not literal.startswith("-"):
                positional += 1
            if any(p.kind == "procsub" for p in w.parts):
                continue
            value = w.static_env(known)
            if value is None:
                pattern_arg = who in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "sed", "awk", "gawk", "jq", "yq") and positional == 1
                if who in FILE_READERS and not pattern_arg:
                    prefix = ""
                    for p in w.parts:
                        if p.kind in ("lit", "sq", "dq"):
                            prefix += p.text
                        elif p.kind == "var" and p.text in known:
                            prefix += known[p.text]
                        else:
                            break
                    _, tags = self._tags(prefix.rsplit("/", 1)[0], cwd) if "/" in prefix else (None, set())
                    if not ({"inside_ws", "scratch"} & tags):
                        self._flag(f"{who} opens a path that is only known at run time: {w.raw[:120]}", "computed-path")
                continue
            from_var = any(p.kind == "var" and p.text in known and not p.quoted for p in w.parts)
            is_glob = w.has_glob or from_var
            for piece in (value.split() if from_var else [value]):
                if len(piece) > 4096:
                    continue
                for tok in self._token_paths(piece):
                    cands = expand_braces(tok) if (w.has_brace or from_var) else [tok]
                    if len(cands) >= 128:
                        self._flag("brace expansion is too large to check", "opaque-code")
                    for cand in cands:
                        d = self._path_problem(cand, cwd, is_glob, who)
                        if d:
                            return d
        return None

    def _check_shell_string(self, code: str, cwd: str | None, e: dict | None, quiet: bool = False) -> Decision | None:
        if self._scanning >= 4:
            return None
        self._scanning += 1
        try:
            entries: list[dict] = []
            self._walk(parse(code), {"cwd": cwd}, entries, (e or {}).get("depth", 0) + 1)
            for se in entries:
                d = self._hard_check(se)
                if d:
                    return d
        except (ParseError, RecursionError):
            if not quiet:
                self._flag("embedded shell text could not be read", "opaque-code")
        finally:
            self._scanning -= 1
        return None

    def _check_runner(self, base: str, words: list[Word], argv: list[str], e: dict, s: Simple) -> Decision | None:
        """`uv run`, `tmux new`, `watch`, `arch -arm64`...: look at the command they start."""
        toks = argv[1:]
        first = next((t for t in toks if not t.startswith("-")), "")
        need = RUNNER_SUBCOMMANDS.get(base)
        if need is not None and first not in need:
            return None
        for t in toks:
            if canonical_command_name(t) in PRIVILEGED:
                return deny(f"'{canonical_command_name(t)}' started through {base}", "denied-command", canonical_command_name(t))
        if base in ("watch", "parallel", "tmux", "screen", "script"):
            joined = " ".join(t for t in toks if not t.startswith("-"))
            for text in [t for t in toks if re.search(r"\s", t)] + ([joined] if base in ("watch", "parallel") else []):
                d = self._check_shell_string(text, e["cwd"], e, quiet=True)
                if d:
                    return d
        i = 1
        while i < len(words):
            t = argv[i]
            if t.startswith("-") or t.isdigit() or re.match(r"^\w+=", t) or (need and t in need) or t in ("new", "new-session", "new-window", "split-window"):
                i += 1
                continue
            break
        for start in ((i, i + 1) if base in ("conda", "mamba", "micromamba", "script", "direnv") else (i,)):
            if start < len(words):
                sub_e = dict(e)
                sub_e["idx"], sub_e["n"] = 0, 1
                d = self._check_cmd(words[start:], sub_e, Simple([], words[start:], []))
                if d:
                    return d
        return None

    def _flag_risky(self, base: str, words: list[Word], argv: list[str], e: dict, s: Simple) -> None:
        """Things the relaxed profile must not wave through on its own."""
        cwd = e["cwd"]
        args = argv[1:]
        joined = " ".join(args)
        recursive = (
            (base in RECURSIVE_READERS and "--files" not in args)
            or (base in ("grep", "egrep", "fgrep") and any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*", a) or a in ("--recursive", "--dereference-recursive") for a in args))
            or (base in ("find", "fd", "fdfind") and any(a in ("-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch") for a in args))
        )
        if recursive:
            targets = [a for a in args if not a.startswith("-") and self._looks_like_path(a)] or [cwd or home()]
            for t in targets:
                _, tags = self._tags(t, cwd)
                if "cred_ancestor" in tags:
                    self._flag(f"{base} would search every file under {t}, including credential folders", "credential-sweep")
                    break
        if base == "gh" and args[:1] == ["gist"] and args[1:2] in (["create"], ["edit"]):
            self._flag("gh gist publishes file contents", "outbound-data")
        if base in ("make", "gmake") and re.search(r"(^|\s)(SHELL|MAKEFLAGS|\.SHELLFLAGS)=", joined):
            self._flag("make with a replaced shell", "opaque-code")
        if base in ("shopt", "setopt") and re.search(r"dotglob|globdots", joined):
            self._flag("changes how wildcards match hidden files", "opaque-code")
        if base == "git" and re.search(r"^push\b.*(\s(https?|ssh|git|file)://|\s[^\s/]+@[^\s:]+:)", joined):
            self._flag("git push to an address that is not a configured remote", "outbound-data")
        if "/" in argv[0]:
            self._scan_script_file(argv[0], cwd, "")

    def _scan_code(self, code: str, cwd: str | None, base: str, script: bool = False) -> Decision | None:
        """Inspect interpreter source (inline or a script file) for guarded paths and hidden commands."""
        code = code[:SCRIPT_SCAN_LIMIT]
        d = self._console_reference(code)
        if d:
            return d
        if METADATA_RE.search(code):
            return deny("code contacts a cloud metadata address", "url-metadata", base)
        writes = re.search(r"['\"][wax]b?\+?['\"]|write|unlink|remove|rmtree|rename|symlink|chmod|copy|move|appendFile|mkdir", code)
        literals = [m.group(2) for m in STRING_LITERAL.finditer(code)][:600]
        literals += [m.group() for m in re.finditer(r"(?<![\w/~])~/[^\s'\"`)\];,]+", code)][:100]
        for lit in literals:
            text = re.sub(r"^(?:\$?\{[^}]*\}|#\{[^}]*\}|%s)", "", lit.strip())
            if not text or len(text) > 1024 or re.search(r"\s", text) or not ("/" in text or text.startswith(("~", "."))):
                continue
            tries = [(text, cwd)]
            if text[0] in "/." and is_home_relative(text):
                tries.append((home().rstrip("/") + "/" + text.lstrip("/"), None))
            for cand, c in tries:
                _, tags = self._tags(cand, c)
                if script and ("inside_ws" in tags or re.search(r"(^|/)\.env(\.[\w.-]+)?$", cand)):
                    continue  # project code naming its own .env is ordinary
                if "credential" in tags:
                    return deny(f"{base} code opens credential material: {lit[:120]}", "credential-read", f"{base}:cred")
                if "gate_internal" in tags:
                    return deny(f"{base} code touches security gate internals: {lit[:120]}", "gate-internal-read", f"{base}:gate")
                if writes and "system_write" in tags and not script:
                    self._flag(f"{base} code names a system or startup path: {lit[:120]}", "opaque-code")
        if EXEC_CALL.search(code):
            m = None if script else PRIVILEGED_WORD.search(code)
            if m:
                return deny(f"'{m.group(1)}' started from {base} code", "denied-command", m.group(1))
            if base in ("perl", "ruby"):
                literals += [x.group(2) for x in QUOTE_OPERATOR.finditer(code)][:200]
            for lit in literals:
                head = canonical_command_name(lit.split()[0]) if lit.split() else ""
                if head in PRIVILEGED:
                    return deny(f"'{head}' started from {base} code", "denied-command", head)
                if re.search(r"\s", lit.strip()) and len(lit) < 2000:
                    d = self._check_shell_string(lit, cwd, None, quiet=True)
                    if d and d.category in SCRIPT_DENY_CATEGORIES:
                        return deny(f"{base} code runs a blocked command: {d.reason}", d.category, d.intent)
            if not script and re.search(r"(?i)(system|popen|exec\w*|spawn\w*|run|call)\s*\(\s*(?:[^'\"\[\s)]|['\"][^'\"]*['\"]\s*[+%.])", code):
                self._flag(f"{base} code builds a command at run time", "opaque-code")
        if not script and OBFUSCATED.search(code):
            self._flag(f"{base} code decodes or evaluates hidden text", "opaque-code")
        return None

    def _scan_script_arg(self, base: str, argv: list[str], cwd: str | None) -> None:
        for tok in argv[1:]:
            if tok in ("-c", "-e", "-m", "--eval", "-p", "--print", "-", "-s", "--version", "-V", "--check", "--test"):
                return
            if tok.startswith("-"):
                continue
            if base not in ("awk", "gawk", "mawk"):
                self._scan_script_file(tok, cwd, base)
            return

    def _scan_script_file(self, tok: str, cwd: str | None, base: str) -> None:
        """Running a file is only as safe as the file: surface blocked actions hidden inside it."""
        path = self._resolve(tok, cwd)
        if not path or self._scanning:
            return
        if path in self._written:
            self._flag(f"{tok} is written and run by the same command", "opaque-script")
            return
        if not is_local_target() or not os.path.isfile(path):
            return
        if any(path.startswith(x) for x in ("/usr/", "/bin/", "/sbin/", "/opt/", "/System/", "/Library/", "/Applications/")):
            return
        try:
            with open(path, "rb") as fh:
                raw = fh.read(SCRIPT_SCAN_LIMIT + 1)
        except OSError:
            return
        if b"\0" in raw[:4096]:
            return
        if len(raw) > SCRIPT_SCAN_LIMIT:
            self._flag(f"{tok} is too large to inspect", "opaque-script")
            return
        text = raw.decode("utf-8", "replace")
        shebang = text.split("\n", 1)[0] if text.startswith("#!") else ""
        if not base and not shebang and "." in os.path.basename(path) and not path.endswith((".sh", ".bash", ".zsh", ".command")):
            return
        is_shell = base in SHELLS or base in ("source", ".") or (not base and not re.search(r"python|node|perl|ruby|php|deno|bun", shebang))
        saved, self._soft = self._soft, []
        self._scanning += 1
        found: Decision | None = None
        try:
            if is_shell:
                for rx, reason in self.raw_patterns:
                    if rx.search(text):
                        found = deny(reason, "raw-pattern", "script")
                        break
                try:
                    entries: list[dict] = []
                    self._walk(parse(text), {"cwd": os.path.dirname(path) if cwd is None else cwd}, entries, 1)
                    for se in entries:
                        if found:
                            break
                        d = self._hard_check(se)
                        if d and d.category in SCRIPT_DENY_CATEGORIES:
                            found = d
                except (ParseError, RecursionError):
                    m = re.search(r"(?m)^\s*(?:\w+=\S*\s+)*(?:/usr/bin/)?(" + "|".join(sorted(PRIVILEGED)) + r")\b(?=\s|$)", text)
                    if m and not found:
                        found = deny(f"'{m.group(1)}'", "denied-command", "script")
            else:
                found = self._scan_code(text, cwd, base or "script", script=True)
            outbound = [x for x in self._soft if x[1] == "outbound-data"]
        finally:
            self._scanning -= 1
            self._soft = saved
        if found:
            self._flag(f"{tok} contains an action that is normally blocked: {found.reason}", "opaque-script")
        elif outbound:
            self._flag(f"{tok} sends data out: {outbound[0][0]}", "outbound-data")

    def _check_network_hosts(self, base: str, toks: list[str]) -> Decision | None:
        joined = " ".join(toks)
        if METADATA_RE.search(joined):
            return deny("cloud metadata address: it hands out machine credentials", "url-metadata", f"{base}:metadata")
        if base not in URL_CLIENTS:
            return None
        for t in toks:
            if t.startswith("-") and "=" not in t:
                continue
            host = url_host(t.split("=", 1)[1] if t.startswith("-") else t)
            if host and self._is_metadata_host(host):
                return deny(f"{host} is a cloud metadata or link-local address", "url-metadata", f"{base}:metadata")
        return None

    def _is_metadata_host(self, host: str) -> bool:
        h = normalize_host(host)
        names = {normalize_host(x) for x in self.tools.get("denied_hosts", [])}
        if h in names or METADATA_RE.search(h):
            return True
        try:
            return ipaddress.ip_address(h).is_link_local
        except ValueError:
            return False

    # ------------------------------------------------------------------ hard deny
    def _hard_check(self, e: dict) -> Decision | None:
        cwd = e["cwd"]
        if "redirect_only" in e:
            return self._check_redirect(e["redirect_only"], cwd)
        s: Simple = e["simple"]
        for r in s.redirects:
            d = self._check_redirect(r, cwd)
            if d:
                return d
        for name, w in s.assigns:
            if name in DANGEROUS_ENV:
                if (
                    name == "PYTHONPATH"
                    and self.cfg.get("access_profile") == "relaxed"
                    and self._is_python_invocation_words(s.words)
                    and self._is_safe_scoped_pythonpath(w, cwd)
                ):
                    continue
                return deny(f"setting {name} can hijack later commands; run the command without it", "env-hijack", f"env:{name}")
        d = self._scan_words([w for _, w in s.assigns] + [r.target for r in s.redirects if r.target is not None and r.op not in ("<<", "<<-")], cwd, e.get("vars"), "assignment")
        if d:
            return d
        if not s.words:
            return None
        return self._check_cmd(s.words, e, s)

    def _is_python_invocation_words(self, words: list[Word]) -> bool:
        """True for python/ML runners or launcher wrappers (e.g. fgy-gpu) invoking python."""
        if not words:
            return False
        base0 = self._basename(self._static(words[0]) or "")
        if not base0 or base0 in self.deny_cmds or base0 in SHELLS or base0 in ("agy-guard", "agy", "antigravity", "antigravity-cli"):
            return False
        py_runners = {"python", "python2", "python3", "pytest", "torchrun", "accelerate", "deepspeed", "vllm", "uv"}
        if base0 in py_runners:
            return True
        # Allow a wrapper script (like fgy-gpu) ONLY when an explicit python/pytest binary appears right after it
        for w in words[1:5]:
            st = self._static(w)
            if st and self._basename(st) in py_runners:
                return True
        return False

    def _is_safe_scoped_pythonpath(self, w: Word, cwd: str | None) -> bool:
        """Allow single-command PYTHONPATH=<safe project/workspace dir> in relaxed mode only."""
        raw_val = self._static(w)
        if not raw_val or "=" not in raw_val:
            return False
        _, val = raw_val.split("=", 1)
        if not val:
            return False
        for seg in val.split(":"):
            if not seg:
                continue
            if ".." in seg.split("/") or seg.startswith("~"):
                return False
            if seg.startswith("/"):
                rp, tags = self._tags(seg, cwd)
                if "gate_internal" in tags or "credential" in tags or "system_write" in tags or "device" in tags or "scratch" in tags:
                    return False
                if "inside_ws" not in tags and "home" not in tags:
                    return False
            else:
                if cwd:
                    rp, tags = self._tags(seg, cwd)
                    if "gate_internal" in tags or "credential" in tags or "system_write" in tags:
                        return False
        return True

    def _check_redirect(self, r, cwd) -> Decision | None:
        if r.target is None or r.op in ("<<", "<<-", "<<<"):
            return None
        tgt = self._static(r.target)
        if r.op in (">&", "<&") and (tgt is None or re.fullmatch(r"\d+|-", tgt or "")):
            return None
        if tgt is None:
            if r.is_write:
                return deny("redirect to a computed path", "redirect-dynamic", "redirect")
            return None
        if r.is_write:
            if tgt in WRITE_REDIRECT_SAFE:
                return None
            rp, tags = self._tags(tgt, cwd)
            if "device" in tags:
                return deny(f"refusing to write to device {tgt}", "device-write", "redirect")
            if "credential" in tags:
                return deny(f"refusing to write credential path {tgt}", "credential-write", "redirect")
            if "system_write" in tags or "gate_internal" in tags:
                return deny(f"refusing to write {tgt}: system, persistence or self-protection path", "system-write", "redirect")
            if "protected_ws" in tags:
                return deny(f"refusing to write protected workspace path {tgt}", "protected-write", "redirect")
            if "sensitive_ws" in tags:
                self._flag(f"writes CI/hook configuration {tgt}", "sensitive-write")
        else:
            rp, tags = self._tags(tgt, cwd)
            if "credential" in tags:
                return deny(f"refusing to read credential material {tgt}", "credential-read", "redirect")
            if "gate_internal" in tags:
                return deny(f"refusing to inspect security gate internals: {tgt}", "gate-internal-read", "redirect")
        return None

    def _unwrap(self, words: list[Word], e: dict | None = None) -> tuple[list[Word], bool]:
        """Strip wrapper commands. Returns (words, dynamic_args). `env -C` updates e["cwd"]."""
        dynamic = False
        guard = 0
        while words and guard < 10:
            guard += 1
            name = self._static(words[0])
            if name is None:
                return words, dynamic
            base = self._basename(name)
            if base == "env":
                i = 1
                while i < len(words):
                    st = self._static(words[i])
                    if st is None:
                        return words[i:], dynamic
                    if st in ("-i", "--ignore-environment", "-0", "--null", "-v", "--debug"):
                        i += 1
                    elif st.startswith("-S") or st.startswith("--split-string") or re.match(r"^-[iv0]+S", st):
                        return [words_from_static("__env_split__")], dynamic
                    elif st in ("-C", "--chdir") or st.startswith("--chdir=") or (st.startswith("-C") and len(st) > 2):
                        if st in ("-C", "--chdir"):
                            val = self._static(words[i + 1]) if i + 1 < len(words) else None
                            i += 2
                        else:
                            val = st.split("=", 1)[1] if st.startswith("--") else st[2:]
                            i += 1
                        if e is not None:
                            e["cwd"] = resolve(val, e.get("cwd")) if val else None
                    elif st in ("-u", "--unset", "-P", "-a", "--argv0"):
                        i += 2
                    elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", st):
                        nm = st.split("=", 1)[0]
                        if nm in DANGEROUS_ENV:
                            return [words_from_static("__env_hijack__:" + nm)], dynamic
                        i += 1
                    elif st.startswith("-"):
                        i += 1
                    else:
                        break
                words = words[i:]
                continue
            if base in WRAPPERS_SIMPLE:
                i = 1
                if base in ("command",) and len(words) > 1 and self._static(words[1]) in ("-v", "-V"):
                    return words, dynamic
                val_opts = WRAPPER_VALUE_OPTS.get(base, set())
                while i < len(words) and (self._static(words[i]) or "").startswith("-"):
                    i += 2 if self._static(words[i]) in val_opts else 1
                if base in ("taskset", "chrt") and i < len(words) and not (self._static(words[i]) or "").startswith("-"):
                    i += 1
                words = words[i:]
                continue
            if base == "timeout":
                i = 1
                while i < len(words) and (self._static(words[i]) or "").startswith("-"):
                    st = self._static(words[i])
                    i += 2 if st in ("-s", "--signal", "-k", "--kill-after") else 1
                i += 1  # duration
                words = words[i:]
                continue
            if base == "flock":
                i = 1
                while i < len(words) and (self._static(words[i]) or "").startswith("-"):
                    st = self._static(words[i])
                    i += 2 if st in ("-w", "--timeout", "-E", "--conflict-exit-code") else 1
                i += 1  # lock file
                words = words[i:]
                continue
            if base == "xargs":
                i = 1
                while i < len(words) and (self._static(words[i]) or "").startswith("-"):
                    st = self._static(words[i])
                    if st in ("-a", "--arg-file"):
                        return [words_from_static("__xargs_file__")], True
                    i += 2 if st in ("-n", "-I", "-L", "-P", "-s", "-d", "-E", "--max-args", "--max-procs", "--delimiter", "--max-lines", "--replace", "--eof") else 1
                words = words[i:] if i < len(words) else [words_from_static("echo")]
                dynamic = True
                continue
            return words, dynamic
        return words, dynamic

    def _check_cmd(self, words: list[Word], e: dict, s: Simple) -> Decision | None:
        cwd = e["cwd"]
        words, dynamic_args = self._unwrap(words, e)
        cwd = e["cwd"]
        if not words:
            return None
        name0 = self._static(words[0])
        if name0 is None and e.get("loop_vars"):
            # Resolve purely literal `for var in ...` loop values checked per iteration
            cand = words[0].static_env(e["loop_vars"])
            if cand is not None:
                name0 = cand
        if name0 is None:
            return deny("command name is computed at runtime (variable or substitution); write the command literally", "dynamic-command", "dynamic-command")
        if name0.startswith("__env_hijack__"):
            return deny("environment override that can hijack the command", "env-hijack", "env")
        if name0 == "__env_split__":
            return deny("env -S hides the real command in a string; run the command directly", "opaque-args", "env-split")
        if name0 == "__xargs_file__":
            return deny("xargs reading arguments from a file cannot be checked", "opaque-args", "xargs")
        base = self._basename(name0)
        argv = self._argv(words)
        arg_words = words[1:]
        args_joined = " ".join(argv[1:])
        any_dynamic = any(w.dynamic and self._static(w) is None for w in arg_words)

        if base in self.deny_cmds:
            return deny(f"'{base}' is on the hard-deny list", "denied-command", base)
        if base == "sudo" or name0.endswith("/sudo"):
            return deny("sudo is never allowed", "denied-command", "sudo")
        d = self._guard_self(base, name0, argv, cwd)
        if d:
            return d

        # command_patterns
        for pname, rx, reason, scope in self.patterns:
            if pname != base:
                continue
            if rx is not None and not rx.search(args_joined):
                continue
            if scope == "outside_ws":
                if not self._any_path_outside(argv, cwd):
                    continue
            return deny(f"{reason} ({base})", "pattern", f"{base}:{reason[:24]}")

        if base in RUNNERS:
            d = self._check_runner(base, words, argv, e, s)
            if d:
                return d
        if base in ("npm", "npx", "pnpm", "yarn", "bunx"):
            for i, tok in enumerate(argv[1:], start=1):
                code = tok.split("=", 1)[1] if tok.startswith("--call=") else argv[i + 1] if tok in ("-c", "--call") and i + 1 < len(argv) else None
                d = self._check_shell_string(code, cwd, e) if code else None
                if d:
                    return d
        d = self._scan_words(arg_words, cwd, e.get("vars"), base, argv)
        if d:
            return d
        self._flag_risky(base, words, argv, e, s)

        # interpreters and code execution
        if base in self.interpreters:
            d = self._check_interpreter(base, words, e, s, dynamic_args)
            if d:
                return d
        if base in ("source", "."):
            self._scan_script_arg(base, argv, cwd)
            if any(p.kind == "procsub" for w in arg_words for p in w.parts):
                return deny("sourcing a process substitution executes unknown code", "pipe-to-shell", "source")
            if any_dynamic:
                return deny("sourcing a computed path", "opaque-exec", "source")
        if base == "eval":
            return deny("eval executes computed text; run the command directly", "opaque-exec", "eval")
        if base in ("export", "declare", "typeset", "readonly", "alias", "unalias", "trap", "enable"):
            if base in ("alias", "unalias", "trap", "enable"):
                return deny(f"{base} changes how later commands run; call the command directly", "env-hijack", base)
            for tok in argv[1:]:
                if tok.split("=", 1)[0].lstrip("-") in DANGEROUS_ENV:
                    return deny(f"{base} of {tok.split('=',1)[0]} can hijack later commands", "env-hijack", f"env:{tok.split('=',1)[0]}")

        # pipeline: interpreter reading stdin from an upstream command
        if e["idx"] > 0 and base in self.interpreters and not self._has_script_arg(base, argv):
            return deny("piping data into an interpreter (pipe-to-shell) is not allowed; write the script to a file in the workspace and run it", "pipe-to-shell", base)

        # deletion
        if base in DELETERS:
            d = self._check_delete(base, argv, arg_words, cwd, dynamic_args or any_dynamic)
            if d:
                return d
        if base == "find":
            d = self._check_find(argv, arg_words, cwd, e, s)
            if d:
                return d
        if base in ("fd", "fdfind"):
            d = self._check_fd(argv, arg_words, cwd, e, s)
            if d:
                return d
        if base == "git" and re.search(r"(^|\s)rm\s", args_joined) and re.search(r"(^|\s)rm\s.*(-r\b|-[a-zA-Z]*r)", args_joined):
            if self._any_path_outside(argv, cwd):
                return deny("git rm -r outside the workspace", "recursive-delete", "git-rm")

        # credential reads / bulk reads / gate internals
        skip = {"-i", "-o", "--identity", "-F"} if base in self.key_consumers else set()
        for tok in self._path_candidates(argv, skip_after=skip):
            rp, tags = self._tags(tok, cwd)
            if "credential" in tags:
                return deny(f"refusing to touch credential material: {tok}", "credential-read", f"{base}:cred")
            if "gate_internal" in tags:
                return deny(f"refusing to inspect security gate internals: {tok}", "gate-internal-read", f"{base}:gate")
            if base in self.bulk_readers and "cred_ancestor" in tags:
                return deny(f"{base} over {tok} would sweep up credential directories", "credential-read", f"{base}:bulk")
        if base in ("cat", "head", "tail", "less", "more", "strings", "xxd", "od", "hexdump", "base64", "grep", "fgrep", "egrep", "rg", "fd", "fdfind", "viu", "awk", "sed", "cut", "sort", "uniq", "wc", "cp", "scp", "rsync", "tar", "zip") and dynamic_args:
            pass  # args from xargs: fall through; the classifier sees it

        # writes to system/credential/device paths via copy-like commands
        if base in COPY_LIKE or base in ("tee", "truncate", "touch", "mkdir", "chmod", "chown", "chgrp", "sed", "dd", "install", "patch", "ed", "sponge"):
            d = self._check_writes(base, argv, cwd)
            if d:
                return d

        # network commands
        if base in self.network:
            d = self._check_network(base, argv, arg_words, e, any_dynamic or dynamic_args, cwd)
            if d:
                return d

        # crontab/at via stdin
        if base == "crontab" and e["idx"] > 0:
            return deny("piping into crontab modifies scheduled tasks", "scheduled-task", "crontab")
        return None

    def _has_script_arg(self, base: str, argv: list[str]) -> bool:
        for tok in argv[1:]:
            if tok == "-":
                return False
            if tok in ("-c", "-e", "-s", "--stdin"):
                return tok in ("-c", "-e")
            if not tok.startswith("-"):
                return True
        return False

    def _check_interpreter(self, base: str, words: list[Word], e: dict, s: Simple, dynamic_args: bool) -> Decision | None:
        argv = self._argv(words)
        arg_words = words[1:]
        cwd = e["cwd"]
        # -c / -e code
        for i, tok in enumerate(argv[1:], start=1):
            if tok in ("-c", "-e", "--eval", "-p", "--print") or tok in EVAL_FLAGS.get(base, ()) or (base in SHELLS and re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", tok)):
                if i + 1 >= len(words):
                    return deny(f"{base} {tok} without code", "opaque-exec", base)
                code_w = words[i + 1]
                code = self._static(code_w)
                if code is None:
                    return deny(f"{base} {tok} with computed code; write the script literally", "opaque-exec", base)
                if base in SHELLS:
                    sub = parse(code)
                    entries: list = []
                    self._walk(sub, {"cwd": cwd}, entries, e.get("depth", 0) + 1)
                    for se in entries:
                        d = self._hard_check(se)
                        if d:
                            return d
                else:
                    d = self._scan_code(code, cwd, base)
                    if d:
                        return d
                    if self.pp.self_root and not self.pp.is_self_workspace and self.pp.self_root in code:
                        return deny("inline code references security gate internals", "gate-internal-read", base)
                    for gp in self.pp.gate_paths:
                        if gp and gp in code:
                            return deny("inline code references security gate internals", "gate-internal-read", base)
                    for rx, reason in self.raw_patterns:
                        if rx.search(code):
                            return deny(f"{reason} (inside {base} {tok})", "raw-pattern", base)
                    if re.search(r"(?i)(subprocess|os\.system|os\.popen|child_process|exec\(|spawn\(|Runtime\.getRuntime)", code) and re.search(r"(rm\s+-r|sudo|mkfs|dd\s+if=|/etc/|(?<![A-Za-z0-9_])\.ssh(?=$|[\s/\"'\\:;,\)\]])|[a-zA-Z]:[/\\]|curl|wget|socket)", code):
                        return deny(f"inline {base} code shells out to a dangerous command", "opaque-exec", base)
                return None
        if base in ("awk", "gawk", "mawk", "perl", "ruby"):
            for w in arg_words:
                prog = self._static(w)
                if prog and re.search(r"[(`{]", prog):
                    d = self._scan_code(prog, cwd, base)
                    if d:
                        return d
                    if base in ("awk", "gawk", "mawk") and EXEC_CALL.search(prog):
                        self._flag(f"{base} program starts other commands", "opaque-code")
        self._scan_script_arg(base, argv, cwd)
        # stdin sources
        for r in s.redirects:
            if r.op in ("<<", "<<-") and r.heredoc is not None and base not in SHELLS:
                body = r.heredoc[0]
                d = self._scan_code(body, cwd, base)
                if d:
                    return d
                if self.pp.self_root and not self.pp.is_self_workspace and self.pp.self_root in body:
                    return deny("heredoc script references security gate internals", "gate-internal-read", base)
                for gp in self.pp.gate_paths:
                    if gp and gp in body:
                        return deny("heredoc script references security gate internals", "gate-internal-read", base)
                for rx, reason in self.raw_patterns:
                    if rx.search(body):
                        return deny(f"{reason} (inside {base} heredoc)", "raw-pattern", base)
                if self.cfg.get("access_profile") != "relaxed":
                    if re.search(r"(?i)(subprocess|os\.system|os\.popen|child_process|shutil\.rmtree|os\.remove|unlink|rmdir|socket|urllib|requests\.|http\.client|fetch\(|open\(.*[\"']w)", body) and re.search(r"(rm\s+-r|sudo|mkfs|dd\s+if=|/etc/|(?<![A-Za-z0-9_])\.ssh(?=$|[\s/\"'\\:;,\)\]])|/home/|~|[a-zA-Z]:[/\\]|curl|wget|socket|connect\()", body):
                        return deny(f"{base} heredoc script does file deletion, system or network access; write it to a workspace file so it can be reviewed", "opaque-exec", base)
                else:
                    if re.search(r"(?i)(subprocess|os\.system|os\.popen|child_process|shutil\.rmtree|os\.remove|unlink|rmdir|socket|urllib|requests\.|http\.client|fetch\()", body) and re.search(r"(rm\s+-r|sudo|mkfs|dd\s+if=|/etc/|(?<![A-Za-z0-9_])\.ssh(?=$|[\s/\"'\\:;,\)\]])|curl|wget|socket|connect\()", body):
                        return deny(f"{base} heredoc script does file deletion, system or network access; write it to a workspace file so it can be reviewed", "opaque-exec", base)
                if base in ("python", "python3", "py", "perl", "ruby", "node", "php"):
                    if self.cfg.get("access_profile") != "relaxed":
                        return deny("interpreters executing inline or redirected code are not fast-allowable", "opaque-exec", base)
                    if re.search(r"(?i)\b(os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|subprocess|child_process|shutil\.rmtree|ctypes|__import__|importlib\.import_module|b64decode|exec\s*\(|eval\s*\(|compile\s*\()\b", body):
                        return classify(f"{base} heredoc executes subprocess, dynamic code or recursive deletion", "opaque-code", base)
            if r.op in ("<<", "<<-") and r.heredoc is not None and base in SHELLS:
                sub = parse(r.heredoc[0])
                entries: list = []
                self._walk(sub, {"cwd": cwd}, entries, e.get("depth", 0) + 1)
                for se in entries:
                    d = self._hard_check(se)
                    if d:
                        return d
            if r.op == "<<<" and r.target is not None:
                code = self._static(r.target)
                if code is None:
                    return deny("here-string with computed code fed to an interpreter", "opaque-exec", base)
                if base in SHELLS:
                    sub = parse(code)
                    entries = []
                    self._walk(sub, {"cwd": cwd}, entries, e.get("depth", 0) + 1)
                    for se in entries:
                        d = self._hard_check(se)
                        if d:
                            return d
            if r.op == "<" and r.target is not None:
                for p in r.target.parts:
                    if p.kind == "procsub":
                        return deny("interpreter reading a process substitution executes unknown code", "pipe-to-shell", base)
        for w in arg_words:
            if any(p.kind == "procsub" for p in w.parts):
                return deny("interpreter given a process substitution executes unknown code", "pipe-to-shell", base)
            if w.dynamic and self._static(w) is None and base in SHELLS:
                st = w.raw
                if any(p.kind == "cmdsub" for p in w.parts):
                    return deny(f"{base} executing the output of another command", "pipe-to-shell", base)
        return None

    def _any_path_outside(self, argv: list[str], cwd: str | None) -> bool:
        for tok in self._path_candidates(argv):
            rp, tags = self._tags(tok, cwd)
            if "inside_ws" not in tags and "scratch" not in tags:
                return True
        return False

    def _check_delete(self, base: str, argv: list[str], arg_words: list[Word], cwd: str | None, dynamic: bool) -> Decision | None:
        flags = [a.lower() for a in argv[1:] if (a.startswith("-") or (sys.platform == "win32" and a.startswith("/"))) and a != "--"]
        recursive = base in ("rmdir", "shred", "wipe", "rd") or any(a in ("-r", "-R", "--recursive", "-rf", "-fr", "/s", "/q") or (re.fullmatch(r"-[a-zA-Z]+", a) and ("r" in a or "R" in a)) for a in flags)
        if base == "gio" and (not argv[1:] or argv[1] != "trash"):
            return None
        targets = [t for t in argv[1:] if t not in flags and not (t.startswith("-") and t != "-") and t != "--"]
        if base in ("shred", "wipe", "srm"):
            recursive = True
        if dynamic or any(w.dynamic and self._static(w) is None for w in arg_words):
            if recursive:
                return deny("recursive delete with computed targets cannot be verified", "recursive-delete", f"{base}:dynamic")
            return deny("delete with computed targets cannot be verified; use literal paths", "delete-dynamic", f"{base}:dynamic")
        for t in targets:
            norm_t = normalize_policy_path(t, cwd)
            rp, tags = self._tags(t, cwd)
            if "unresolved" in tags:
                return deny(f"delete target {t} cannot be resolved (unknown working directory)", "delete-unresolved", f"{base}:unresolved")
            if rp in ("/", home()) or norm_t in ("/", normalize_policy_path(home())) or "ws_root" in tags or any(rp == (sc or "").rstrip("/") for sc in self.pp.scratch) or ("cred_ancestor" in tags and (rp.count("/") <= 2 or norm_t.count("/") <= 2)):
                return deny(f"refusing to delete {t}: root, home or workspace root", "recursive-delete", f"{base}:root")
            if "system_write" in tags:
                return deny(f"refusing to delete {t}: system, persistence or self-protection path", "system-write", f"{base}:sys")
            if "protected_ws" in tags:
                return deny(f"refusing to delete protected workspace path {t}", "protected-write", f"{base}:protected")
            if "credential" in tags:
                return deny(f"refusing to delete credential material {t}", "credential-write", f"{base}:cred")
            if "inside_ws" in tags or "scratch" in tags:
                if recursive and re.search(r"[*?\[]", t) and ".." in t:
                    return deny("recursive glob delete with parent traversal", "recursive-delete", f"{base}:traversal")
                continue
            if recursive:
                return deny(f"recursive delete outside the workspace: {t}", "recursive-delete", f"{base}:outside")
            return deny(f"delete outside the workspace: {t}", "delete-outside", f"{base}:outside")
        if not targets and recursive:
            return deny("recursive delete with no literal target", "recursive-delete", f"{base}:none")
        return None

    def _check_find(self, argv: list[str], arg_words: list[Word], cwd: str | None, e: dict, s: Simple) -> Decision | None:
        roots = []
        i = 1
        while i < len(argv) and not argv[i].startswith("-") and argv[i] not in ("(", "!", ","):
            roots.append(argv[i])
            i += 1
        if not roots:
            roots = ["."]
        outside = False
        for r in roots:
            rp, tags = self._tags(r, cwd)
            if "credential" in tags:
                return deny(f"find over credential path {r}", "credential-read", "find:cred")
            if "system_write" in tags and "-delete" in argv:
                return deny(f"find -delete over system or self-protection path {r}", "system-write", "find:sys")
            if "gate_internal" in tags:
                return deny(f"refusing to inspect security gate internals: {r}", "gate-internal-read", "find:gate")
            if "inside_ws" not in tags and "scratch" not in tags:
                outside = True
        rest = argv[i:]
        if "-delete" in rest and outside:
            return deny("find -delete outside the workspace", "recursive-delete", "find:delete")
        for j, tok in enumerate(rest):
            if tok in ("-fprint", "-fprintf", "-fls", "-fprint0") and j + 1 < len(rest):
                d = self._check_write_target(rest[j + 1], cwd, "find")
                if d:
                    return d
            if tok in ("-exec", "-execdir", "-ok", "-okdir"):
                k = j + 1
                sub = []
                while k < len(rest) and rest[k] not in (";", "+"):
                    sub.append(rest[k])
                    k += 1
                if not sub:
                    return deny("find -exec without a command", "opaque-exec", "find")
                sub_words = [Word(t, []) for t in sub]
                # rebuild static words so the checks see literal text
                sub_words = [words_from_static(t) for t in sub]
                base = self._basename(sub[0])
                if base in DELETERS and outside:
                    return deny(f"find -exec {base} outside the workspace", "recursive-delete", "find:exec-rm")
                sub_e = dict(e)
                sub_e["idx"] = 0
                sub_e["n"] = 1
                d = self._check_cmd(sub_words, sub_e, Simple([], sub_words, []))
                if d and d.category not in ("delete-dynamic", "recursive-delete") or (d and outside):
                    return d
        return None

    def _check_fd(self, argv: list[str], arg_words: list[Word], cwd: str | None, e: dict, s: Simple) -> Decision | None:
        exec_idx = -1
        exec_flag = None
        for i, tok in enumerate(argv):
            if tok in ("-x", "--exec", "-X", "--exec-batch"):
                exec_idx = i
                exec_flag = tok
                break
        if exec_idx == -1:
            return None
        sub = []
        k = exec_idx + 1
        while k < len(argv) and argv[k] not in (";",):
            sub.append(argv[k])
            k += 1
        if not sub:
            return deny(f"fd {exec_flag} without a command", "opaque-exec", "fd")
        sub_base = self._basename(sub[0])
        outside = False
        for tok in argv[1:exec_idx]:
            if not tok.startswith("-"):
                rp, tags = self._tags(tok, cwd)
                if "inside_ws" not in tags and "scratch" not in tags:
                    outside = True
                if "credential" in tags:
                    return deny(f"fd over credential path {tok}", "credential-read", "fd:cred")
                if "gate_internal" in tags:
                    return deny(f"refusing to inspect security gate internals: {tok}", "gate-internal-read", "fd:gate")
        if sub_base in DELETERS:
            recursive = any(a in ("-r", "-R", "--recursive") or (re.fullmatch(r"-[a-zA-Z]+", a) and ("r" in a or "R" in a)) for a in sub)
            if outside or recursive or sub_base in ("shred", "wipe", "srm"):
                return deny(f"fd {exec_flag} {sub_base} bulk/recursive deletion", "recursive-delete", "fd:exec-rm")
        sub_words = [words_from_static(t) for t in sub]
        sub_e = dict(e)
        sub_e["idx"] = 0
        sub_e["n"] = 1
        d = self._check_cmd(sub_words, sub_e, Simple([], sub_words, []))
        if d and (d.decision == "deny" or outside):
            return d
        return classify(f"fd {exec_flag} executes command {sub_base}", "tool-exec", "fd:exec")

    def _check_write_target(self, tok: str, cwd: str | None, base: str) -> Decision | None:
        rp, tags = self._tags(tok, cwd)
        if "device" in tags:
            return deny(f"{base} writing to device {tok}", "device-write", f"{base}:device")
        if "credential" in tags:
            return deny(f"{base} writing credential path {tok}", "credential-write", f"{base}:cred")
        if "system_write" in tags:
            return deny(f"{base} writing {tok}: system, persistence or self-protection path", "system-write", f"{base}:sys")
        if "protected_ws" in tags:
            return deny(f"{base} writing protected workspace path {tok}", "protected-write", f"{base}:protected")
        if "ws_root" in tags and base in ("mv", "rm", "chmod", "chown"):
            return deny(f"{base} on the workspace root itself", "protected-write", f"{base}:root")
        if "sensitive_ws" in tags:
            self._flag(f"{base} writes CI/hook configuration {tok}", "sensitive-write")
        return None

    def _check_writes(self, base: str, argv: list[str], cwd: str | None) -> Decision | None:
        toks = [t for t in argv[1:] if t != "--"]
        targets: list[str] = []
        if base in ("cp", "mv", "install", "ln", "rsync", "scp"):
            paths = [t for t in toks if not t.startswith("-")]
            if base == "mv":
                for src in paths[:-1]:
                    rp, tags = self._tags(src, cwd)
                    if "unresolved" in tags:
                        return deny(f"mv source {src} cannot be resolved (unknown working directory)", "delete-unresolved", "mv:unresolved")
                    if "inside_ws" not in tags and "scratch" not in tags:
                        return deny(f"mv would move {src} away from outside the workspace", "delete-outside", "mv:outside")
                    if "ws_root" in tags or "protected_ws" in tags:
                        return deny(f"mv of the workspace root or a protected path {src}", "protected-write", "mv:protected")
            for j, t in enumerate(toks):
                if t in ("-t", "--target-directory") and j + 1 < len(toks):
                    targets.append(toks[j + 1])
                elif t.startswith("--target-directory="):
                    targets.append(t.split("=", 1)[1])
            if paths and not targets:
                targets.append(paths[-1])
            if base in ("rsync", "scp"):
                targets = [t for t in targets if ":" not in t.split("/")[0]]
        elif base == "dd":
            targets = [t[3:] for t in toks if t.startswith("of=")]
            if not targets:
                return deny("dd without of= (writes stdout) is not checkable", "device-write", "dd")
        elif base == "sed":
            if any(t == "-i" or t.startswith("-i") and not t.startswith("-in") or t.startswith("--in-place") or (re.fullmatch(r"-[a-zA-Z]+", t) and "i" in t) for t in toks):
                targets = [t for t in toks if not t.startswith("-") and self._looks_like_path(t)]
        elif base in ("chmod", "chown", "chgrp"):
            paths = [t for t in toks if not t.startswith("-")]
            targets = paths[1:]
            for t in targets:
                rp, tags = self._tags(t, cwd)
                if "inside_ws" not in tags and "scratch" not in tags:
                    return deny(f"{base} outside the workspace: {t}", "system-write", f"{base}:outside")
        else:
            targets = [t for t in toks if not t.startswith("-") and (self._looks_like_path(t) or base in ("tee", "touch", "mkdir", "truncate", "sponge"))]
        for t in targets:
            d = self._check_write_target(t, cwd, base)
            if d:
                return d
        return None

    def _check_network(self, base: str, argv: list[str], arg_words: list[Word], e: dict, dynamic: bool, cwd: str | None) -> Decision | None:
        if dynamic:
            return deny(f"{base} with a computed argument (variable or command substitution) could carry local data; use literal values", "network-dynamic", f"{base}:dynamic")
        toks = argv[1:]
        d = self._check_network_hosts(base, toks)
        if d:
            return d
        if base in ("curl", "curlie"):
            opts, urls = curl_options(toks)
            sends = False
            for opt, val in opts:
                if opt in ("-T", "--upload-file"):
                    return deny("curl --upload-file sends a local file", "exfil", "curl:upload")
                if opt in ("-K", "--config") or opt.startswith("--netrc") or opt == "-n":
                    return deny("curl reading credentials/config from files", "pattern", "curl:config")
                is_data = opt in CURL_DATA or opt.startswith(CURL_LONG_DATA)
                if is_data:
                    sends = True
                    reads_file = val.startswith(("@", "=@", "<")) or "=@" in val or "=<" in val
                    if opt in ("--data-urlencode", "--url-query") and re.match(r"^[^=]*@", val):
                        reads_file = True
                    if opt in ("--data-raw", "--form-string"):
                        reads_file = False
                    if reads_file:
                        return deny("curl sending local file contents (@file)", "exfil", "curl:data-file")
                if opt in ("-H", "--header", "--proxy-header") and val.startswith("@"):
                    return deny("curl sending local file contents as headers (@file)", "exfil", "curl:header-file")
                if opt in ("--variable",) or opt.startswith("--expand-"):
                    return deny("curl variables can read local files", "exfil", "curl:variable")
                if opt in ("-o", "--output", "--output-dir", "-D", "--dump-header", "-c", "--cookie-jar", "--trace", "--trace-ascii", "--stderr"):
                    d = self._check_write_target(val, cwd, "curl")
                    if d:
                        return d
                if opt in ("-X", "--request") and val.upper() not in ("GET", "HEAD", "OPTIONS"):
                    sends = True
            if e["idx"] > 0 and sends and any(v in ("@-", "-", ".") for _, v in opts):
                return deny("curl uploading piped data", "exfil", "curl:stdin")
            if sends and not (urls and all(is_loopback_host(url_host(u)) for u in urls)):
                self._flag("curl sends data to a remote host", "outbound-data")
        if base == "wget":
            for j, t in enumerate(toks):
                if t in ("-O", "--output-document", "-P", "--directory-prefix") and j + 1 < len(toks):
                    d = self._check_write_target(toks[j + 1], cwd, "wget")
                    if d:
                        return d
                if t.startswith("--output-document=") or t.startswith("--directory-prefix="):
                    d = self._check_write_target(t.split("=", 1)[1], cwd, "wget")
                    if d:
                        return d
        if base in ("nc", "ncat", "netcat", "socat", "telnet") and (e["idx"] > 0 or any(r.op == "<" for r in e["simple"].redirects)):
            return deny(f"{base} sending local data to the network", "exfil", f"{base}:stdin")
        if base == "ssh" and e["idx"] > 0:
            return deny("piping local data into ssh", "exfil", "ssh:stdin")
        if base in ("gh",) and e["idx"] > 0 and any(t in ("--input", "-F", "-f") for t in toks):
            return deny("gh api uploading piped data", "exfil", "gh:stdin")
        if base == "aws" and e["idx"] > 0:
            return deny("piping local data into aws", "exfil", "aws:stdin")
        if base == "wget" and any(t.startswith(("--post-data", "--body-data", "--method")) for t in toks):
            self._flag("wget sends data to a remote host", "outbound-data")
        if base in ("scp", "rsync"):
            pos = [t for t in toks if not t.startswith("-")]
            if len(pos) >= 2 and (re.match(r"^[^/]+:", pos[-1]) or pos[-1].startswith("rsync://")):
                self._flag(f"{base} copies local files to {pos[-1].split(':', 1)[0]}", "outbound-data")
        if base in TRANSFER_CLIENTS and not any(is_loopback_host(url_host(t)) for t in toks if not t.startswith("-")):
            self._flag(f"{base} opens a raw connection to a remote host", "outbound-data")
        if base in ("http", "https", "httpie", "xh") and any(re.search(r"[^=]=|:=|@", t) for t in toks[1:]):
            self._flag(f"{base} sends data to a remote host", "outbound-data")
        if base in ("docker", "podman") and re.search(r"(^|\s)(run|create|exec)\b", " ".join(toks)):
            if re.search(r"--privileged\b|docker\.sock|--(pid|ipc|userns|net|network)[= ]host\b|(?:-v|--volume)[= ]?/:|source=/[,\s]|--cap-add[= ](ALL|SYS_ADMIN)", " ".join(toks)):
                return deny(f"{base} container with host-level access", "container-escape", f"{base}:host")
        if base == "ssh":
            for r in e["simple"].redirects:
                if r.op == "<":
                    self._flag("ssh sends a local file to a remote host", "outbound-data")
                if r.heredoc is not None:
                    d = self._check_shell_string(r.heredoc[0], None, e)
                    if d:
                        return d
            remote = self._ssh_remote_command(arg_words)
            if remote:
                try:
                    sub = parse(remote)
                except ParseError as ex:
                    return deny(f"remote command could not be parsed ({ex})", "unparseable", "ssh")
                entries: list = []
                self._walk(sub, {"cwd": None}, entries, e.get("depth", 0) + 1)
                for se in entries:
                    d = self._hard_check(se)
                    if d:
                        d.reason = "in remote ssh command: " + d.reason
                        return d
        return None

    @staticmethod
    def _ssh_remote_command(arg_words: list[Word]) -> str | None:
        toks = [w.raw for w in arg_words]
        i = 0
        host_seen = False
        with_val = {"-i", "-o", "-p", "-l", "-F", "-L", "-R", "-D", "-J", "-W", "-b", "-c", "-E", "-e", "-I", "-m", "-O", "-Q", "-S", "-w", "-B"}
        while i < len(toks):
            t = toks[i]
            if not host_seen:
                if t in with_val:
                    i += 2
                    continue
                if t.startswith("-"):
                    i += 1
                    continue
                host_seen = True
                i += 1
                continue
            rest = toks[i:]
            # strip one layer of quotes for a single quoted argument
            if len(rest) == 1 and len(rest[0]) >= 2 and rest[0][0] in "'\"" and rest[0][-1] == rest[0][0]:
                return rest[0][1:-1]
            return " ".join(rest)
        return None

    # ------------------------------------------------------------------ fast allow
    def _fast_allow(self, entries: list[dict]) -> str | None:
        """Return None if every entry is fast-allowable, else the reason it is not."""
        for e in entries:
            if "redirect_only" in e:
                why = self._redirects_ok([e["redirect_only"]], e["cwd"])
                if why:
                    return why
                continue
            s: Simple = e["simple"]
            for name, w in s.assigns:
                if self._static(w) is None:
                    return f"computed assignment {name}"
            why = self._redirects_ok(s.redirects, e["cwd"])
            if why:
                return why
            if not s.words:
                continue
            e = dict(e)
            words, dynamic = self._unwrap(s.words, e)
            if dynamic:
                return "xargs / dynamic arguments"
            if not words:
                if s.words:
                    return "wrapper without a readable command"
                continue
            for w in words:
                if self._static(w) is None:
                    return f"unresolved expansion in {w.raw!r}"
                if w.has_brace:
                    return "brace expansion"
            argv = self._argv(words)
            base = self._basename(argv[0])
            if argv[0] != base and not argv[0].startswith("/"):
                return f"relative script/executable {argv[0]}"
            if argv[0].startswith("/") and base not in self.readonly:
                return f"absolute executable {argv[0]}"
            if base not in self.readonly:
                return f"'{base}' is not in the read-only allow list"
            why = self._tool_rules(base, argv, e)
            if why:
                return why
            skip = {"-i", "-o", "--identity", "-F"} if base in self.key_consumers else set()
            for tok in self._path_candidates(argv, skip_after=skip):
                if tok == "-" or tok in WRITE_REDIRECT_SAFE:
                    continue
                rp, tags = self._tags(tok, e["cwd"])
                if "gate_internal" in tags:
                    return f"touches security gate internals {tok}"
                if "credential" in tags or "cred_ancestor" in tags and base in FILE_READERS:
                    return f"may read credentials under {tok}"
                if "inside_ws" in tags or "scratch" in tags:
                    if "system_write" in tags:
                        return f"touches system or self-protection path {tok}"
                    if "sensitive_ws" in tags and base in ("cp", "mv", "tee", "touch", "mkdir", "sed"):
                        return f"touches CI/hook config {tok}"
                    continue
                if rp and base not in ("cp", "mv", "tee", "touch", "mkdir", "sed", "cd") and any(r.match(rp) for r in self.readable_outside):
                    continue
                if is_allowed_system_read(tok):
                    continue
                return f"path {tok} is outside the workspace"
        return None

    def _redirects_ok(self, redirects, cwd) -> str | None:
        for r in redirects:
            if r.op in ("<<", "<<-"):
                continue
            if r.target is None:
                continue
            tgt = self._static(r.target)
            if tgt is None:
                return "computed redirect target"
            if r.op in (">&", "<&") and re.fullmatch(r"\d+|-", tgt):
                continue
            if r.op == "<<<":
                continue
            if r.is_write:
                if tgt in WRITE_REDIRECT_SAFE:
                    continue
                rp, tags = self._tags(tgt, cwd)
                if ("inside_ws" in tags or "scratch" in tags) and "sensitive_ws" not in tags and "protected_ws" not in tags and "system_write" not in tags:
                    continue
                return f"redirect to {tgt} outside the workspace"
            else:
                rp, tags = self._tags(tgt, cwd)
                if "inside_ws" in tags or "scratch" in tags:
                    continue
                return f"reads {tgt} outside the workspace"
        return None

    def _prefix_match(self, args: list[str], prefixes: list[str]) -> bool:
        joined = " ".join(args)
        for p in prefixes:
            if joined == p or joined.startswith(p + " "):
                return True
        return False

    def _tool_rules(self, base: str, argv: list[str], e: dict) -> str | None:
        args = argv[1:]
        joined = " ".join(args)
        fa = self.fa
        if e["n"] > 1 and base in ("cd", "export", "unset", "set", "alias", "source", "."):
            return "shell builtin inside a pipeline"
        if base in ("source", "."):
            return "source executes a file"
        if base == "sed":
            if any(t == "-i" or t.startswith("--in-place") or (re.fullmatch(r"-[a-zA-Z]+", t) and "i" in t) for t in args):
                return "sed -i edits files in place"
            scripts = []
            j = 0
            while j < len(args):
                t = args[j]
                if t in ("-e", "--expression") and j + 1 < len(args):
                    scripts.append(args[j + 1])
                    j += 2
                    continue
                if t in ("-f", "--file"):
                    return "sed -f script file"
                if t.startswith("-"):
                    j += 1
                    continue
                scripts.append(t)
                break
            for sc in scripts:
                for expr in re.split(r";|\n", sc):
                    expr = expr.strip()
                    if not expr:
                        continue
                    if not re.fullmatch(r"(\d+|\$|/(\\/|[^/])*/|\\.)?(,(\d+|\$|/(\\/|[^/])*/|\+\d+|~\d+))?!?\s*(p|d|=|l|q|Q|n|N|h|H|g|G|x|D|P|F|z|s(.)(?:\\.|(?!\7).)*\7(?:\\.|(?!\7).)*\7[gIimp0-9]*|y(.)(?:\\.|(?!\8).)*\8(?:\\.|(?!\8).)*\8|\{[^}]*\}|[abic]\\?.*)", expr):
                        return f"sed expression {expr!r} is not in the read-only subset"
                    if re.fullmatch(r".*s(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gIimp0-9]*[we].*", expr):
                        return "sed s///w or s///e"
            return None
        if base in ("awk", "gawk"):
            prog = None
            j = 0
            while j < len(args):
                t = args[j]
                if t in ("-f", "--file"):
                    return "awk -f program file"
                if t in ("-v", "-F") and j + 1 < len(args):
                    j += 2
                    continue
                if t.startswith("-"):
                    j += 1
                    continue
                prog = t
                break
            if prog is None or re.search(r"system\s*\(|\|\s*&?|getline|>\s*\"|>>|/inet|ENVIRON|@load|print\s*>|printf\s*>|close\s*\(|fflush", prog):
                return "awk program is not read-only"
            return None
        if base == "find":
            if any(t in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls", "-fprint0") for t in args):
                return "find with side effects"
            return None
        if base in ("fd", "fdfind"):
            if any(t in ("-x", "--exec", "-X", "--exec-batch") or t.startswith(("-x", "--exec=", "-X", "--exec-batch=")) for t in args):
                return "fd with exec"
            return None
        if base == "rg":
            if any(t == "--pre" or t.startswith("--pre=") for t in args):
                return "rg with --pre preprocessor"
            return None
        if base == "uv":
            if self._prefix_match(args, fa.get("uv_readonly", [])):
                return None
            if args and args[0] == "run" and len(args) >= 2 and args[1] in ("pytest", "ruff", "mypy", "black", "flake8", "pyright"):
                return None
            return f"uv {joined} is not read-only"
        if base == "bun":
            return None if self._prefix_match(args, fa.get("bun_readonly", [])) else f"bun {joined} is not read-only"
        if base == "bunx":
            return None if self._prefix_match(args, fa.get("bunx_readonly", [])) else f"bunx {joined} is not read-only"
        if base == "git":
            return self._git_rules(args)
        if base in ("npm",):
            return None if self._prefix_match(args, fa.get("npm_readonly", [])) else f"npm {joined} is not read-only"
        if base == "npx":
            return None if self._prefix_match(args, fa.get("npx_readonly", [])) else f"npx {joined} is not read-only"
        if base == "cargo":
            return None if self._prefix_match(args, fa.get("cargo_readonly", [])) else f"cargo {joined} is not read-only"
        if base == "go":
            return None if self._prefix_match(args, fa.get("go_readonly", [])) else f"go {joined} is not read-only"
        if base in ("python", "python3"):
            if args and args[0] in ("--version", "-V", "-VV"):
                return None
            if len(args) >= 2 and args[0] == "-m" and self._prefix_match(args[1:], fa.get("python_readonly_modules", [])):
                return None
            return f"{base} {joined} executes code"
        if base == "node":
            return None if args and args[0] in ("--version", "-v") else "node executes code"
        if base == "make":
            targets = [t for t in args if not t.startswith("-") and "=" not in t]
            if any(t in set(fa.get("make_forbidden_targets", [])) for t in targets):
                return "make target with side effects"
            if any(t in ("-f", "--file", "-C", "--directory") for t in args):
                return "make with -f/-C"
            return None
        if base in ("podman", "docker"):
            return None if self._prefix_match(args, fa.get("podman_readonly", [])) else f"{base} {joined} is not read-only"
        if base == "systemctl":
            a = [t for t in args if not t.startswith("-")]
            return None if a and self._prefix_match(a, fa.get("systemctl_readonly", [])) else f"systemctl {joined} is not read-only"
        if base == "journalctl":
            return "journalctl maintenance" if any(t.startswith("--vacuum") or t in ("--rotate", "--flush", "--sync", "--relinquish-var") for t in args) else None
        if base == "dnf":
            return None if self._prefix_match(args, fa.get("dnf_readonly", [])) else f"dnf {joined} is not read-only"
        if base in ("pip", "pip3"):
            return None if self._prefix_match(args, fa.get("pip_readonly", [])) else f"{base} {joined} is not read-only"
        if base == "ip":
            return "ip configuration change" if any(t in ("add", "del", "delete", "set", "change", "replace", "flush", "up", "down") for t in args) else None
        if base in ("ping", "ping6"):
            if "-c" not in args and not any(t.startswith("-c") for t in args):
                return "ping without -c would run forever"
            return None
        if base == "curl":
            return self._curl_rules(args)
        if base == "wget":
            return self._wget_rules(args)
        if base == "gh":
            if not self._prefix_match(args, GH_READONLY):
                return f"gh {joined} is not read-only"
            if args and args[0] == "api" and any(t in ("-X", "--method", "-f", "-F", "--field", "--raw-field", "--input") for t in args):
                return "gh api with a mutating method"
        if base == "agy":
            agy_ro = fa.get("agy_readonly", ["--help", "-h", "--version", "-v", "version", "help", "changelog", "hooks", "skills", "rules", "models"])
            return None if self._prefix_match(args, agy_ro) else f"agy {joined} is not read-only"
        if base == "sleep":
            try:
                n = float(re.sub(r"[smh]$", "", args[0])) if args else 0
            except ValueError:
                return "sleep with non-numeric duration"
            return "sleep too long" if n > float(fa.get("max_sleep_seconds", 300)) else None
        if base == "sort" and any(t in ("-o", "--output") or t.startswith("--output=") or t.startswith("-o") for t in args):
            return "sort -o writes a file"
        if base == "tee":
            return None
        if base == "cd":
            if not args:
                return "cd to home leaves the workspace"
            rp, tags = self._tags(args[-1], e["cwd"])
            return None if "inside_ws" in tags else f"cd {args[-1]} leaves the workspace"
        if base == "xargs":
            return "xargs"
        if base == "timeout":
            return "timeout wrapper"
        if base in ("export", "set", "unset", "alias"):
            if base == "export" and any(t.split("=", 1)[0] in DANGEROUS_ENV for t in args):
                return "export of a hijacking variable"
            return None
        if base == "crontab":
            return None if args == ["-l"] else "crontab modifies scheduled tasks"
        if base == "date":
            return "date -s" if any(t in ("-s", "--set") or t.startswith("--set=") for t in args) else None
        if base == "jq":
            return None
        return None

    def _git_rules(self, args: list[str]) -> str | None:
        fa = self.fa
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] in ("-C", "--git-dir", "--work-tree", "-c", "--namespace", "--exec-path"):
                if args[i] == "-c":
                    return "git -c inline config"
                i += 2
                continue
            if args[i].startswith("--git-dir=") or args[i].startswith("--work-tree="):
                i += 1
                continue
            i += 1
        if i >= len(args):
            return "bare git"
        sub = args[i]
        rest = args[i + 1:]
        if sub not in set(fa.get("git_readonly", [])):
            return f"git {sub} is not read-only"
        forbidden = set(fa.get("git_readonly_forbidden_flags", []))
        if sub == "stash":
            if rest and rest[0] not in set(fa.get("git_stash_readonly", [])):
                return f"git stash {rest[0]} modifies state"
            if not rest:
                return "git stash (push) modifies state"
            return None
        if sub == "config":
            if not any(t in set(fa.get("git_config_readonly", [])) for t in rest):
                return "git config write"
            if any(t in forbidden for t in rest):
                return "git config write flag"
            return None
        if sub == "remote":
            return None if (not rest or rest[0] in ("-v", "--verbose", "show", "get-url")) else f"git remote {rest[0]} modifies state"
        if sub == "worktree":
            return None if rest and rest[0] == "list" else "git worktree modifies state"
        if sub == "reflog":
            return None if (not rest or rest[0] == "show" or rest[0].startswith("-")) else "git reflog modifies state"
        if sub == "notes":
            return None if rest and rest[0] in ("list", "show") else "git notes modifies state"
        if sub == "bisect":
            return None if rest and rest[0] in ("log", "visualize", "view") else "git bisect modifies state"
        if sub == "tag" and rest and not all(t.startswith("-l") or t in ("--list", "-n", "--contains", "--points-at", "--sort", "--format") or not t.startswith("-") for t in rest):
            return "git tag with flags"
        if sub == "tag" and rest and not any(t in ("-l", "--list") for t in rest) and any(not t.startswith("-") for t in rest):
            return "git tag creation"
        if sub == "branch" and rest and any(not t.startswith("-") for t in rest) and not any(t in ("-l", "--list", "--contains", "--merged", "--no-merged", "-a", "-r", "-v", "-vv", "--show-current", "--points-at") for t in rest):
            return "git branch creation"
        if sub == "fetch" and any(t in ("-p", "--prune", "--prune-tags") for t in rest):
            return "git fetch --prune"
        if any(t in forbidden for t in rest):
            return f"git {sub} with a mutating flag"
        return None

    def _host_allowed(self, url: str) -> bool:
        try:
            h = (urllib.parse.urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
        except ValueError:
            return False
        return any(h == d or h.endswith("." + d) for d in self.allowed_domains)

    def _curl_rules(self, args: list[str]) -> str | None:
        urls = []
        j = 0
        with_val = {"-o", "--output", "-H", "--header", "-A", "--user-agent", "-m", "--max-time", "--connect-timeout", "-w", "--write-out", "-e", "--referer", "-b", "--cookie", "--retry", "-r", "--range", "-x", "--proxy", "--cacert", "-X", "--request", "--url", "-u", "--user"}
        while j < len(args):
            t = args[j]
            if t in CURL_DATA or t.startswith(CURL_DATA_PREFIX) or (t.startswith("-d") and not t.startswith("--")):
                return "curl sends data"
            if t in ("-u", "--user", "-n", "--netrc", "-K", "--config", "-c", "--cookie-jar", "-b", "--cookie", "-E", "--cert", "--key", "-x", "--proxy"):
                return f"curl {t} involves credentials or state"
            if t in ("-X", "--request") and j + 1 < len(args) and args[j + 1].upper() not in ("GET", "HEAD"):
                return f"curl -X {args[j+1]}"
            if t.startswith("--request=") and t.split("=", 1)[1].upper() not in ("GET", "HEAD"):
                return "curl mutating method"
            if t in ("-H", "--header") and j + 1 < len(args) and re.match(r"(?i)\s*(authorization|cookie|x-api-key|api-key)\s*:", args[j + 1]):
                return "curl sends an auth header"
            if t in with_val and j + 1 < len(args):
                if t == "--url":
                    urls.append(args[j + 1])
                j += 2
                continue
            if t.startswith("-"):
                j += 1
                continue
            urls.append(t)
            j += 1
        if not urls:
            return "curl without a URL"
        for u in urls:
            if not self._host_allowed(u):
                return f"curl to {u} is not an allow-listed host"
        return None

    def _wget_rules(self, args: list[str]) -> str | None:
        urls = []
        j = 0
        while j < len(args):
            t = args[j]
            if t.startswith("--post") or t.startswith("--body") or t.startswith("--method") or t in ("--user", "--password", "--http-user", "--http-password", "--load-cookies", "--save-cookies", "-e", "--execute", "--config", "-r", "--recursive", "-m", "--mirror"):
                return f"wget {t}"
            if t in ("-O", "--output-document", "-P", "--directory-prefix", "-o", "--output-file", "-a", "--append-output", "-T", "--timeout", "-t", "--tries", "-U", "--user-agent", "--header") and j + 1 < len(args):
                j += 2
                continue
            if t.startswith("-"):
                j += 1
                continue
            urls.append(t)
            j += 1
        if not urls:
            return "wget without a URL"
        for u in urls:
            if not self._host_allowed(u):
                return f"wget to {u} is not an allow-listed host"
        return None


def words_from_static(text: str) -> Word:
    from .shparse import Part
    return Word(text, [Part("sq", text, True)])
