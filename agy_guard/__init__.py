"""Agy Guard — Integrated macOS PreToolUse auto-approval & safety gate for Google Antigravity.

Built on the MIT-licensed policy engine from onkarbadve/agy-auto, enhanced with:
- Native Antigravity `auto_approve` / `ask` / `deny` mode (keeps sandbox-exec alive!)
- Current Antigravity tool schemas (`read_file`/`write_file`/`edit_file`, `BypassSandbox`, `call_mcp_tool`)
- macOS system, keychain, LaunchAgents & Antigravity state hardening
- Python 3.9+ zero-dependency runtime
- CSPRNG single-use approval tokens, fail-closed exit-0 wrapper, pause switch
- Localhost-only secured Web Console + CLI (`doctor`, `check`, `stats`, `logs`, `install`)
"""

__version__ = "1.1.0"
