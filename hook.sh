#!/bin/sh
# Agy Guard PreToolUse hook entrypoint.
# Antigravity treats a crash, a timeout, a non-zero exit, invalid JSON or an unknown decision as
# "no objection" (fail open), so every path below must print one valid decision and exit 0.

DIR=$(cd "$(dirname "$0")" && pwd)

deny() {
  printf '{"decision":"deny","reason":"[agy-guard/bootstrap] %s; fail-closed"}\n' "$1"
  exit 0
}

# Prefer python3.11 if installed and executable, otherwise system python3 (3.9+ supported)
PY=""
if [ -n "${AGY_GUARD_PYTHON:-}" ] && command -v "$AGY_GUARD_PYTHON" >/dev/null 2>&1; then
  PY="$AGY_GUARD_PYTHON"
elif [ -x "$HOME/.local/bin/python3.11" ]; then
  PY="$HOME/.local/bin/python3.11"
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
fi
[ -n "$PY" ] || deny "python3 not found"

# -I (isolated): never import from the current directory, PYTHONPATH or user site-packages.
# With plain `python -m`, a workspace that contains agy_guard/ or json.py would replace this engine.
OUT=$("$PY" -I -c 'import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module("agy_guard.engine", run_name="__main__", alter_sys=True)' "$DIR" 2>/dev/null)
RC=$?
[ "$RC" -eq 0 ] || deny "hook engine failed"

case "$OUT" in
  '{"decision": "allow"'*'}' | '{"decision": "auto_approve"'*'}' | '{"decision": "deny"'*'}' | '{"decision": "ask"'*'}' | '{"decision": "force_ask"'*'}')
    printf '%s\n' "$OUT" ;;
  *) deny "hook engine returned no usable decision" ;;
esac
exit 0
