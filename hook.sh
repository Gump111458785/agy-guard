#!/bin/sh
# Agy Guard PreToolUse hook entrypoint.
# Current Antigravity hooks fail OPEN on non-zero exit/crash/invalid JSON,
# so we MUST always exit 0 and emit valid JSON {"decision": "deny", ...} on error.

DIR=$(cd "$(dirname "$0")" && pwd)

# Prefer python3.11 if installed and executable, otherwise system python3 (3.9+ supported)
PY=""
if [ -n "${AGY_GUARD_PYTHON:-}" ] && command -v "$AGY_GUARD_PYTHON" >/dev/null 2>&1; then
  PY="$AGY_GUARD_PYTHON"
elif [ -x "$HOME/.local/bin/python3.11" ]; then
  PY="$HOME/.local/bin/python3.11"
elif command -v python3 >/dev/null 2>&1; then
  PY="$(command -v python3)"
fi

if [ -z "$PY" ]; then
  printf '%s\n' '{"decision":"deny","reason":"[agy-guard/bootstrap] python3 not found; fail-closed"}'
  exit 0
fi

OUT=$(PYTHONPATH="$DIR${PYTHONPATH:+:$PYTHONPATH}" "$PY" -m agy_guard.engine 2>/dev/null)
RC=$?
if [ "$RC" -ne 0 ] || [ -z "$OUT" ]; then
  printf '%s\n' '{"decision":"deny","reason":"[agy-guard/bootstrap] hook engine failed; fail-closed"}'
  exit 0
fi

printf '%s\n' "$OUT"
exit 0
