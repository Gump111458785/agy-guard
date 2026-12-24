# Third-Party Attribution & Notice

## 1. `onkarbadve/agy-auto` (MIT License)
- Repository: https://github.com/onkarbadve/agy-auto
- Copyright (c) 2026 Onkar Badve
- Components adapted into `agy_guard/`:
  - `shparse.py` — conservative POSIX shell AST parser
  - `paths.py` — path normalization, symlink resolution, self-protection & credential classification (extended for macOS and `agy-guard` state paths)
  - `policy.py` — deterministic Hard-Deny & Fast-Allow engine (extended for current Antigravity `read_file`/`write_file`/`edit_file`, `call_mcp_tool` allow/deny)
  - `classifier.py` — optional OpenAI-compatible LLM classifier with prompt-injection hardening (extended with `BypassSandbox` warning)
  - `store.py` — locked cache/escalation/audit store (upgraded with CSPRNG single-use tokens, stats & log queries)
  - `policy/default.toml` & `tests/corpus.jsonl` — default security policy and 156-case regression corpus

## 2. `jjyr/any-auto` (MIT License)
- Repository: https://github.com/jjyr/any-auto
- UX concepts adopted (clean-room reimplementation in Python):
  - `doctor` local readiness diagnostics
  - Audit statistics breakdown
