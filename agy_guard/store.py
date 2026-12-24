"""Hardened state store: CSPRNG approval tokens, decision cache, escalation counters, audit log & stats."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any


def _flock_exclusive(fh) -> None:
    if sys.platform == "win32":
        try:
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        except Exception:
            pass
    else:
        try:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_EX)
        except Exception:
            pass


def _flock_unlock(fh) -> None:
    if sys.platform == "win32":
        try:
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        except Exception:
            pass
    else:
        try:
            import fcntl
            fcntl.flock(fh, fcntl.LOCK_UN)
        except Exception:
            pass


def _ensure_dir(d: str) -> None:
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass


class _Locked:
    def __init__(self, path: str):
        self.path = path
        self.fh = None

    def __enter__(self):
        _ensure_dir(os.path.dirname(self.path))
        self.fh = open(self.path, "a+")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        _flock_exclusive(self.fh)
        self.fh.seek(0)
        try:
            self.data = json.load(self.fh)
        except (json.JSONDecodeError, ValueError):
            self.data = {}
        return self

    def save(self):
        self.fh.seek(0)
        self.fh.truncate()
        json.dump(self.data, self.fh)
        self.fh.flush()

    def __exit__(self, *a):
        try:
            _flock_unlock(self.fh)
        finally:
            self.fh.close()


class Store:
    def __init__(self, state_dir: str, audit_dir: str, ttl_hours: float, policy_version: str):
        self.state_dir = os.path.expanduser(state_dir)
        self.audit_dir = os.path.expanduser(audit_dir)
        self.ttl = ttl_hours * 3600
        self.policy_version = policy_version

    # ---- cache (classifier decisions only)
    def cache_key(self, tool: str, normalized: str, cwd: str | None, ws: list[str], extra_hash: str = "") -> str:
        h = hashlib.sha256()
        h.update("|".join([self.policy_version, tool, normalized, cwd or "", ",".join(ws), extra_hash]).encode("utf-8"))
        return h.hexdigest()[:32]

    def cache_get(self, key: str):
        path = os.path.join(self.state_dir, "cache.json")
        if not os.path.exists(path):
            return None
        with _Locked(path) as lk:
            ent = lk.data.get(key)
            if not ent:
                return None
            if time.time() - ent.get("ts", 0) > self.ttl:
                del lk.data[key]
                lk.save()
                return None
            return ent

    def cache_put(self, key: str, decision: str, reason: str) -> None:
        path = os.path.join(self.state_dir, "cache.json")
        with _Locked(path) as lk:
            now = time.time()
            if len(lk.data) > 2000:
                lk.data = {k: v for k, v in lk.data.items() if now - v.get("ts", 0) <= self.ttl}
            lk.data[key] = {"decision": decision, "reason": reason, "ts": now}
            lk.save()

    # ---- conversational single-use approvals (upgraded to 48-bit CSPRNG token)
    def create_approval(self, conversation_id: str, tool: str, normalized: str, cwd: str | None, ttl_s: int = 300) -> str:
        token = secrets.token_hex(6)  # 12 hex chars, cryptographically unpredictable
        path = os.path.join(self.state_dir, "approvals.json")
        with _Locked(path) as lk:
            now = time.time()
            if len(lk.data) > 100:
                lk.data = {k: v for k, v in lk.data.items() if now - v.get("created_at", 0) <= 3600}
            lk.data[token] = {
                "conv": conversation_id,
                "tool": tool,
                "norm": normalized,
                "cwd": cwd,
                "created_at": now,
                "expires_at": now + ttl_s,
                "consumed": False,
            }
            lk.save()
        return token

    def consume_approval(self, token: str, conversation_id: str, tool: str, normalized: str, cwd: str | None) -> bool:
        path = os.path.join(self.state_dir, "approvals.json")
        if not os.path.exists(path):
            return False
        with _Locked(path) as lk:
            rec = lk.data.get(token)
            if not rec or rec.get("consumed"):
                return False
            now = time.time()
            if now > rec.get("expires_at", 0):
                return False
            if rec.get("conv") and conversation_id and rec.get("conv") != conversation_id:
                return False
            if rec.get("tool") != tool or rec.get("norm") != normalized or rec.get("cwd") != cwd:
                return False
            rec["consumed"] = True
            lk.save()
            return True

    # ---- escalation counters
    def bump_denial(self, conversation_id: str, intent: str) -> int:
        safe_conv = "".join(c for c in (conversation_id or "no-conversation") if c.isalnum() or c in "-_")[:80] or "no-conversation"
        path = os.path.join(self.state_dir, "sessions", f"{safe_conv}.json")
        with _Locked(path) as lk:
            n = int(lk.data.get(intent, 0)) + 1
            lk.data[intent] = n
            lk.data["_updated"] = time.time()
            lk.save()
            return n

    # ---- audit log
    def audit(self, conversation_id: str, record: dict) -> None:
        _ensure_dir(self.audit_dir)
        safe_conv = "".join(c for c in (conversation_id or "no-conversation") if c.isalnum() or c in "-_")[:80] or "no-conversation"
        path = os.path.join(self.audit_dir, f"{safe_conv}.jsonl")
        line = json.dumps(record, ensure_ascii=False, default=str)
        with open(path, "a", encoding="utf-8") as fh:
            _flock_exclusive(fh)
            try:
                fh.write(line + "\n")
            finally:
                _flock_unlock(fh)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def read_audit_records(audit_dir: str, days: int | None = None, limit: int | None = None, decision_filter: str | None = None) -> list[dict[str, Any]]:
    audit_dir = os.path.expanduser(audit_dir)
    if not os.path.isdir(audit_dir):
        return []
    cutoff = None
    if days is not None and days > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    records: list[dict[str, Any]] = []
    files = sorted(
        (os.path.join(audit_dir, f) for f in os.listdir(audit_dir) if f.endswith(".jsonl")),
        key=lambda p: os.path.getmtime(p),
        reverse=True,
    )
    for fp in files:
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if decision_filter and rec.get("decision") != decision_filter:
                        continue
                    if cutoff is not None:
                        ts_str = rec.get("ts")
                        if ts_str:
                            try:
                                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                                if ts.tzinfo is None:
                                    ts = ts.replace(tzinfo=timezone.utc)
                                if ts < cutoff:
                                    continue
                            except ValueError:
                                pass
                    records.append(rec)
        except OSError:
            continue
    records.sort(key=lambda r: r.get("ts", ""), reverse=True)
    if limit is not None and limit > 0:
        records = records[:limit]
    return records


def compute_stats(audit_dir: str, days: int = 7) -> dict[str, Any]:
    recs = read_audit_records(audit_dir, days=days)
    decisions: Counter[str] = Counter()
    layers: Counter[str] = Counter()
    tools: Counter[str] = Counter()
    denied_reasons: Counter[str] = Counter()
    latencies: list[int] = []
    bypass_count = 0

    for r in recs:
        dec = str(r.get("decision") or "unknown")
        decisions[dec] += 1
        layers[str(r.get("layer") or "unknown")] += 1
        tools[str(r.get("tool") or "unknown")] += 1
        if r.get("bypass_sandbox"):
            bypass_count += 1
        if dec in ("deny", "ask", "force_ask"):
            denied_reasons[str(r.get("reason") or "")[:90]] += 1
        lat = r.get("latency_ms")
        if isinstance(lat, (int, float)):
            latencies.append(int(lat))

    latencies.sort()
    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    p95_ms = latencies[int(len(latencies) * 0.95) - 1] if latencies else 0
    return {
        "days": days,
        "total": len(recs),
        "decisions": dict(decisions),
        "layers": dict(layers),
        "top_tools": tools.most_common(10),
        "top_blocked_reasons": denied_reasons.most_common(8),
        "bypass_sandbox_calls": bypass_count,
        "avg_latency_ms": avg_ms,
        "p95_latency_ms": p95_ms,
    }
