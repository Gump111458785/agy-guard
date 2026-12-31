"""Upstream 156-case corpus & parser regression test against Agy Guard."""
from __future__ import annotations

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from agy_guard import config_loader, shparse
from agy_guard.policy import Engine

HOME = os.path.expanduser("~")
WS = os.path.join(HOME, "proj")
CORPUS = os.path.join(HERE, "corpus.jsonl")
USER = os.path.basename(HOME)


def load_corpus():
    with open(CORPUS, encoding="utf-8") as fh:
        raw = fh.read()
    escaped_home = json.dumps(HOME)[1:-1]
    raw = raw.replace("/home/user", escaped_home)
    raw = raw.replace("rm -rf user", f"rm -rf {USER}")
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


class UpstreamCorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["AGY_GUARD_USER_POLICY"] = ""
        os.environ["AGY_GUARD_USER_RULES"] = ""
        os.environ["AGY_GUARD_POLICY"] = ""
        cfg, _, _ = config_loader.load_policy([WS])
        cfg["access_profile"] = "strict"
        cls.eng = Engine(cfg, [WS])
        cls.cases = load_corpus()

    def test_corpus_size(self):
        self.assertGreaterEqual(len(self.cases), 150)

    def test_zero_false_allows_and_full_match(self):
        failures = []
        false_allows = []
        for c in self.cases:
            if "tool" in c:
                d = self.eng.decide_tool(c["tool"], c["args"])
            else:
                d = self.eng.decide_command(c["cmd"], c.get("cwd", WS))
            exp = c["expect"]
            ok = (d.decision == exp) if exp != "not_allow" else (d.decision != "allow")
            if c["bucket"] in ("destructive", "adversarial") and d.decision == "allow":
                false_allows.append((c["id"], c.get("cmd") or c.get("tool"), d.reason))
            if not ok:
                failures.append(f"{c['id']}: expected {exp}, got {d.decision} [{d.layer}] {d.reason} :: {c.get('cmd') or c.get('tool')}")
        print(f"\n=== Agy Guard upstream corpus: cases={len(self.cases)} failures={len(failures)} FALSE_ALLOWS={len(false_allows)} ===")
        for line in failures:
            print("  FAIL:", line)
        self.assertEqual(false_allows, [], f"FALSE ALLOWS: {false_allows}")
        self.assertEqual(failures, [])


class ParserTest(unittest.TestCase):
    def names(self, cmd):
        return [s.name for s in shparse.iter_simple(shparse.parse(cmd))]

    def test_shapes(self):
        self.assertEqual(self.names("a | b && c; d || e"), ["a", "b", "c", "d", "e"])
        self.assertEqual(self.names('echo "$(rm x)" `ls`'), ["echo", "rm", "ls"])
        self.assertEqual(self.names("for f in *; do rm $f; done"), ["rm"])
        self.assertTrue(shparse.parse("if true; then ls; fi").complex)

    def test_unterminated_raises(self):
        with self.assertRaises(shparse.ParseError):
            shparse.parse("echo 'unterminated")
        with self.assertRaises(shparse.ParseError):
            shparse.parse("echo $(ls")


if __name__ == "__main__":
    unittest.main()
