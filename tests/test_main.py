import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sigma_esle as m  # noqa: E402

S = Path(__file__).resolve().parent.parent / "samples"
RULE = (S / "kural.yml").read_text(encoding="utf-8")
EVT = (S / "olaylar.jsonl").read_text(encoding="utf-8")


class SigmaEsleTests(unittest.TestCase):
    def test_sample_matches(self):
        hits, total, bad = m.eslestir(RULE, EVT)
        self.assertEqual(hits, [1, 4])
        self.assertEqual((total, bad), (4, 1))

    def test_clean_rule_no_problems(self):
        self.assertEqual(m.audit(RULE), [])

    def test_no_match_on_benign(self):
        hits, _, _ = m.eslestir(RULE, '{"Image":"C:\\\\x\\\\notepad.exe","CommandLine":"notepad"}\n')
        self.assertEqual(hits, [])

    def test_or_not_and_all_modifier(self):
        r = "detection:\n    a:\n        X|contains|all:\n            - 'foo'\n            - 'bar'\n    b:\n        Y: 'z*'\n    condition: a or (b and not a)\n"
        ev = '{"X":"foobar"}\n{"X":"foo"}\n{"Y":"zzz"}\n'
        self.assertEqual(m.eslestir(r, ev)[0], [1, 3])

    def test_of_patterns_and_wildcard_eq(self):
        r = "detection:\n    s1:\n        A: 'x*'\n    s2:\n        B: 'y'\n    condition: all of s*\n"
        self.assertEqual(m.eslestir(r, '{"A":"xx","B":"y"}\n{"A":"xx"}\n')[0], [1])

    def test_undefined_selection_and_bad_condition(self):
        r = m.audit("detection:\n    a:\n        X: 1\n    condition: a and yok\n")
        self.assertTrue(any(l == "YÜKSEK" and "tanımsız" in s for l, _, s in r))
        r = m.audit("detection:\n    a:\n        X: 1\n    condition: a and (\n")
        self.assertTrue(any("çözülemedi" in s for _, _, s in r))

    def test_unsupported_modifier_never_matches(self):
        r = "detection:\n    a:\n        X|re: 'a+'\n    condition: a\n"
        self.assertTrue(any("desteklenmiyor" in s for _, _, s in m.audit(r)))
        self.assertEqual(m.eslestir(r, '{"X":"aaa"}\n')[0], [])

    def test_garbage_and_deep_condition(self):
        deep = "detection:\n    a:\n        X: 1\n    condition: " + "not " * 5000 + "a\n"
        self.assertIsInstance(m.audit(deep), list)
        self.assertIsInstance(m.audit("(" * 5000), list)
        self.assertEqual(m.eslestir(RULE, "[" * 50000 + "\n")[2], 1)

    def test_cli(self):
        self.assertEqual(m.main([str(S / "kural.yml"), str(S / "olaylar.jsonl")]), 1)
        self.assertEqual(m.main([str(S / "kural.yml"), str(S / "yok.jsonl")]), 2)


if __name__ == "__main__":
    unittest.main()
