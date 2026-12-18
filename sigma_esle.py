#!/usr/bin/env python3
"""sigma-esle - Basit Sigma kuralını JSONL olaylarla eşleştirir (eşit/contains/startswith/endswith, and/or/not)."""
from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path

MAX_BYTES = 1_000_000
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
TOP = re.compile(r"^([A-Za-z_][\w-]*):\s*(.*)$")
FIELD = re.compile(r"^\s*([\w.\-]+(?:\|\w+)*)\s*:\s*(.*)$")
ITEM = re.compile(r"^\s*-\s*(.*)$")
SUPPORTED = {"contains", "startswith", "endswith", "all"}
MAX_EVENTS = 100000


def clean(s: object, n: int = 80) -> str:
    return CTRL.sub("?", str(s))[:n]


def _val(v: str):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    if v in ("null", "~"):
        return None
    return v


def parse_cond(cond: str):
    toks = re.findall(r"\(|\)|[^\s()]+", cond[:2000])
    pos = [0]

    def peek(k=0):
        return toks[pos[0] + k].lower() if pos[0] + k < len(toks) else None

    def eat():
        pos[0] += 1
        return toks[pos[0] - 1]

    def p_or(d):
        if d > 30:
            raise ValueError("condition çok derin")
        n = p_and(d)
        while peek() == "or":
            eat()
            n = ("or", n, p_and(d))
        return n

    def p_and(d):
        n = p_not(d)
        while peek() == "and":
            eat()
            n = ("and", n, p_not(d))
        return n

    def p_not(d):
        if d > 30:
            raise ValueError("condition çok derin")
        if peek() == "not":
            eat()
            return ("not", p_not(d + 1))
        return p_atom(d)

    def p_atom(d):
        t = peek()
        if t is None:
            raise ValueError("condition beklenmedik şekilde bitti")
        if t == "(":
            eat()
            n = p_or(d + 1)
            if peek() != ")":
                raise ValueError("kapanış parantezi eksik")
            eat()
            return n
        if t in ("1", "all") and peek(1) == "of":
            eat(); eat()
            if peek() is None:
                raise ValueError("'of' sonrası hedef yok")
            return ("of", t, eat())
        if t in ("and", "or", ")", "of"):
            raise ValueError(f"beklenmeyen '{clean(t, 10)}'")
        return ("name", eat())

    tree = p_or(0)
    if pos[0] != len(toks):
        raise ValueError(f"condition fazla belirteç: {clean(toks[pos[0]], 15)}")
    return tree


def _names(tree, acc):
    if tree[0] == "name":
        acc.append(tree[1])
    elif tree[0] in ("and", "or"):
        _names(tree[1], acc); _names(tree[2], acc)
    elif tree[0] == "not":
        _names(tree[1], acc)
    return acc


class Rule:
    def __init__(self, text: str):
        self.sels: dict[str, list] = {}
        self.bad: set[str] = set()
        self.tree = None
        self.problems: list[tuple[str, int, str]] = []
        self._load(text)

    def _load(self, text: str) -> None:
        lines = []
        for no, raw in enumerate(text.splitlines(), 1):
            if raw.strip() == "---" and lines:
                break
            if raw.strip() and not raw.lstrip().startswith("#"):
                lines.append((no, raw))
        start = None
        for i, (_, r) in enumerate(lines):
            tm = TOP.match(r)
            if tm and tm.group(1) == "detection":
                start = i
                break
        if start is None:
            self.problems.append(("YÜKSEK", 0, "detection bölümü yok"))
            return
        body = []
        for no, r in lines[start + 1:]:
            if TOP.match(r):
                break
            body.append((no, r))
        base = len(body[0][1]) - len(body[0][1].lstrip()) if body else 0
        cond, cno, cur, fld = "", lines[start][0], None, None
        for no, r in body:
            ind = len(r) - len(r.lstrip())
            sm = TOP.match(r.lstrip()) if ind == base else None
            if sm:
                name, inl = sm.group(1), sm.group(2)
                fld = None
                if name == "condition":
                    cond, cno, cur = inl, no, None
                elif name == "timeframe":
                    cur = None
                    self.problems.append(("ORTA", no, "timeframe/agregasyon desteklenmiyor"))
                else:
                    cur = name
                    self.sels[name] = []
                continue
            if cur is None:
                continue
            it = ITEM.match(r)
            if it and fld is None:
                self.bad.add(cur)
                self.problems.append(("ORTA", no, f"'{clean(cur, 25)}' anahtar sözcük listesi/liste-of-map: desteklenmiyor"))
                continue
            if it:
                if re.match(r"^[\w.\-]+(\|\w+)*:\s", it.group(1) + " "):
                    self.bad.add(cur)
                    self.problems.append(("ORTA", no, f"'{clean(cur, 25)}' içinde liste-of-map: desteklenmiyor"))
                else:
                    self.sels[cur][-1][2].append(_val(it.group(1)))
                continue
            fm = FIELD.match(r)
            if fm:
                parts = fm.group(1).split("|")
                f, mods = parts[0], [x.lower() for x in parts[1:]]
                for md in mods:
                    if md not in SUPPORTED:
                        self.bad.add(cur)
                        self.problems.append(("ORTA", no, f"değiştirici desteklenmiyor: |{clean(md, 15)}"))
                vals = [_val(fm.group(2))] if fm.group(2).strip() else []
                self.sels[cur].append((f, mods, vals))
                fld = f
        if not cond.strip():
            self.problems.append(("YÜKSEK", cno, "condition yok"))
            return
        if "|" in cond:
            self.problems.append(("ORTA", cno, "condition agregasyonu (| count) desteklenmiyor, yok sayıldı"))
            cond = cond.split("|", 1)[0]
        try:
            self.tree = parse_cond(cond)
        except ValueError as e:
            self.problems.append(("YÜKSEK", cno, f"condition çözülemedi: {clean(e, 60)}"))
            return
        for n in _names(self.tree, []):
            if n not in self.sels:
                self.problems.append(("YÜKSEK", cno, f"condition tanımsız selection kullanıyor: {clean(n, 30)}"))
        for n, items in self.sels.items():
            if not items and n not in self.bad:
                self.problems.append(("ORTA", cno, f"selection boş: {clean(n, 30)}"))

    def _one(self, ev: dict, f: str, mods: list, vals: list) -> bool:
        if f in ev:
            got = ev[f]
        else:
            got = next((v for k, v in ev.items() if isinstance(k, str) and k.lower() == f.lower()), None)
        if not vals:
            return False
        tests = []
        for v in vals:
            if v is None:
                tests.append(got is None or got == "")
                continue
            if got is None or isinstance(got, (dict, list)):
                tests.append(False)
                continue
            g, w = str(got).lower(), str(v).lower()[:300]
            if "contains" in mods:
                tests.append(w in g)
            elif "startswith" in mods:
                tests.append(g.startswith(w))
            elif "endswith" in mods:
                tests.append(g.endswith(w))
            elif ("*" in w or "?" in w) and w.count("*") <= 2:
                rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in w)
                tests.append(re.fullmatch(rx, g[:4000], re.S) is not None)
            else:
                tests.append(g == w)
        return all(tests) if "all" in mods else any(tests)

    def sel_match(self, name: str, ev: dict) -> bool:
        if name in self.bad:
            return False
        items = self.sels.get(name) or []
        return bool(items) and all(self._one(ev, f, mods, vals) for f, mods, vals in items)

    def match(self, ev: dict) -> bool:
        if self.tree is None or any(p[0] == "YÜKSEK" for p in self.problems):
            return False
        cache: dict[str, bool] = {}

        def sel(n):
            if n not in cache:
                cache[n] = self.sel_match(n, ev)
            return cache[n]

        def ev_(t):
            k = t[0]
            if k == "name":
                return sel(t[1])
            if k == "not":
                return not ev_(t[1])
            if k == "and":
                return ev_(t[1]) and ev_(t[2])
            if k == "or":
                return ev_(t[1]) or ev_(t[2])
            names = list(self.sels) if t[2].lower() == "them" else fnmatch.filter(list(self.sels), t[2])
            if not names:
                return False
            return any(sel(n) for n in names) if t[1] == "1" else all(sel(n) for n in names)

        return ev_(self.tree)


def audit(text: str) -> list[tuple[str, int, str]]:
    return Rule(text).problems


def eslestir(rule_text: str, events_text: str) -> tuple[list[int], int, int]:
    """-> (eşleşen satır no'ları, toplam olay, bozuk satır)"""
    rule = Rule(rule_text)
    hits, total, bad = [], 0, 0
    for no, ln in enumerate(events_text.splitlines()[:MAX_EVENTS], 1):
        if not ln.strip():
            continue
        try:
            ev = json.loads(ln)
        except (ValueError, RecursionError):
            bad += 1
            continue
        if not isinstance(ev, dict):
            bad += 1
            continue
        total += 1
        if rule.match(ev):
            hits.append(no)
    return hits, total, bad


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("kural", type=Path)
    ap.add_argument("olaylar", type=Path)
    a = ap.parse_args(argv)
    try:
        for p in (a.kural, a.olaylar):
            if p.stat().st_size > MAX_BYTES:
                print("Hata: dosya çok büyük", file=sys.stderr)
                return 2
        rt = a.kural.read_text(encoding="utf-8", errors="replace")
        et = a.olaylar.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"Hata: {exc.strerror}", file=sys.stderr)
        return 2
    for lvl, no, msg in Rule(rt).problems:
        print(f"[{lvl}] {'satır ' + str(no) if no else 'genel'}: {msg}")
    hits, total, bad = eslestir(rt, et)
    for h in hits[:200]:
        print(f"eşleşti: olay satırı {h}")
    print(f"{total} olay tarandı, {len(hits)} eşleşme, {bad} bozuk satır.")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
