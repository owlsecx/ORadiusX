from __future__ import annotations

from typing import Dict, Iterator, List, Optional, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# FreeRADIUS config parser
# ═══════════════════════════════════════════════════════════════


class Section:
    """One { } block. Pairs keep their line numbers; children keep order."""

    def __init__(self, name: str, label: str = "", file: str = "", line: int = 0,
                 parent: Optional["Section"] = None) -> None:
        self.name, self.label, self.file, self.line = name, label, file, line
        self.parent = parent
        self.pairs: List[Tuple[str, str, int, str]] = []    # key, value, line, operator
        self.words: List[Tuple[str, int]] = []
        self.children: List["Section"] = []

    def __repr__(self) -> str:
        return "<Section " + self.name + (" " + self.label if self.label else "") + " @" + str(self.line) + ">"

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        val = default
        k = key.lower()
        for kk, v, _l, _op in self.pairs:
            if kk.lower() == k:
                val = v
        return val

    def has(self, key: str) -> bool:
        k = key.lower()
        return any(kk.lower() == k for kk, _v, _l, _o in self.pairs)

    def line_of(self, key: str) -> int:
        k = key.lower()
        ln = self.line
        for kk, _v, l, _o in self.pairs:
            if kk.lower() == k:
                ln = l
        return ln

    def sub(self, name: str, label: Optional[str] = None) -> Optional["Section"]:
        for c in self.children:
            if c.name.lower() == name.lower() and (label is None or c.label == label):
                return c
        return None

    def subs(self, name: str) -> List["Section"]:
        return [c for c in self.children if c.name.lower() == name.lower()]

    def walk(self) -> Iterator["Section"]:
        for c in self.children:
            yield c
            yield from c.walk()

    def find_all(self, name: str) -> List["Section"]:
        return [s for s in self.walk() if s.name.lower() == name.lower()]

    def path(self) -> str:
        parts: List[str] = []
        s: Optional[Section] = self
        while s is not None and s.name != "<root>":
            parts.append(s.name + ("[" + s.label + "]" if s.label else ""))
            s = s.parent
        return ".".join(reversed(parts)) or "<root>"

    def has_word(self, word: str) -> bool:
        return any(w.split()[0].lower() == word.lower() for w, _l in self.words if w.split())

_OPS = (":=", "+=", "-=", "==", "!=", ">=", "<=", "=~", "!~", "=*", "!*", "=", "<", ">")

def _tokenize(text: str) -> Tuple[List[Tuple[str, str, int]], List[Tuple[str, int]]]:
    """Return tokens (kind, value, line). kind: word, str, op, lbrace, rbrace, nl."""
    toks: List[Tuple[str, str, int]] = []
    errors: List[Tuple[str, int]] = []
    i, n, line = 0, len(text), 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            toks.append(("nl", "", line)); line += 1; i += 1; continue
        if ch in " \t\r":
            i += 1; continue
        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2; line += 1; continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "{":
            toks.append(("lbrace", "{", line)); i += 1; continue
        if ch == "}":
            toks.append(("rbrace", "}", line)); i += 1; continue
        if ch in "\"'`":
            q, j, buf, start = ch, i + 1, [], line
            while j < n and text[j] != q:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1]); j += 2; continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j]); j += 1
            if j >= n:
                errors.append(("unterminated string", start))
            toks.append(("str", "".join(buf), start))
            i = j + 1
            continue
        matched = False
        for op in _OPS:
            if text.startswith(op, i):
                toks.append(("op", op, line)); i += len(op); matched = True
                break
        if matched:
            continue
        j = i
        depth = 0
        while j < n:
            c = text[j]
            if c in "$%" and j + 1 < n and text[j + 1] == "{":
                k, d2 = j + 2, 1
                while k < n and d2 and text[k] != "\n":
                    d2 += {"{": 1, "}": -1}.get(text[k], 0)
                    k += 1
                j = k
                continue
            if c == "\n":
                break
            if c == "(":
                depth += 1
            elif c == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and (c in " \t\r{}#\"'`" or (j > i and any(text.startswith(o, j) for o in _OPS))):
                break
            j += 1
        if j == i:
            j = i + 1
        toks.append(("word", text[i:j], line))
        i = j
    return toks, errors

def parse_radius(text: str, file: str = "") -> Tuple[Section, List[Tuple[str, int]]]:
    toks, errors = _tokenize(text)
    root = Section("<root>", file=file)
    stack: List[Section] = [root]
    stmt: List[Tuple[str, str, int]] = []

    def flush() -> None:
        if not stmt:
            return
        cur = stack[-1]
        if len(stmt) >= 2 and stmt[1][0] == "op":
            key = stmt[0][1]
            val = " ".join(t[1] for t in stmt[2:])
            cur.pairs.append((key, val, stmt[0][2], stmt[1][1]))
        else:
            cur.words.append((" ".join(t[1] for t in stmt), stmt[0][2]))
        stmt.clear()

    for kind, val, ln in toks:
        if kind == "nl":
            flush()
        elif kind == "lbrace":
            if not stmt:
                sec = Section("{anon}", "", file, ln, stack[-1])
            else:
                name = stmt[0][1]
                label = " ".join(t[1] for t in stmt[1:])
                sec = Section(name, label, file, stmt[0][2], stack[-1])
                stmt.clear()
            stack[-1].children.append(sec)
            stack.append(sec)
        elif kind == "rbrace":
            flush()
            if len(stack) == 1:
                errors.append(("unexpected '}'", ln))
            else:
                stack.pop()
        else:
            stmt.append((kind, val, ln))
    flush()
    if len(stack) > 1:
        for s in stack[1:]:
            errors.append(("section '" + s.name + "' not closed", s.line))
    return root, errors

def expand_vars(value: str, variables: Dict[str, str], depth: int = 0) -> str:
    if depth > 6 or "${" not in value:
        return value
    def rep(m: "re.Match[str]") -> str:
        k = m.group(1)
        return variables.get(k, variables.get(k.split(".")[-1], m.group(0)))
    return expand_vars(re.sub(r"\$\{([A-Za-z0-9_.\-]+)\}", rep, value), variables, depth + 1)
