from __future__ import annotations

from .presence import path_exists, path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import os
import re

from .config import CONFIG
from .path_helpers import Ctx
from .radius_parser import Section, expand_vars, parse_radius

# ═══════════════════════════════════════════════════════════════
# Config tree model
# ═══════════════════════════════════════════════════════════════


_SKIP_SUFFIX_RE = re.compile(r"(~|\.bak|\.orig|\.old|\.swp|\.dpkg-[a-z]+|\.rpm(new|save|orig)|\.disabled)$", re.I)

class Tree:
    """A FreeRADIUS raddb tree (kind 'tree') or a single clients / eap file."""

    def __init__(self, kind: str, path: Path, ctx: Ctx, display: str = "") -> None:
        self.kind = kind
        self.path = path
        self.ctx = ctx
        self.display = display or ctx.display(path)
        if kind == "tree":
            self.home = path
        elif path.parent.name in ("mods-enabled", "mods-available", "sites-enabled", "sites-available"):
            self.home = path.parent.parent
        else:
            self.home = path.parent
        self.files: Dict[str, Dict[str, Any]] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.parse_errors: List[Tuple[str, str, int]] = []
        self.vars: Dict[str, str] = {}
        self.conf_raddb: List[str] = []
        self.secret_files: Set[str] = set()

    # ── loading ────────────────────────────────────────────────
    def _add(self, rel: str, p: Path, parse: bool = True) -> None:
        if len(self.files) >= int(CONFIG.get("max_files", 600)):
            return
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(4 * 1024 * 1024)
        except OSError as e:
            self.read_errors.append((self.ctx.display(p), str(e)))
            return
        ent: Dict[str, Any] = {"path": p, "text": text, "rel": rel, "disp": self.ctx.display(p)}
        if parse:
            root, errs = parse_radius(text, ent["disp"])
            ent["root"] = root
            for msg, ln in errs:
                self.parse_errors.append((ent["disp"], msg, ln))
        else:
            ent["root"] = Section("<root>", file=ent["disp"])
        self.files[rel] = ent

    def _add_dir(self, sub: str) -> None:
        d = self.home / sub
        if not path_is_dir(d):
            return
        try:
            names = sorted(os.listdir(d))
        except OSError as e:
            self.read_errors.append((self.ctx.display(d), str(e)))
            return
        for nm in names:
            if nm.startswith(".") or _SKIP_SUFFIX_RE.search(nm):
                continue
            p = d / nm
            if path_is_file(p):
                self._add(sub + "/" + nm, p)

    def load(self) -> "Tree":
        if self.kind == "tree":
            for nm in ("radiusd.conf", "clients.conf", "proxy.conf"):
                if path_is_file(self.home / nm):
                    self._add(nm, self.home / nm)
            for sub in ("mods-enabled", "sites-enabled"):
                self._add_dir(sub)
            if not path_is_dir(self.home / "mods-enabled") and path_is_file(self.home / "eap.conf"):
                self._add("eap.conf", self.home / "eap.conf")          # FreeRADIUS 2.x
            for nm in ("mods-config/files/authorize", "users", "mods-config/files/accounting"):
                if path_is_file(self.home / nm):
                    self._add(nm, self.home / nm, parse=False)
        else:
            self._add(self.path.name if self.kind == "clients" else
                      ("mods-enabled/" + self.path.name), self.path)
        self._build_vars()
        return self

    def _build_vars(self) -> None:
        home_ns = self.ctx.display(self.home) if self.ctx.root else str(self.home)
        v = {"confdir": home_ns, "raddbdir": home_ns, "prefix": "/usr", "localstatedir": "/var",
             "logdir": "/var/log/freeradius", "modconfdir": home_ns + "/mods-config",
             "certdir": home_ns + "/certs", "cadir": home_ns + "/certs", "run_dir": "/var/run/radiusd",
             "db_dir": home_ns, "name": "radiusd"}
        rd = self.files.get("radiusd.conf")
        if rd:
            for k, val, _l, _o in rd["root"].pairs:
                v[k] = val
            for k in ("raddbdir", "confdir"):
                raw = rd["root"].get(k)
                if raw:
                    self.conf_raddb.append(expand_vars(raw, v))
        for k in list(v):
            v[k] = expand_vars(v[k], v)
        self.vars = v

    # ── accessors ──────────────────────────────────────────────
    def f(self, rel: str) -> Optional[Dict[str, Any]]:
        return self.files.get(rel)

    def group(self, prefix: str) -> List[Dict[str, Any]]:
        return [e for r, e in self.files.items() if r.startswith(prefix + "/")]

    def parsed(self) -> List[Dict[str, Any]]:
        return [e for e in self.files.values() if not e["rel"].endswith(("authorize", "users", "accounting"))]

    def module_sections(self, name: str) -> List[Tuple[Section, Dict[str, Any]]]:
        out = []
        for e in self.group("mods-enabled") + ([self.files["eap.conf"]] if "eap.conf" in self.files else []):
            for s in e["root"].children:
                if s.name.lower() == name.lower():
                    out.append((s, e))
        if name == "eap" and not out and "radiusd.conf" in self.files:
            for s in self.files["radiusd.conf"]["root"].find_all("eap"):
                if s.children:
                    out.append((s, self.files["radiusd.conf"]))
        return out

    def site(self, name: str) -> Optional[Dict[str, Any]]:
        return self.files.get("sites-enabled/" + name)

    def expand(self, value: Optional[str]) -> str:
        return expand_vars(value or "", self.vars)

    def resolve(self, value: Optional[str]) -> Optional[Path]:
        """Map a path as written in the config to a real path on this machine."""
        s = self.expand(value).strip()
        if not s or "${" in s or "%{" in s:
            return None
        real = self.ctx.real(s, base=self.home)
        if path_exists(real):
            return real
        for pre in self.conf_raddb + [self.vars.get("raddbdir", ""), "/etc/freeradius/3.0", "/etc/freeradius",
                                      "/etc/raddb", "/usr/local/etc/raddb"]:
            if pre and s.startswith(pre.rstrip("/") + "/"):
                cand = self.home / s[len(pre.rstrip("/")) + 1:]
                if path_exists(cand):
                    return cand
        return real if path_exists(real) else None

def loc(e: Dict[str, Any]) -> str:
    return e["disp"]
