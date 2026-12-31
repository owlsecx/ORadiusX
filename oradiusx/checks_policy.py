from __future__ import annotations

from .presence import path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List
import difflib
import os
import re
import stat

from .checks_access import _listen_addr
from .checks_crypto import collect_tls
from .config import CONFIG
from .knowledge_base import _SECRET_FILE_KEYS
from .path_helpers import file_mode, is_world_readable, is_world_writable, mask_secret, mode_str
from .rule_catalogue import finding
from .tree import Tree, loc
from .users_parser import parse_users
from .value_helpers import is_loopback, strip_comments

# ═══════════════════════════════════════════════════════════════
# Checks — users / sites / perms / hygiene
# ═══════════════════════════════════════════════════════════════


_CLEAR_ATTRS = {"cleartext-password", "user-password", "password.cleartext", "password"}

def check_users(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    any_users = False
    clear_total = 0
    for rel in ("mods-config/files/authorize", "users"):
        e = t.f(rel)
        if not e:
            continue
        entries = parse_users(e["text"])
        if not entries:
            continue
        any_users = True
        clear = [(en, a) for en in entries for a in en["check"] if a[0].lower() in _CLEAR_ATTRS]
        clear_total += len(clear)
        if clear:
            t.secret_files.add(rel)
            en, a = clear[0]
            ff.append(finding("ORX-110", file=loc(e), line=a[3],
                              evidence=str(len(clear)) + " entr" + ("y" if len(clear) == 1 else "ies") +
                              ", e.g. " + en["name"] + " " + a[0] + " " + a[1] + " " + mask_secret(a[2])))
        for en in entries:
            for a in en["check"]:
                if a[0].lower() == "auth-type" and a[2].lower() == "accept":
                    ff.append(finding("ORX-111", file=loc(e), line=a[3],
                                      evidence=en["name"] + " Auth-Type " + a[1] + " Accept" +
                                      (" (catch-all DEFAULT)" if en["name"].upper() == "DEFAULT" and len(en["check"]) == 1 else "")))
    if any_users and not clear_total:
        ff.append(finding("ORX-112", file=t.display, evidence="users file contains no clear-text passwords"))
    for e in t.group("sites-enabled"):
        for srv in [e["root"]] + e["root"].find_all("server"):
            for az in srv.subs("authorize"):
                for up in az.subs("update"):
                    if up.label.strip().lower() not in ("control", "&control", "config"):
                        continue
                    for k, v, ln, op in up.pairs:
                        if k.lstrip("&").lower() == "auth-type" and v.strip().lower() == "accept":
                            ff.append(finding("ORX-111", file=loc(e), line=ln,
                                              evidence="authorize { update control { Auth-Type " + op +
                                              " Accept } } unconditional"))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — VIRTUAL SERVERS
# ═══════════════════════════════════════════════════════════════

def check_sites(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    inner, dflt = t.site("inner-tunnel"), t.site("default")
    if inner and dflt:
        a = re.sub(r"server\s+inner-tunnel", "server default", strip_comments(inner["text"]))
        b = strip_comments(dflt["text"])
        ratio = 1.0 if a == b else difflib_ratio(a, b)
        if ratio >= 0.9:
            ff.append(finding("ORX-120", file=loc(inner),
                              evidence="similarity " + str(int(ratio * 100)) + "% with sites-enabled/default"))
    if inner:
        for s in inner["root"].walk():
            if s.name.lower() == "listen":
                addr = _listen_addr(s)
                if not is_loopback(addr):
                    ff.append(finding("ORX-121", file=loc(inner), line=s.line,
                                      evidence="inner-tunnel listen type=" + (s.get("type") or "?") + " ipaddr=" + (addr or "<unset>")))
    return ff

def difflib_ratio(a: str, b: str) -> float:
    import difflib
    return difflib.SequenceMatcher(None, a.splitlines(), b.splitlines(), autojunk=False).ratio()

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE PERMISSIONS
# ═══════════════════════════════════════════════════════════════

def _is_private_key(p: Path) -> bool:
    if p.suffix.lower() in (".key",):
        return True
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(65536)
    except OSError:
        return False
    return "PRIVATE KEY" in head

def check_perms(t: Tree) -> List[Dict[str, Any]]:
    if not CONFIG.get("check_perms", True):
        return []
    ff: List[Dict[str, Any]] = []
    for rel, e in t.files.items():
        p = e["path"]
        holds = rel in t.secret_files or bool(_SECRET_FILE_KEYS.search(e["text"])) or \
            (rel.endswith(("authorize", "users")) and re.search(r"(Cleartext|User)-Password", e["text"], re.I))
        if holds and is_world_readable(p):
            ff.append(finding("ORX-130", file=e["disp"], evidence=rel + " mode " + mode_str(p)))
        if is_world_writable(p):
            ff.append(finding("ORX-132", file=e["disp"], evidence=rel + " mode " + mode_str(p)))
    if t.kind == "tree":
        for sub in ("", "mods-enabled", "mods-available", "sites-enabled", "sites-available", "mods-config",
                    "certs", "policy.d"):
            d = t.home / sub if sub else t.home
            if path_is_dir(d) and is_world_writable(d) and not (file_mode(d) or 0) & stat.S_ISVTX:
                ff.append(finding("ORX-132", file=t.ctx.display(d), evidence=(sub or "raddb") + "/ mode " + mode_str(d)))
    keys: Dict[str, Path] = {}
    certs = t.home / "certs"
    if t.kind == "tree" and path_is_dir(certs):
        m = file_mode(certs) or 0
        if m & (stat.S_IROTH | stat.S_IXOTH):
            ff.append(finding("ORX-133", file=t.ctx.display(certs), evidence="certs/ mode " + mode_str(certs)))
        try:
            for nm in sorted(os.listdir(certs)):
                p = certs / nm
                if path_is_file(p) and _is_private_key(p):
                    keys[str(p.resolve())] = p
        except OSError:
            pass
    for s, _e in collect_tls(t):
        rp = t.resolve(s.get("private_key_file"))
        if rp and path_is_file(rp):
            keys[str(rp.resolve())] = rp
    for p in keys.values():
        if is_world_readable(p):
            ff.append(finding("ORX-131", file=t.ctx.display(p), evidence=p.name + " mode " + mode_str(p)))
    return ff

def check_hygiene(t: Tree) -> List[Dict[str, Any]]:
    return [finding("ORX-190", file=disp, line=ln, evidence=msg) for disp, msg, ln in t.parse_errors[:20]]

# ═══════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════
