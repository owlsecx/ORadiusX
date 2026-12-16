from __future__ import annotations

from typing import Any, Dict, List
import re

from .knowledge_base import _ADMIN_DN_RE, _PASSWORD_ATTR_RE, _SUPERUSERS
from .path_helpers import mask_secret
from .rule_catalogue import finding
from .tree import Tree, loc
from .value_helpers import is_private_host, is_reference, octal_mode, secret_issue, tb

# ═══════════════════════════════════════════════════════════════
# Checks — LDAP / SQL / proxy / logging
# ═══════════════════════════════════════════════════════════════


def check_ldap(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for s, e in t.module_sections("ldap"):
        servers = [v for k, v, _l, _o in s.pairs if k.lower() == "server"] or ["localhost"]
        port = (s.get("port") or "").strip()
        tls = s.sub("tls")
        start_tls = tb(tls.get("start_tls")) if tls else None
        nm = "ldap" + (" " + s.label if s.label else "")
        for srv in servers:
            srv_l = srv.lower()
            ldaps = srv_l.startswith("ldaps://") or port == "636"
            if not ldaps and start_tls is not True and not is_private_host(srv) and not srv_l.startswith("ldapi://"):
                ff.append(finding("ORX-070", file=loc(e), line=s.line_of("server"),
                                  evidence=nm + " server=" + srv + " start_tls=" +
                                  (tls.get("start_tls", "<unset>") if tls else "<unset>")))
                break
        if tls:
            rc = (tls.get("require_cert") or "").lower()
            if rc in ("never", "allow"):
                ff.append(finding("ORX-071", file=loc(e), line=tls.line_of("require_cert"),
                                  evidence=nm + " tls.require_cert = " + rc))
        pw = s.get("password")
        if pw and not is_reference(pw):
            ff.append(finding("ORX-072", file=loc(e), line=s.line_of("password"),
                              evidence=nm + " identity password=" + mask_secret(pw)))
            t.secret_files.add(e["rel"])
        ident = s.get("identity") or ""
        if _ADMIN_DN_RE.search(ident):
            ff.append(finding("ORX-073", file=loc(e), line=s.line_of("identity"), evidence=nm + " identity=" + ident))
    return ff

def _conn_kv(conn: str) -> Dict[str, str]:
    out = {}
    for m in re.finditer(r"([A-Za-z_]+)\s*=\s*('[^']*'|\S+)", conn or ""):
        out[m.group(1).lower()] = m.group(2).strip("'")
    return out

def check_sql(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for s, e in t.module_sections("sql"):
        nm = "sql" + (" " + s.label if s.label else "")
        dialect = (s.get("dialect") or s.get("driver") or s.get("database") or "").lower()
        if "sqlite" in dialect or "null" in dialect:
            continue
        conn = s.get("radius_db") or ""
        kv = _conn_kv(conn) if "=" in conn else {}
        server = s.get("server") or kv.get("host") or "localhost"
        login = s.get("login") or kv.get("user") or ""
        pw = s.get("password") or kv.get("password") or ""
        if pw and not is_reference(pw):
            src = "radius_db connection string" if kv.get("password") and not s.get("password") else "inline"
            ff.append(finding("ORX-080", file=loc(e), line=s.line_of("password" if src == "password" else "radius_db"),
                              evidence=nm + " " + src + " password=" + mask_secret(pw)))
            t.secret_files.add(e["rel"])
        sslmode = kv.get("sslmode", "")
        has_tls = bool(s.sub("tls") or any(c.sub("tls") for c in s.children)) or sslmode in (
            "require", "verify-ca", "verify-full")
        if (not is_private_host(server) and not has_tls) or sslmode in ("disable", "allow"):
            ff.append(finding("ORX-081", file=loc(e), line=s.line_of("server"),
                              evidence=nm + " server=" + server + (" sslmode=" + sslmode if sslmode else " (no tls {})")))
        if login.lower() in _SUPERUSERS:
            ff.append(finding("ORX-082", file=loc(e), line=s.line_of("login"), evidence=nm + " login=" + login))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — PROXY / REALMS
# ═══════════════════════════════════════════════════════════════

def check_proxy(t: Tree) -> List[Dict[str, Any]]:
    pf = t.f("proxy.conf")
    if not pf:
        return []
    ff: List[Dict[str, Any]] = []
    root = pf["root"]
    for hs in root.subs("home_server"):
        sec = hs.get("secret")
        proto = (hs.get("proto") or "udp").lower()
        if sec and not is_reference(sec):
            t.secret_files.add(pf["rel"])
            rid, why = secret_issue(sec, [hs.label, hs.get("ipaddr") or ""])
            if rid:
                ff.append(finding("ORX-090", file=loc(pf), line=hs.line_of("secret"),
                                  severity="critical" if rid == "ORX-001" else None,
                                  evidence="home_server " + hs.label + " secret=" + mask_secret(sec) + " — " + why))
        if proto == "udp" and tb(hs.get("require_message_authenticator")) is not True:
            ff.append(finding("ORX-092", file=loc(pf), line=hs.line,
                              evidence="home_server " + hs.label + " require_message_authenticator=" +
                              (hs.get("require_message_authenticator") or "<unset>")))
    for rl in root.subs("realm"):
        sec = rl.get("secret")
        if sec and not is_reference(sec):
            t.secret_files.add(pf["rel"])
            rid, why = secret_issue(sec, [rl.label])
            if rid:
                ff.append(finding("ORX-090", file=loc(pf), line=rl.line_of("secret"),
                                  evidence="realm " + rl.label + " secret=" + mask_secret(sec) + " — " + why))
        lab = rl.label.strip().strip('"')
        catch_all = lab.upper() == "DEFAULT" or lab.startswith("~") and re.fullmatch(r"~\s*\^?\.\*\$?", lab) is not None
        target = rl.get("auth_pool") or rl.get("pool") or rl.get("authhost") or ""
        if catch_all and target and target.upper() != "LOCAL":
            ff.append(finding("ORX-091", file=loc(pf), line=rl.line,
                              evidence="realm " + lab + " → " + target))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — LOGGING (detail / linelog)
# ═══════════════════════════════════════════════════════════════

def check_logging(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for s, e in t.module_sections("detail"):
        nm = "detail" + (" " + s.label if s.label else "")
        fname = s.get("filename") or s.get("detailfile") or ""
        auth_like = "auth" in (s.label + " " + fname).lower() or "pre-proxy" in fname.lower()
        sup = s.sub("suppress")
        if auth_like and not (sup and any("user-password" in w.lower() for w, _l in sup.words)):
            ff.append(finding("ORX-100", file=loc(e), line=s.line, evidence=nm + " filename=" + fname))
        mode = octal_mode(s.get("permissions"))
        if mode is not None and mode & 0o004:
            ff.append(finding("ORX-101", file=loc(e), line=s.line_of("permissions"),
                              evidence=nm + " permissions = " + oct(mode)[2:].zfill(4)))
    for s, e in t.module_sections("linelog"):
        nm = "linelog" + (" " + s.label if s.label else "")
        for sec in [s] + list(s.walk()):
            for k, v, ln, _o in sec.pairs:
                m = _PASSWORD_ATTR_RE.search(v)
                if m:
                    ff.append(finding("ORX-102", file=loc(e), line=ln, evidence=nm + " " + k + " expands " + m.group(1)))
                    break
    return ff
