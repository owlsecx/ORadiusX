from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

from .config import CONFIG
from .knowledge_base import _AUX_SITES, _PASSWORD_ATTR_RE
from .path_helpers import mask_secret
from .radius_parser import Section
from .rule_catalogue import finding
from .tree import Tree, loc
from .value_helpers import client_prefix, is_loopback, is_reference, is_wildcard, secret_issue, tb

# ═══════════════════════════════════════════════════════════════
# Checks — clients / secrets / listeners / core
# ═══════════════════════════════════════════════════════════════


def _global_security(t: Tree) -> Optional[Section]:
    rd = t.f("radiusd.conf")
    return rd["root"].sub("security") if rd else None

def collect_clients(t: Tree) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for e in t.parsed():
        for s in e["root"].walk():
            if s.name.lower() != "client":
                continue
            ip = s.get("ipaddr") or s.get("ipv4addr") or s.get("ipv6addr") or ""
            if not ip and s.label and re.match(r"^[0-9a-fA-F:.*/]+$", s.label):
                ip = s.label
            out.append({"sec": s, "file": e, "name": s.label or s.get("shortname") or "?",
                        "ip": ip, "netmask": s.get("netmask"), "secret": s.get("secret"),
                        "shortname": s.get("shortname") or ""})
    return out

def check_clients(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    clients = collect_clients(t)
    if not clients:
        return ff
    sec = _global_security(t)
    g_rma = (sec.get("require_message_authenticator") if sec else None) or ""
    g_on = tb(g_rma) is True
    maxp = int(CONFIG.get("max_client_prefix", 16))
    enforced, wild = 0, 0
    for c in clients:
        s, e = c["sec"], c["file"]
        nm = c["name"]
        secret = c["secret"]
        if secret is not None and not is_reference(secret):
            rid, why = secret_issue(secret, [nm, c["shortname"], c["ip"].split("/")[0], s.get("nas_type") or ""])
            if rid:
                ff.append(finding(rid, file=loc(e), line=s.line_of("secret"),
                                  evidence="client " + nm + " secret=" + mask_secret(secret) + " — " + why))
        pfx = client_prefix(c["ip"], c["netmask"])
        if pfx == 0:
            wild += 1
            ff.append(finding("ORX-004", file=loc(e), line=s.line_of("ipaddr"),
                              evidence="client " + nm + " ipaddr=" + (c["ip"] or "*")))
        elif pfx is not None and pfx < maxp:
            ff.append(finding("ORX-005", file=loc(e), line=s.line_of("ipaddr"),
                              evidence="client " + nm + " " + c["ip"] + " (/" + str(pfx) + " < /" + str(maxp) + ")"))
        rma = s.get("require_message_authenticator")
        if tb(rma) is False:
            ff.append(finding("ORX-010", file=loc(e), line=s.line_of("require_message_authenticator"),
                              evidence="client " + nm + " require_message_authenticator = no"))
        elif tb(rma) is True or g_on:
            enforced += 1
        elif not (rma or "").lower().startswith("auto") and not g_rma.lower().startswith("auto"):
            ff.append(finding("ORX-011", file=loc(e), line=s.line,
                              evidence="client " + nm + " (no require_message_authenticator)"))
        if tb(s.get("limit_proxy_state")) is False:
            ff.append(finding("ORX-012", file=loc(e), line=s.line_of("limit_proxy_state"),
                              evidence="client " + nm + " limit_proxy_state = no"))
    if enforced == len(clients):
        ff.append(finding("ORX-013", file=t.display, evidence=str(enforced) + "/" + str(len(clients)) + " clients"))
    ff.append(finding("ORX-007", file=t.display, evidence=str(len(clients)) + " client(s), " + str(wild) +
                      " wildcard, " + str(enforced) + " enforcing Message-Authenticator"))
    return ff

def check_secret_reuse(t: Tree) -> List[Dict[str, Any]]:
    by: Dict[str, List[str]] = {}
    for c in collect_clients(t):
        if c["secret"] and not is_reference(c["secret"]):
            by.setdefault(c["secret"], []).append("client " + c["name"])
    pf = t.f("proxy.conf")
    if pf:
        for s in pf["root"].walk():
            if s.name.lower() in ("home_server", "realm") and s.get("secret") and not is_reference(s.get("secret")):
                by.setdefault(s.get("secret") or "", []).append(s.name + " " + s.label)
    ff = []
    for sec, users in by.items():
        if len(users) > 1:
            ff.append(finding("ORX-006", file=t.display,
                              evidence=mask_secret(sec) + " shared by " + str(len(users)) + ": " +
                              ", ".join(users[:5]) + (" …" if len(users) > 5 else "")))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — LISTENERS, STATUS, CONTROL SOCKET, AUX SITES
# ═══════════════════════════════════════════════════════════════

def collect_listeners(t: Tree) -> List[Tuple[Section, Dict[str, Any], str]]:
    out = []
    for e in t.parsed():
        for s in e["root"].walk():
            if s.name.lower() == "listen":
                srv = s.parent.label if s.parent is not None and s.parent.name == "server" else ""
                if not srv and e["rel"].startswith("sites-enabled/"):
                    srv = e["rel"].split("/", 1)[1]
                out.append((s, e, srv))
    return out

def _listen_addr(s: Section) -> str:
    return (s.get("ipaddr") or s.get("ipv4addr") or s.get("ipv6addr") or "").strip()

def check_listen(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    sec = _global_security(t)
    status_server = tb(sec.get("status_server")) if sec else None
    wildcard_auth: List[str] = []
    for s, e, srv in collect_listeners(t):
        typ = (s.get("type") or "").lower()
        addr = _listen_addr(s)
        where = (srv or e["rel"]) + " listen type=" + (typ or "?")
        if typ == "control":
            mode = (s.get("mode") or "ro").lower()
            if mode in ("rw", "read-write", "readwrite") and not s.get("uid") and not s.get("gid"):
                ff.append(finding("ORX-022", file=loc(e), line=s.line_of("mode"),
                                  evidence=where + " socket=" + t.expand(s.get("socket") or "?") +
                                  " mode=rw, no uid/gid"))
            continue
        if typ == "status":
            if not is_loopback(addr):
                ff.append(finding("ORX-021", file=loc(e), line=s.line,
                                  evidence=where + " ipaddr=" + (addr or "*")))
            continue
        if typ in ("auth", "acct", "auth+acct", "coa", "proxy", "detail") or typ == "":
            if typ in ("detail", "proxy"):
                continue
            if srv == "inner-tunnel":
                continue
            if is_wildcard(addr) or (not addr and not s.get("interface")):
                ff.append(finding("ORX-020", file=loc(e), line=s.line,
                                  evidence=where + " ipaddr=" + (addr or "<unset>") +
                                  (" port=" + s.get("port", "") if s.get("port") else "")))
                if typ in ("auth", "auth+acct", ""):
                    wildcard_auth.append(where)
    if status_server and wildcard_auth:
        ff.append(finding("ORX-021", file=t.f("radiusd.conf")["disp"] if t.f("radiusd.conf") else t.display,
                          line=sec.line_of("status_server") if sec else 0,
                          evidence="security.status_server = yes with wildcard " + wildcard_auth[0]))
    for rel in t.files:
        if rel.startswith("sites-enabled/"):
            nm = rel.split("/", 1)[1]
            if nm in _AUX_SITES:
                ff.append(finding("ORX-023", file=t.files[rel]["disp"], evidence=nm + " — " + _AUX_SITES[nm]))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — radiusd.conf CORE
# ═══════════════════════════════════════════════════════════════

def check_core(t: Tree) -> List[Dict[str, Any]]:
    rd = t.f("radiusd.conf")
    if not rd:
        return []
    ff: List[Dict[str, Any]] = []
    root = rd["root"]
    sec = root.sub("security")
    user = (sec.get("user") if sec and sec.has("user") else None) or root.get("user")
    group = (sec.get("group") if sec and sec.has("group") else None) or root.get("group")
    if not user or user.lower() in ("root", "0"):
        ff.append(finding("ORX-030", file=loc(rd), line=(sec.line_of("user") if sec and sec.has("user")
                                                         else root.line_of("user")),
                          evidence="user=" + (user or "<unset>") + " group=" + (group or "<unset>")))
    elif group and group.lower() in ("root", "0", "wheel"):
        ff.append(finding("ORX-030", file=loc(rd), evidence="group=" + group, severity="low"))
    acd = (sec.get("allow_core_dumps") if sec else None) or root.get("allow_core_dumps")
    if tb(acd) is True:
        ff.append(finding("ORX-031", file=loc(rd), evidence="allow_core_dumps = " + str(acd)))
    log = root.sub("log")
    if log:
        for k in ("auth_badpass", "auth_goodpass"):
            if tb(log.get(k)) is True:
                ff.append(finding("ORX-032", file=loc(rd), line=log.line_of(k), evidence="log." + k + " = yes"))
        for k in ("msg_badpass", "msg_goodpass", "msg_denied"):
            v = log.get(k) or ""
            if _PASSWORD_ATTR_RE.search(v):
                ff.append(finding("ORX-102", file=loc(rd), line=log.line_of(k),
                                  evidence="log." + k + " expands " + _PASSWORD_ATTR_RE.search(v).group(1)))
    if sec:
        avo = sec.get("allow_vulnerable_openssl")
        if avo is not None and tb(avo) is not False:
            ff.append(finding("ORX-033", file=loc(rd), line=sec.line_of("allow_vulnerable_openssl"),
                              evidence="allow_vulnerable_openssl = " + avo))
        for k in ("reject_delay", "max_attributes"):
            v = (sec.get(k) or "").strip()
            if v in ("0", "0.0"):
                ff.append(finding("ORX-034", file=loc(rd), line=sec.line_of(k), evidence="security." + k + " = 0"))
    ff.append(finding("ORX-035", file=loc(rd),
                      evidence="user=" + str(user) + " group=" + str(group) + " proxy_requests=" +
                      str(root.get("proxy_requests", "yes")) + " status_server=" +
                      str(sec.get("status_server") if sec else None)))
    return ff
