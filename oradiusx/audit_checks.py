from __future__ import annotations

from .presence import path_is_dir
from typing import Any, Dict, List

from .checks_access import _listen_addr, check_clients, check_core, check_listen, check_secret_reuse, collect_clients, collect_listeners
from .checks_backends import check_ldap, check_logging, check_proxy, check_sql
from .checks_crypto import check_bootstrap_certs, check_eap, check_tls, collect_tls, eap_methods
from .checks_policy import check_hygiene, check_perms, check_sites, check_users
from .finding_model import PRODUCTS
from .safe_run import _safe_run
from .tree import Tree

# ═══════════════════════════════════════════════════════════════
# Tree audit orchestration
# ═══════════════════════════════════════════════════════════════


def tree_summary(t: Tree) -> Dict[str, Any]:
    s: Dict[str, Any] = {}
    v3 = path_is_dir(t.home / "mods-enabled") or any(r.startswith("mods-enabled/") for r in t.files)
    s["role"] = ("FreeRADIUS 3.x tree" if v3 else "FreeRADIUS 2.x tree") if t.kind == "tree" else PRODUCTS[t.kind]
    s["files"] = len(t.files)
    cl = collect_clients(t)
    if cl:
        s["clients"] = len(cl)
    ls = collect_listeners(t)
    if ls:
        s["listeners"] = ", ".join(sorted({(x[0].get("type") or "?") + "@" + (_listen_addr(x[0]) or "*")
                                            for x in ls}))[:80]
    eaps = t.module_sections("eap")
    if eaps:
        s["eap_default"] = eaps[0][0].get("default_eap_type") or "md5"
        s["eap_methods"] = ",".join(eap_methods(eaps[0][0]))
    tl = collect_tls(t)
    if tl:
        s["tls_min_version"] = ",".join(sorted({x[0].get("tls_min_version") or "<default>" for x in tl}))
    mods = sorted({r.split("/", 1)[1] for r in t.files if r.startswith("mods-enabled/")})
    if mods:
        s["modules"] = str(len(mods)) + " (" + ", ".join(m for m in mods if m in (
            "eap", "ldap", "sql", "mschap", "detail", "linelog", "files", "pap", "rest", "krb5"))[:60] + ")"
    sites = sorted(r.split("/", 1)[1] for r in t.files if r.startswith("sites-enabled/"))
    if sites:
        s["sites"] = ", ".join(sites)[:80]
    pf = t.f("proxy.conf")
    if pf:
        s["proxy"] = str(len(pf["root"].subs("home_server"))) + " home_server, " + \
            str(len(pf["root"].subs("realm"))) + " realm"
    return s

_CHECKS = (check_clients, check_secret_reuse, check_listen, check_core, check_eap, check_tls,
           check_bootstrap_certs, check_ldap, check_sql, check_proxy, check_logging, check_users,
           check_sites, check_hygiene)

def audit_tree_checks(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in _CHECKS:
        _safe_run(ff, lambda fn=fn: fn(t), t.display)
    _safe_run(ff, lambda: check_perms(t), t.display)      # last: needs secret_files from backends
    return ff
