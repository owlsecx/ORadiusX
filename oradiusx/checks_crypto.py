from __future__ import annotations

from .presence import path_is_dir, path_is_file
from typing import Any, Dict, List, Tuple
import os
import re

from .path_helpers import mask_secret
from .radius_parser import Section
from .rule_catalogue import finding
from .tree import Tree, loc
from .value_helpers import is_reference, tb, tls_ver_legacy, tls_ver_ok, weak_cipher_tokens

# ═══════════════════════════════════════════════════════════════
# Checks — EAP / TLS / certs
# ═══════════════════════════════════════════════════════════════


_EAP_NON_METHODS = {"tls-config", "{anon}"}

def eap_methods(eap: Section) -> List[str]:
    return [c.name.lower() for c in eap.children if c.name.lower() not in _EAP_NON_METHODS]

def check_eap(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for eap, e in t.module_sections("eap"):
        methods = eap_methods(eap)
        en = "eap" + (" " + eap.label if eap.label else "")
        dflt = (eap.get("default_eap_type") or "md5").lower()
        if dflt in ("md5", "leap", "mschapv2"):
            ff.append(finding("ORX-040", file=loc(e), line=eap.line_of("default_eap_type"),
                              evidence=en + " default_eap_type = " + dflt + ("" if eap.has("default_eap_type")
                                                                        else " (implicit default)")))
        if "md5" in methods:
            ff.append(finding("ORX-041", file=loc(e), line=eap.sub("md5").line, evidence=en + " { md5 { } }"))
        if "leap" in methods:
            ff.append(finding("ORX-042", file=loc(e), line=eap.sub("leap").line, evidence=en + " { leap { } }"))
        inner_default = {"peap": "mschapv2", "ttls": "md5"}
        if dflt in ("peap", "ttls") and dflt in methods:
            m = eap.sub(dflt)
            inner = ((m.get("default_eap_type") if m else None) or inner_default[dflt]).lower()
            if inner == "mschapv2":
                ff.append(finding("ORX-043", file=loc(e), line=m.line_of("default_eap_type") if m else eap.line,
                                  evidence="default_eap_type = " + dflt + " → inner " + inner +
                                  (" (EAP-TLS also enabled but not preferred)" if "tls" in methods else "")))
            elif inner == "md5":
                ff.append(finding("ORX-041", file=loc(e), line=m.line if m else eap.line,
                                  evidence=dflt + " inner default_eap_type = md5"))
        for tun in ("peap", "ttls"):
            m = eap.sub(tun)
            if not m:
                continue
            if "tls" in methods and tb(m.get("require_client_cert")) is not True:
                ff.append(finding("ORX-044", file=loc(e), line=m.line,
                                  evidence=tun + " without require_client_cert = yes while EAP-TLS is enabled"))
            vs = (m.get("virtual_server") or "").strip()
            if vs in ("default",):
                ff.append(finding("ORX-045", file=loc(e), line=m.line_of("virtual_server"),
                                  evidence=tun + ".virtual_server = " + vs))
        ff.append(finding("ORX-046", file=loc(e), evidence=en + " default=" + dflt + " methods=" + ",".join(methods)))
    return ff

# ═══════════════════════════════════════════════════════════════
# CHECKS — TLS (EAP tls-config, RadSec listen / home_server tls)
# ═══════════════════════════════════════════════════════════════

_TLS_KEYS = ("private_key_file", "certificate_file", "tls_min_version", "cipher_list", "private_key_password",
             "ca_file", "ca_path")

def _ancestor_names(s: Section) -> List[str]:
    out = []
    p = s.parent
    while p is not None:
        out.append(p.name.lower())
        p = p.parent
    return out

def collect_tls(t: Tree) -> List[Tuple[Section, Dict[str, Any]]]:
    out = []
    for e in t.parsed():
        for s in e["root"].walk():
            if not any(s.has(k) for k in _TLS_KEYS):
                continue
            anc = _ancestor_names(s)
            if s.name.lower() in ("ldap", "sql", "rest") or any(a in ("ldap", "sql", "rest", "mysql", "postgresql")
                                                                 for a in anc):
                continue
            if s.name.lower() in ("tls-config", "tls") or "eap" in anc or "listen" in anc or "home_server" in anc:
                out.append((s, e))
    return out

def check_tls(t: Tree) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    eap_has_tls = any("tls" in eap_methods(s) for s, _e in t.module_sections("eap"))
    all_ok = True
    seen = 0
    for s, e in collect_tls(t):
        seen += 1
        where = s.path()
        pkp = s.get("private_key_password")
        if pkp is not None and pkp != "":
            if pkp.strip() == "whatever":
                ff.append(finding("ORX-052", file=loc(e), line=s.line_of("private_key_password"),
                                  evidence=where + " private_key_password=" + mask_secret(pkp)))
            elif not is_reference(pkp):
                ff.append(finding("ORX-053", file=loc(e), line=s.line_of("private_key_password"),
                                  evidence=where + " private_key_password=" + mask_secret(pkp)))
        mn, mx = s.get("tls_min_version"), s.get("tls_max_version")
        if mn is not None and tls_ver_legacy(mn):
            all_ok = False
            ff.append(finding("ORX-050", file=loc(e), line=s.line_of("tls_min_version"),
                              evidence=where + " tls_min_version = " + mn))
        elif mx is not None and tls_ver_legacy(mx):
            all_ok = False
            ff.append(finding("ORX-050", file=loc(e), line=s.line_of("tls_max_version"),
                              evidence=where + " tls_max_version = " + mx))
        elif mn is None:
            if not (tb(s.get("disable_tlsv1")) and tb(s.get("disable_tlsv1_1"))):
                all_ok = False
                ff.append(finding("ORX-051", file=loc(e), line=s.line, evidence=where))
        elif not tls_ver_ok(mn):
            all_ok = False
        cl = s.get("cipher_list")
        if cl is not None:
            weak = weak_cipher_tokens(cl)
            if weak:
                ff.append(finding("ORX-054", file=loc(e), line=s.line_of("cipher_list"),
                                  evidence=where + ' cipher_list = "' + cl + '" (' + ", ".join(weak[:5]) + ")"))
            elif cl.strip().upper() == "DEFAULT":
                ff.append(finding("ORX-055", file=loc(e), line=s.line_of("cipher_list"),
                                  evidence=where + ' cipher_list = "DEFAULT"'))
        if tb(s.get("check_crl")) is False and (s.get("ca_file") or s.get("ca_path")):
            ff.append(finding("ORX-056", file=loc(e), line=s.line_of("check_crl"), evidence=where + " check_crl = no"))
        if tb(s.get("auto_chain")) is True:
            ff.append(finding("ORX-057", file=loc(e), line=s.line_of("auto_chain"), evidence=where + " auto_chain = yes"))
        if ("eap" in _ancestor_names(s) and eap_has_tls and not s.get("check_cert_cn")
                and not s.get("check_cert_issuer") and not s.sub("verify")):
            ff.append(finding("ORX-058", file=loc(e), line=s.line, evidence=where))
        cache = s.sub("cache")
        if cache and tb(cache.get("enable")) is True:
            try:
                life = int(re.sub(r"[^0-9]", "", cache.get("lifetime") or "24") or "24")
            except ValueError:
                life = 24
            if life > 24:
                ff.append(finding("ORX-060", file=loc(e), line=cache.line_of("lifetime"),
                                  evidence=where + ".cache.lifetime = " + str(life) + "h"))
    if seen and all_ok:
        ff.append(finding("ORX-061", file=t.display, evidence=str(seen) + " TLS context(s)"))
    return ff

_BOOTSTRAP_MARKERS = ("Example Certificate Authority", "Example Server Certificate", "admin@example.org",
                      "user@example.org", "Somewhere")

def check_bootstrap_certs(t: Tree) -> List[Dict[str, Any]]:
    d = t.home / "certs"
    if t.kind != "tree" or not path_is_dir(d):
        return []
    ff: List[Dict[str, Any]] = []
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    for nm in names:
        p = d / nm
        if not path_is_file(p) or nm.startswith("."):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                txt = fh.read(65536)
        except OSError:
            continue
        if nm.endswith(".cnf") and re.search(r"^\s*(input|output)_password\s*=\s*whatever\s*$", txt, re.M):
            ff.append(finding("ORX-059", file=t.ctx.display(p), evidence=nm + " still uses the bootstrap password"))
        elif nm.endswith((".pem", ".crt", ".der")) and any(m in txt for m in _BOOTSTRAP_MARKERS[:2]):
            ff.append(finding("ORX-059", file=t.ctx.display(p), evidence=nm + " is the FreeRADIUS example certificate"))
    return ff
