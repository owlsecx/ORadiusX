from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import hashlib
import json
import os
import shutil
import tempfile

from .config import CONFIG
from .exports import EXPORTERS
from .hardened_templates import HARDENED_TEMPLATES
from .orchestration import audit_targets
from .path_helpers import Ctx, mask_secret
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# Demo / self-test
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "Sh0rtPw", "Wl@nRad1us-ReusedSecret-2026", "LdapB1ndPassw0rd-Demo", "SqlR00tPassw0rd-Demo",
    "BobClearPass-Demo-77", "AliceClear-Demo-4242", "Tunn3lKeyPass-Demo",
]

_DEMO_WEAK: Dict[str, Tuple[str, int]] = {
    "radiusd.conf": ("""# ORadiusX demo — deliberately insecure radiusd.conf
prefix = /usr
raddbdir = /etc/freeradius/3.0
confdir = ${raddbdir}
certdir = ${confdir}/certs
run_dir = /var/run/freeradius
log {
    destination = files
    auth = yes
    auth_badpass = yes
    auth_goodpass = yes
    msg_badpass = "bad password: %{User-Password}"
}
security {
    user = root
    group = root
    allow_core_dumps = yes
    max_attributes = 0
    reject_delay = 0
    status_server = yes
    allow_vulnerable_openssl = 'CVE-2016-6304'
}
$INCLUDE clients.conf
modules {
    $INCLUDE mods-enabled/
}
$INCLUDE sites-enabled/
""", 0o644),
    "clients.conf": ("""# ORadiusX demo — weak clients
client localhost {
    ipaddr = 127.0.0.1
    secret = testing123
    require_message_authenticator = no
}
client anywhere {
    ipaddr = 0.0.0.0/0
    secret = "Sh0rtPw"
    shortname = any
}
client sw-core {
    ipaddr = 10.0.0.0/8
    secret = sw-core
    shortname = sw-core
    limit_proxy_state = no
}
client ap-floor1 {
    ipaddr = 192.168.10.5
    secret = "Wl@nRad1us-ReusedSecret-2026"
}
client ap-floor2 {
    ipaddr = 192.168.10.6
    secret = "Wl@nRad1us-ReusedSecret-2026"
}
""", 0o644),
    "proxy.conf": ("""# ORadiusX demo — weak proxy.conf
home_server upstream {
    type = auth
    ipaddr = 203.0.113.10
    port = 1812
    secret = testing123
}
home_server_pool upstream_pool {
    home_server = upstream
}
realm DEFAULT {
    auth_pool = upstream_pool
}
realm legacy.example.net {
    authhost = 203.0.113.20:1812
    secret = legacy
}
""", 0o666),
    "mods-enabled/eap": ("""# ORadiusX demo — weak eap
eap {
    default_eap_type = peap
    md5 {
    }
    leap {
    }
    tls-config tls-common {
        private_key_password = whatever
        private_key_file = ${certdir}/server.key
        certificate_file = ${certdir}/server.pem
        ca_file = ${certdir}/ca.pem
        cipher_list = "DEFAULT"
        tls_min_version = "1.0"
        check_crl = no
        auto_chain = yes
        cache {
            enable = yes
            lifetime = 168
        }
    }
    tls {
        tls = tls-common
    }
    ttls {
        tls = tls-common
        default_eap_type = md5
        virtual_server = "inner-tunnel"
    }
    peap {
        tls = tls-common
        default_eap_type = mschapv2
        virtual_server = "default"
    }
    mschapv2 {
    }
}
eap eap-guest {
    default_eap_type = md5
    md5 {
    }
}
""", 0o644),
    "mods-enabled/ldap": ("""# ORadiusX demo — weak ldap
ldap {
    server = 'ldap.corp.example.com'
    identity = 'cn=admin,dc=corp,dc=example,dc=com'
    password = "LdapB1ndPassw0rd-Demo"
    base_dn = 'dc=corp,dc=example,dc=com'
    tls {
        start_tls = no
        require_cert = 'never'
    }
}
""", 0o644),
    "mods-enabled/sql": ("""# ORadiusX demo — weak sql
sql {
    dialect = "mysql"
    driver = "rlm_sql_mysql"
    server = "db.corp.example.com"
    port = 3306
    login = "root"
    password = "SqlR00tPassw0rd-Demo"
    radius_db = "radius"
}
""", 0o640),
    "mods-enabled/detail.log": ("""# ORadiusX demo — auth detail without suppress
detail auth_log {
    filename = ${radacctdir}/%{Packet-Src-IP-Address}/auth-detail-%Y%m%d
    permissions = 0644
}
""", 0o640),
    "mods-enabled/linelog": ("""# ORadiusX demo — linelog leaking passwords
linelog {
    filename = ${logdir}/linelog
    format = "user=%{User-Name} pass=%{User-Password}"
}
""", 0o640),
    "mods-config/files/authorize": ("""# ORadiusX demo — users file
bob     Cleartext-Password := "BobClearPass-Demo-77"
        Reply-Message := "Hello, %{User-Name}"
alice   Cleartext-Password := "AliceClear-Demo-4242"
DEFAULT Auth-Type := Accept
""", 0o644),
    "sites-enabled/default": ("""# ORadiusX demo — outer server
server default {
    listen {
        type = auth
        ipaddr = *
        port = 0
    }
    listen {
        type = acct
        ipaddr = *
        port = 0
    }
    authorize {
        preprocess
        update control {
            Auth-Type := Accept
        }
        files
        eap
    }
    authenticate {
        eap
    }
}
""", 0o640),
    "sites-enabled/status": ("""server status {
    listen {
        type = status
        ipaddr = *
        port = 18121
    }
}
""", 0o640),
    "sites-enabled/control-socket": ("""server control {
    listen {
        type = control
        socket = ${run_dir}/${name}.sock
        mode = rw
    }
}
""", 0o640),
    "sites-enabled/tls": ("""server radsec {
    listen {
        ipaddr = *
        port = 2083
        type = auth
        proto = tcp
        tls {
            private_key_file = ${certdir}/server.key
            certificate_file = ${certdir}/server.pem
            ca_file = ${certdir}/ca.pem
            cipher_list = "LOW:RC4-SHA:!aNULL"
            tls_min_version = "1.2"
        }
    }
}
""", 0o640),
    "certs/server.cnf": ("""[ req ]
prompt = no
input_password = whatever
output_password = whatever
[server]
commonName = "Example Server Certificate"
""", 0o644),
    "certs/server.pem": ("""-----BEGIN CERTIFICATE-----
Subject: C=FR, ST=Radius, O=Example Inc., CN=Example Server Certificate
DEMO
-----END CERTIFICATE-----
""", 0o644),
    "certs/server.key": ("-----BEGIN ENCRYPTED PRIVATE KEY\x2d----\nDEMO\n-----END ENCRYPTED PRIVATE KEY\x2d----\n", 0o644),
    "certs/ca.pem": ("-----BEGIN CERTIFICATE-----\nDEMO CA\n-----END CERTIFICATE-----\n", 0o644),
}

_DEMO_EXPECT: List[Tuple[str, str]] = [
    ("ORX-001", "client localhost uses testing123"), ("ORX-002", "short secret"),
    ("ORX-003", "secret equals shortname"), ("ORX-004", "client 0.0.0.0/0"),
    ("ORX-005", "client 10.0.0.0/8"), ("ORX-006", "secret reused by two APs"),
    ("ORX-010", "require_message_authenticator = no"), ("ORX-011", "Message-Authenticator not enforced"),
    ("ORX-012", "limit_proxy_state = no"), ("ORX-020", "auth listener on *"),
    ("ORX-021", "status listener on * / status_server"), ("ORX-022", "control socket rw, no uid"),
    ("ORX-023", "status / control-socket site enabled"), ("ORX-030", "radiusd runs as root"),
    ("ORX-031", "core dumps"), ("ORX-032", "auth_badpass / goodpass"), ("ORX-033", "vulnerable OpenSSL allowed"),
    ("ORX-034", "reject_delay 0"), ("ORX-040", "eap-guest default md5"), ("ORX-041", "EAP-MD5 enabled"),
    ("ORX-042", "LEAP enabled"), ("ORX-043", "PEAP → MSCHAPv2 preferred"), ("ORX-044", "PEAP without client cert"),
    ("ORX-045", "PEAP inner = default server"), ("ORX-050", "tls_min_version 1.0"),
    ("ORX-052", "private_key_password whatever"), ("ORX-054", "RadSec cipher_list LOW:RC4"),
    ("ORX-055", "cipher_list DEFAULT"), ("ORX-056", "check_crl = no"), ("ORX-057", "auto_chain = yes"),
    ("ORX-058", "no check_cert_cn / issuer"), ("ORX-059", "bootstrap certificates"), ("ORX-060", "168 h TLS cache"),
    ("ORX-070", "LDAP without TLS"), ("ORX-071", "require_cert never"), ("ORX-072", "LDAP bind password"),
    ("ORX-073", "cn=admin bind"), ("ORX-080", "SQL password"), ("ORX-081", "remote SQL without TLS"),
    ("ORX-082", "SQL login root"), ("ORX-090", "home_server testing123 / weak realm secret"),
    ("ORX-091", "realm DEFAULT proxies upstream"), ("ORX-092", "home_server without Message-Authenticator"),
    ("ORX-100", "auth_log without suppress"), ("ORX-101", "detail permissions 0644"),
    ("ORX-102", "linelog %{User-Password}"), ("ORX-110", "Cleartext-Password entries"),
    ("ORX-111", "Auth-Type := Accept"), ("ORX-120", "inner-tunnel copy of default"),
    ("ORX-121", "inner-tunnel on *"), ("ORX-130", "world-readable secrets"), ("ORX-131", "world-readable key"),
    ("ORX-132", "world-writable proxy.conf"), ("ORX-133", "certs dir world-accessible"),
]

_DEMO_EXPECT_PASS: List[str] = ["ORX-013", "ORX-061", "ORX-112"]

_DEMO_HARD_LAYOUT: Dict[str, str] = {
    "radiusd.conf": "radiusd.conf", "clients.conf": "clients.conf", "proxy.conf": "proxy.conf",
    "eap": "mods-enabled/eap", "ldap": "mods-enabled/ldap", "sql": "mods-enabled/sql",
    "detail": "mods-enabled/detail.log", "default": "sites-enabled/default",
    "inner-tunnel": "sites-enabled/inner-tunnel",
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_build(tmp: Path) -> Dict[str, Path]:
    w, h = tmp / "weak" / "freeradius" / "3.0", tmp / "hard" / "freeradius" / "3.0"
    for rel, (text, mode) in _DEMO_WEAK.items():
        _demo_write(w / rel, text, mode)
    inner = _DEMO_WEAK["sites-enabled/default"][0].replace("server default", "server inner-tunnel")
    _demo_write(w / "sites-enabled" / "inner-tunnel", inner, 0o640)
    os.chmod(w / "certs", 0o755)
    secrets = [hashlib.sha256(os.urandom(32)).hexdigest()[:32] for _ in range(3)]
    _DEMO_SECRETS.extend(secrets)
    for key, rel in _DEMO_HARD_LAYOUT.items():
        txt = HARDENED_TEMPLATES[key][1]
        for i, sec in enumerate(secrets, 1):
            txt = txt.replace("@SECRET" + str(i) + "@", '"' + sec + '"')
        _demo_write(h / rel, txt, 0o640)
    _demo_write(h / "mods-config" / "files" / "authorize",
                "# hashed only\ncarol  SSHA2-512-Password := \"" + hashlib.sha512(b"demo").hexdigest() + "\"\n", 0o640)
    for fn in ("server-chain.pem", "clients-ca.pem", "ldap-ca.pem"):
        _demo_write(h / "certs" / fn, "-----BEGIN CERTIFICATE-----\nOWL DEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(h / "certs" / "server.key", "-----BEGIN PRIVATE KEY\x2d----\nDEMO\n-----END PRIVATE KEY\x2d----\n", 0o640)
    os.chmod(h / "certs", 0o750)
    for d in (h, h / "mods-enabled", h / "sites-enabled", h / "mods-config", h / "mods-config" / "files"):
        os.chmod(d, 0o750)
    return {"weak": w, "hard": h, "weak_eap": w / "mods-enabled" / "eap", "weak_clients": w / "clients.conf"}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oradiusx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    try:
        os.chmod(tmp, 0o700)
        b = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets({"tree": [b["weak"]], "clients": [b["weak_clients"]], "eap": [b["weak_eap"]]}, ctx)
        res_h = audit_targets({"tree": [b["hard"]]}, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        tree_rep = next((r for r in res_w["reports"] if r["kind"] == "tree"), None)
        section("weak FreeRADIUS tree")
        _demo_check(tree_rep, _DEMO_EXPECT, missed)
        if tree_rep and tree_rep["score"]["grade"] not in ("E", "F"):
            err("weak tree graded " + tree_rep["score"]["grade"] + " (expected E/F)")
            missed.append("grade-weak")
        section("standalone --clients / --eap inputs")
        cl_rep = next((r for r in res_w["reports"] if r["kind"] == "clients"), None)
        _demo_check(cl_rep, [("ORX-001", "clients.conf alone"), ("ORX-004", "clients.conf alone")], missed)
        eap_rep = next((r for r in res_w["reports"] if r["kind"] == "eap"), None)
        _demo_check(eap_rep, [("ORX-050", "eap file alone"), ("ORX-052", "eap file alone")], missed)
        section("hardened tree (shipped templates)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                lows = [f["rule"] for f in r["findings"] if f["severity"] == "low"]
                ok("hardened tree: no medium/high/critical findings (grade " + r["score"]["grade"] + ", score " +
                   str(r["score"]["score"]) + ", low=" + str(len(lows)) + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — " + str(len(_DEMO_EXPECT)) + " expected detections present, hardened tree clean.")
    finally:
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
