from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, PRODUCTS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# Hardened templates & rule explain
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "radiusd.conf": ("radiusd.conf", """# ── ORadiusX hardened baseline — radiusd.conf (excerpt, FreeRADIUS 3.2.5+) ──
prefix = /usr
localstatedir = /var
logdir = /var/log/freeradius
raddbdir = /etc/freeradius/3.0
confdir = ${raddbdir}
certdir = ${confdir}/certs
cadir = ${confdir}/certs
run_dir = ${localstatedir}/run/freeradius
name = freeradius

log {
    destination = files
    file = ${logdir}/radius.log
    auth = yes
    auth_badpass = no
    auth_goodpass = no
}

security {
    user = freerad
    group = freerad
    allow_core_dumps = no
    max_attributes = 200
    reject_delay = 1
    status_server = no
    require_message_authenticator = yes
    limit_proxy_state = yes
}

proxy_requests = yes
$INCLUDE proxy.conf
$INCLUDE clients.conf

modules {
    $INCLUDE mods-enabled/
}
$INCLUDE sites-enabled/
"""),
    "clients.conf": ("clients.conf", """# ── ORadiusX hardened baseline — clients.conf ──
# one client per NAS; secrets: openssl rand -base64 24 ; file mode 0640 root:freerad
client wlc-01 {
    ipaddr = 10.20.0.11
    secret = @SECRET1@
    shortname = wlc-01
    nas_type = other
    require_message_authenticator = yes
    limit_proxy_state = yes
}
client sw-mgmt {
    ipaddr = 10.20.1.0/24
    secret = @SECRET2@
    shortname = sw-mgmt
    require_message_authenticator = yes
    limit_proxy_state = yes
}
"""),
    "eap": ("mods-available/eap", """# ── ORadiusX hardened baseline — mods-available/eap (EAP-TLS only) ──
eap {
    default_eap_type = tls
    timer_expire = 60
    ignore_unknown_eap_types = no
    max_sessions = ${max_requests}

    tls-config tls-common {
        private_key_file = ${certdir}/server.key          # 0640 root:freerad, from your PKI
        certificate_file = ${certdir}/server-chain.pem
        ca_path = ${cadir}
        ca_file = ${cadir}/clients-ca.pem
        auto_chain = no
        cipher_list = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!RC4:!3DES"
        cipher_server_preference = yes
        tls_min_version = "1.2"
        tls_max_version = "1.3"
        ecdh_curve = "prime256v1"
        check_crl = yes
        check_cert_issuer = "/C=JO/O=OWL/CN=OWL Client CA"
        check_cert_cn = %{User-Name}
        cache {
            enable = no
            lifetime = 24
        }
        ocsp {
            enable = no
        }
    }

    tls {
        tls = tls-common
    }
}
"""),
    "proxy.conf": ("proxy.conf", """# ── ORadiusX hardened baseline — proxy.conf ──
proxy server {
    default_fallback = no
}
home_server upstream-1 {
    type = auth
    ipaddr = 198.51.100.10
    port = 1812
    proto = udp
    secret = @SECRET3@
    require_message_authenticator = yes
    response_window = 20
    status_check = status-server
}
home_server_pool upstream {
    type = fail-over
    home_server = upstream-1
}
realm example.org {
    auth_pool = upstream
    nostrip
}
realm LOCAL {
}
"""),
    "default": ("sites-available/default", """# ── ORadiusX hardened baseline — sites-available/default (outer server) ──
server default {
    listen {
        type = auth
        ipaddr = 10.20.0.5
        port = 1812
        limit {
            max_connections = 16
            lifetime = 0
            idle_timeout = 30
        }
    }
    listen {
        type = acct
        ipaddr = 10.20.0.5
        port = 1813
    }
    authorize {
        filter_username
        preprocess
        suffix
        eap {
            ok = return
        }
        files
        -ldap
    }
    authenticate {
        eap
    }
    preacct {
        preprocess
        acct_unique
    }
    accounting {
        detail
    }
    post-auth {
        update {
            &reply: += &session-state:
        }
        Post-Auth-Type REJECT {
            attr_filter.access_reject
            eap
            remove_reply_message_if_eap
        }
    }
}
"""),
    "inner-tunnel": ("sites-available/inner-tunnel", """# ── ORadiusX hardened baseline — sites-available/inner-tunnel ──
server inner-tunnel {
    listen {
        ipaddr = 127.0.0.1
        port = 18120
        type = auth
    }
    authorize {
        filter_username
        eap {
            ok = return
        }
        -ldap
        pap
    }
    authenticate {
        Auth-Type PAP {
            pap
        }
        eap
    }
    post-auth {
        Post-Auth-Type REJECT {
            attr_filter.access_reject
        }
    }
}
"""),
    "ldap": ("mods-available/ldap", """# ── ORadiusX hardened baseline — mods-available/ldap ──
ldap {
    server = 'ldaps://ldap.example.org'
    port = 636
    identity = 'uid=radius-svc,ou=services,dc=example,dc=org'
    password = $ENV{LDAP_BIND_PW}
    base_dn = 'ou=people,dc=example,dc=org'
    tls {
        start_tls = no                 # ldaps:// already encrypts
        ca_file = ${certdir}/ldap-ca.pem
        require_cert = 'demand'
    }
}
"""),
    "sql": ("mods-available/sql", """# ── ORadiusX hardened baseline — mods-available/sql (MySQL / MariaDB) ──
sql {
    dialect = "mysql"
    driver = "rlm_sql_${dialect}"
    mysql {
        tls {
            ca_file = "/etc/ssl/certs/db-ca.pem"
            tls_required = yes
        }
    }
    server = "db.example.org"
    port = 3306
    login = "radius"
    password = $ENV{RADIUS_DB_PW}
    radius_db = "radius"
    read_clients = no
}
"""),
    "detail": ("mods-available/detail.log", """# ── ORadiusX hardened baseline — mods-available/detail.log ──
detail auth_log {
    filename = ${radacctdir}/%{%{Packet-Src-IP-Address}:-%{Packet-Src-IPv6-Address}}/auth-detail-%Y%m%d
    permissions = 0600
    suppress {
        User-Password
    }
}
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(v[1] for v in HARDENED_TEMPLATES.values())

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "ORX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  applies to  : " + {"all": "any FreeRADIUS input"}.get(r["product"], PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
