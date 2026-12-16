from __future__ import annotations

from typing import Dict, Set
import re

# ═══════════════════════════════════════════════════════════════
# Knowledge base
# ═══════════════════════════════════════════════════════════════


_DEFAULT_SECRETS: Set[str] = {"testing123", "testing", "test", "secret", "radius", "radiussecret",
                              "password", "changeme", "cisco", "meraki", "aruba", "ubnt", "admin",
                              "freeradius", "radpass", "sharedsecret", "s3cr3t", "12345678", "123456"}

_WEAK_CIPHER_TOKENS_RE = re.compile(r"^(LOW|EXP|EXPORT|NULL|eNULL|aNULL|ADH|AECDH|RC4|RC2|DES|3DES|MD5|"
                                    r"SEED|IDEA|PSK|SSLv2|SSLv3|ALL|COMPLEMENTOFALL|.*-RC4-.*|.*-DES-.*|"
                                    r".*NULL.*|EXP-.*)$", re.I)

_PASSWORD_ATTR_RE = re.compile(r"%\{[^}]*(User-Password|Cleartext-Password|Password\.Cleartext|"
                               r"NT-Password|LM-Password|Crypt-Password|CHAP-Password|MS-CHAP-Response|"
                               r"MS-CHAP2-Response)[^}]*\}", re.I)

_ADMIN_DN_RE = re.compile(r"(^|,)\s*(cn|uid)\s*=\s*(admin|administrator|manager|root|directory manager)\s*(,|$)", re.I)

_SUPERUSERS: Set[str] = {"root", "sa", "postgres", "admin", "mysql", "dba", "system"}

_AUX_SITES: Dict[str, str] = {"status": "Status-Server statistics", "radrelay": "accounting relay",
                              "copy-acct-to-home-server": "accounting copy", "dynamic-clients": "dynamic clients",
                              "buffered-sql": "buffered SQL", "robust-proxy-accounting": "proxy accounting",
                              "control-socket": "control socket", "decoupled-accounting": "decoupled acct"}

_SECRET_FILE_KEYS = re.compile(r"^\s*(secret|password|private_key_password|.*_password|radius_db)\s*=", re.M | re.I)

_RADDB_NAMES = ("radiusd.conf", "clients.conf")
