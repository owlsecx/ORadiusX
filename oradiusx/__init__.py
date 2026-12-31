# ORadiusX — Offline AAA / RADIUS Server Configuration Auditor
# Offline, read-only auditor for FreeRADIUS 2.x / 3.x (radiusd / raddb trees):
# clients.conf secrets (default/short/guessable/reused, 0.0.0.0/0 clients,
# Message-Authenticator / BlastRADIUS CVE-2024-3596), radiusd.conf run-as user,
# core dumps, password logging, status_server and wildcard listeners, EAP/TLS
# (versions, ciphers, CRL, key passwords, MD5/LEAP), LDAP / SQL / proxy / detail
# / linelog, the users file and virtual servers, plus world-readable secrets and
# private keys. Ships a stdlib FreeRADIUS parser, scores A+…F with CWE + MITRE
# ATT&CK, masks secrets, and exports TXT/MD/JSON/CSV/SARIF. Interactive menu
# plus a non-interactive CLI, --demo self-test and CI gates.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
