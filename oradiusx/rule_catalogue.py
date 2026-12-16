from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# Rule catalogue (CWE + MITRE ATT&CK)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── clients ────────────────────────────────────────────────
    _rule('ORX-001', 'clients', 'critical', 'Client uses the stock FreeRADIUS shared secret', 'CWE-1392', 'T1557',
          'The shared secret is the well-known default shipped in clients.conf and countless tutorials. Anyone who'
          ' can send packets from the client address can forge Access-Accept responses for a rogue NAS, decrypt'
          ' User-Password attributes and brute force nothing at all.',
          'Generate a random secret per client (e.g. `openssl rand -base64 24`) and set it on both the NAS and'
          ' the client {} section.', 'clients'),
    _rule('ORX-002', 'clients', 'high', 'Short RADIUS shared secret', 'CWE-521', 'T1110',
          'RADIUS protects User-Password and the Response Authenticator with MD5(secret + authenticator). A'
          ' short secret can be recovered offline from a single captured Access-Request/Accept pair.',
          'Use at least 16 (ideally 22+) random characters per client; RFC 6614 RadSec for untrusted paths.', 'clients'),
    _rule('ORX-003', 'clients', 'high', 'Shared secret is guessable (equals name / address / dictionary word)', 'CWE-1391', 'T1110',
          'The secret matches the client shortname, its IP address, the NAS type or a common word such as'
          ' "radius", "secret" or "password". These are the first candidates of every cracking wordlist.',
          'Replace with a random, unique secret per NAS.', 'clients'),
    _rule('ORX-004', 'clients', 'critical', 'Client accepts requests from any address (0.0.0.0/0)', 'CWE-284', 'T1557',
          'ipaddr = 0.0.0.0/0, * or ::/0 turns the client definition into a catch-all: every host on the'
          ' Internet that learns the secret is a trusted NAS and can probe credentials or inject accounting.',
          'Define one client {} per NAS address or a tight management subnet.', 'clients'),
    _rule('ORX-005', 'clients', 'medium', 'Client defined for a very large network', 'CWE-284', 'T1557',
          'The client network prefix is wider than the configured limit (default /16): many unrelated hosts'
          ' share the same trusted secret.',
          'Narrow the client to the actual NAS addresses or a dedicated management VLAN.', 'clients'),
    _rule('ORX-006', 'clients', 'low', 'Same shared secret reused across clients / home servers', 'CWE-798', 'T1110',
          'A single secret is shared by several NAS entries or by both a client and an upstream home server.'
          ' Compromise of one device (or one config backup) exposes all of them.',
          'Use a unique secret per client and per home_server.', 'all'),
    _rule('ORX-007', 'clients', 'info', 'RADIUS client inventory', '', '',
          'Summary of client definitions found.', '—', 'clients'),
    # ── protocol ───────────────────────────────────────────────
    _rule('ORX-010', 'protocol', 'high', 'require_message_authenticator = no (BlastRADIUS)', 'CWE-328', 'T1557',
          'Without a mandatory Message-Authenticator attribute an on-path attacker can forge Access-Accept'
          ' replies using an MD5 chosen-prefix collision (BlastRADIUS, CVE-2024-3596).',
          'Set require_message_authenticator = yes for every client and home_server (FreeRADIUS >= 3.0.27 /'
          ' 3.2.5) and limit_proxy_state = yes; update NAS firmware.', 'all'),
    _rule('ORX-011', 'protocol', 'low', 'Message-Authenticator not enforced for client', 'CWE-328', 'T1557',
          'Neither the client nor the global security section requires Message-Authenticator. Recent'
          ' FreeRADIUS versions default to "auto", older ones never require it.',
          'Add require_message_authenticator = yes to each client (or globally in security {}).', 'clients'),
    _rule('ORX-012', 'protocol', 'medium', 'limit_proxy_state = no', 'CWE-328', 'T1557',
          'limit_proxy_state = no accepts Proxy-State without Message-Authenticator, the exact precondition'
          ' of the BlastRADIUS forgery.',
          'Set limit_proxy_state = yes (or auto) on every client.', 'clients'),
    _rule('ORX-013', 'protocol', 'pass', 'Message-Authenticator required on all clients', '', '',
          'Every client enforces Message-Authenticator.', '—', 'clients'),
    # ── listen / control ───────────────────────────────────────
    _rule('ORX-020', 'listen', 'low', 'Authentication listener bound to all interfaces', 'CWE-1327', 'T1557',
          'A listen {} section with ipaddr = * / 0.0.0.0 / :: accepts RADIUS on every interface, including'
          ' interfaces facing user or guest networks.',
          'Bind ipaddr to the management interface address that NAS devices use.', 'tree'),
    _rule('ORX-021', 'listen', 'medium', 'Status-Server listener reachable on all interfaces', 'CWE-200', 'T1590',
          'A type = status listener (or status_server = yes on a wildcard listener) answers Status-Server'
          ' probes from anyone with the secret, disclosing internal counters and server presence.',
          'Bind status listeners to 127.0.0.1 and use a dedicated client with a strong secret.', 'tree'),
    _rule('ORX-022', 'listen', 'high', 'control-socket in read/write mode without uid/gid restriction', 'CWE-732', 'T1556',
          'The control socket is mode = rw and has no uid / gid limitation, so any local user able to reach'
          ' the socket can reconfigure the server, inject debug conditions and read secrets via radmin.',
          'Use mode = ro, or set uid = radmin / gid = radmin and keep the socket directory 0750.', 'tree'),
    _rule('ORX-023', 'listen', 'low', 'Auxiliary virtual server enabled (status / radrelay / dynamic clients)', 'CWE-1188', 'T1557',
          'sites-enabled contains a helper server (status, radrelay, copy-acct-to-home-server, dynamic-clients)'
          ' that widens the attack surface and is often left enabled after testing.',
          'Remove the symlink from sites-enabled unless the feature is required.', 'tree'),
    # ── server core ────────────────────────────────────────────
    _rule('ORX-030', 'server', 'medium', 'radiusd runs as root', 'CWE-250', 'T1068',
          'user / group are root or not set in radiusd.conf, so a memory-safety bug in EAP / TLS parsing'
          ' immediately yields root.',
          'Set user = freerad (Debian) / radiusd (RHEL) and the matching group.', 'tree'),
    _rule('ORX-031', 'server', 'low', 'allow_core_dumps = yes', 'CWE-528', 'T1003',
          'Core dumps of radiusd contain shared secrets, TLS private keys and user passwords in memory.',
          'Set allow_core_dumps = no in production.', 'tree'),
    _rule('ORX-032', 'logging', 'medium', 'Passwords written to radius.log (auth_badpass / auth_goodpass)', 'CWE-532', 'T1552.001',
          'log { auth_badpass = yes } or auth_goodpass = yes records submitted passwords — including mistyped'
          ' passwords for other systems — in the log.',
          'Set auth_badpass = no and auth_goodpass = no.', 'tree'),
    _rule('ORX-033', 'server', 'high', 'allow_vulnerable_openssl enabled', 'CWE-1104', 'T1190',
          'security { allow_vulnerable_openssl } lets radiusd start with an OpenSSL build affected by known'
          ' CVEs (e.g. Heartbleed for EAP-TLS).',
          'Remove the override and upgrade OpenSSL.', 'tree'),
    _rule('ORX-034', 'server', 'low', 'Brute-force protections weakened (reject_delay / max_attributes)', 'CWE-307', 'T1110',
          'reject_delay = 0 removes the delay applied to Access-Reject; max_attributes = 0 disables the'
          ' per-packet attribute limit.',
          'Use reject_delay = 1 and max_attributes = 200.', 'tree'),
    _rule('ORX-035', 'server', 'info', 'radiusd core summary', '', '',
          'Parsed radiusd.conf overview.', '—', 'tree'),
    # ── EAP methods ────────────────────────────────────────────
    _rule('ORX-040', 'eap', 'high', 'Default EAP type is MD5 / LEAP / bare MSCHAPv2', 'CWE-327', 'T1557',
          'The default EAP method provides no server authentication and exposes a crackable challenge /'
          ' response; an evil-twin AP recovers credentials offline.',
          'Use default_eap_type = tls (or peap / ttls with server certificate validation).', 'all'),
    _rule('ORX-041', 'eap', 'medium', 'EAP-MD5 enabled', 'CWE-327', 'T1110',
          'EAP-MD5 has no mutual authentication and the challenge / response is open to offline dictionary'
          ' attacks; it cannot derive WPA keys.',
          'Remove the md5 {} sub-section from the eap module.', 'all'),
    _rule('ORX-042', 'eap', 'high', 'Cisco LEAP enabled', 'CWE-327', 'T1110',
          'LEAP is broken (asleap) — the MSCHAPv1-based exchange is cracked in seconds.',
          'Remove the leap {} sub-section.', 'all'),
    _rule('ORX-043', 'eap', 'medium', 'MSCHAPv2 preferred over EAP-TLS (credential theft risk)', 'CWE-522', 'T1557',
          'PEAP / TTLS with inner MSCHAPv2 is the default path. Supplicants that do not pin the server CA'
          ' hand an evil-twin AP a MSCHAPv2 exchange that reduces to a single DES key (crack.sh / hostapd-wpe).',
          'Prefer EAP-TLS (default_eap_type = tls), enforce server certificate validation on clients, or use'
          ' TEAP / TTLS-PAP only with pinned CA.', 'all'),
    _rule('ORX-044', 'eap', 'low', 'PEAP / TTLS allow password-only auth alongside EAP-TLS', 'CWE-308', 'T1078',
          'EAP-TLS is configured but PEAP / TTLS do not set require_client_cert = yes, so an attacker can'
          ' downgrade from certificate to password authentication.',
          'Set require_client_cert = yes in peap / ttls, or disable them where only certificates are intended.', 'all'),
    _rule('ORX-045', 'eap', 'medium', 'Tunnelled method uses the outer virtual server', 'CWE-863', 'T1556',
          'peap / ttls virtual_server is "default" instead of an inner-tunnel server, so inner requests are'
          ' processed by outer policy (anonymous outer identities, proxying, accounting).',
          'Set virtual_server = "inner-tunnel".', 'all'),
    _rule('ORX-046', 'eap', 'info', 'EAP summary', '', '', 'Enabled EAP methods.', '—', 'all'),
    # ── TLS ────────────────────────────────────────────────────
    _rule('ORX-050', 'tls', 'high', 'Legacy TLS 1.0 / 1.1 allowed', 'CWE-326', 'T1557',
          'tls_min_version (or tls_max_version) permits TLS 1.0 / 1.1 for EAP-TLS / PEAP / TTLS / RadSec.',
          'Set tls_min_version = "1.2" (and tls_max_version = "1.3" where supplicants allow).', 'all'),
    _rule('ORX-051', 'tls', 'low', 'tls_min_version not set', 'CWE-1188', 'T1557',
          'The minimum TLS version is left to the build default, which is TLS 1.0 on FreeRADIUS 3.0.x.',
          'Set tls_min_version = "1.2" explicitly.', 'all'),
    _rule('ORX-052', 'tls', 'high', 'Default private_key_password "whatever"', 'CWE-1392', 'T1552.001',
          'The private key passphrase is the bootstrap default — the key is effectively unprotected and'
          ' very likely the bundled test certificate.',
          'Regenerate the server key / certificate from your PKI with a unique passphrase (or a 0600 key).', 'all'),
    _rule('ORX-053', 'tls', 'low', 'Private key passphrase stored in configuration', 'CWE-256', 'T1552.001',
          'private_key_password is written in clear text next to the key path.',
          'Restrict the eap file to root:radiusd 0640 or use an unencrypted 0600 key owned by radiusd.', 'all'),
    _rule('ORX-054', 'tls', 'high', 'Weak cipher_list', 'CWE-327', 'T1557',
          'cipher_list enables NULL / EXPORT / RC4 / DES / MD5 / anonymous suites or the LOW group.',
          'Use cipher_list = "HIGH:!aNULL:!eNULL:!MD5:!RC4:!3DES" or a modern ECDHE-AEAD list.', 'all'),
    _rule('ORX-055', 'tls', 'medium', 'cipher_list = "DEFAULT"', 'CWE-1188', 'T1557',
          'DEFAULT depends on the OpenSSL build and historically includes CBC / RSA key exchange suites.',
          'Set an explicit cipher_list (e.g. "HIGH:!aNULL:!MD5:!RC4").', 'all'),
    _rule('ORX-056', 'tls', 'medium', 'CRL checking disabled (check_crl = no)', 'CWE-299', 'T1078',
          'Revoked client certificates are still accepted for EAP-TLS.',
          'Set check_crl = yes and keep CRLs in ca_path current (or use OCSP).', 'all'),
    _rule('ORX-057', 'tls', 'low', 'auto_chain = yes', 'CWE-295', 'T1557',
          'OpenSSL builds the server chain from any certificate it finds, which can send an unintended or'
          ' expired intermediate and hides PKI mistakes.',
          'Set auto_chain = no and ship the full chain in certificate_file.', 'all'),
    _rule('ORX-058', 'tls', 'low', 'EAP-TLS accepts any certificate from the CA', 'CWE-295', 'T1078',
          'Neither check_cert_cn nor check_cert_issuer (nor a verify {} script) constrains which certificate'
          ' subject may authenticate.',
          'Set check_cert_cn = %{User-Name} and check_cert_issuer, or use a dedicated client CA.', 'all'),
    _rule('ORX-059', 'tls', 'high', 'Bundled test / bootstrap certificates in use', 'CWE-1392', 'T1557',
          'The certs directory still carries the FreeRADIUS example configuration (password "whatever",'
          ' "Example" subject). These certificates are public and must never be trusted by supplicants.',
          'Delete the bootstrap certs, issue a server certificate from your own CA and restart.', 'tree'),
    _rule('ORX-060', 'tls', 'low', 'TLS session cache with long lifetime', 'CWE-613', 'T1550',
          'cache { enable = yes } with lifetime above 24 h lets resumed sessions bypass fresh authorization.',
          'Keep lifetime <= 24 hours and enable persist_dir only on encrypted storage.', 'all'),
    _rule('ORX-061', 'tls', 'pass', 'TLS 1.2+ enforced for EAP', '', '', 'tls_min_version is 1.2 or higher.', '—', 'all'),
    # ── LDAP ───────────────────────────────────────────────────
    _rule('ORX-070', 'ldap', 'high', 'LDAP bind over cleartext (no start_tls / ldaps)', 'CWE-319', 'T1040',
          'The ldap module talks plain LDAP to a remote directory: the bind DN password and every user'
          ' password checked via LDAP bind cross the network in the clear.',
          'Use server = "ldaps://..." or tls { start_tls = yes }.', 'tree'),
    _rule('ORX-071', 'ldap', 'medium', 'LDAP certificate validation disabled', 'CWE-295', 'T1557',
          'tls { require_cert = never / allow } accepts any directory certificate.',
          'Set require_cert = demand and ca_file to the directory CA.', 'tree'),
    _rule('ORX-072', 'ldap', 'low', 'LDAP bind password stored in module config', 'CWE-256', 'T1552.001',
          'The service account password is written in clear text in mods-enabled/ldap.',
          'Use a least-privilege service account, restrict the file to 0640 and read the password via $ENV{}.', 'tree'),
    _rule('ORX-073', 'ldap', 'medium', 'LDAP binds with an administrative identity', 'CWE-250', 'T1078',
          'identity is cn=admin / cn=Manager / Directory Manager: anyone who reads the config owns the directory.',
          'Create a read-only service DN restricted to the attributes RADIUS needs.', 'tree'),
    # ── SQL ────────────────────────────────────────────────────
    _rule('ORX-080', 'sql', 'low', 'SQL password stored in module config', 'CWE-256', 'T1552.001',
          'The database password (or a connection string containing it) is written in clear text.',
          'Restrict mods-available/sql to 0640 root:radiusd and use $ENV{} for the password.', 'tree'),
    _rule('ORX-081', 'sql', 'medium', 'Remote SQL connection without TLS', 'CWE-319', 'T1040',
          'The sql module connects to a non-local server without a tls {} section / sslmode, exposing'
          ' radcheck passwords and accounting data in transit.',
          'Enable tls { ca_file ... } (MySQL) or sslmode=verify-full (PostgreSQL).', 'tree'),
    _rule('ORX-082', 'sql', 'medium', 'SQL login is a superuser account', 'CWE-250', 'T1078',
          'login = root / sa / postgres gives radiusd (and anyone reading the file) full database control.',
          'Use a dedicated "radius" role with SELECT on radcheck / INSERT on radacct only.', 'tree'),
    # ── proxy ──────────────────────────────────────────────────
    _rule('ORX-090', 'proxy', 'high', 'Weak home_server / realm secret', 'CWE-521', 'T1557',
          'An upstream home server or legacy realm uses a short or default secret, so proxied credentials'
          ' (e.g. eduroam / roaming) can be decrypted or responses forged.',
          'Use long random secrets for every home_server or move to RadSec (TLS).', 'tree'),
    _rule('ORX-091', 'proxy', 'medium', 'Catch-all realm proxies every request upstream', 'CWE-441', 'T1557',
          'realm DEFAULT / regex realm ~.* forwards unknown realms to a remote pool: any user-supplied'
          ' realm is relayed, enabling credential harvesting by the upstream and traffic redirection.',
          'Proxy only explicit realms; reject unknown realms locally.', 'tree'),
    _rule('ORX-092', 'proxy', 'medium', 'home_server without Message-Authenticator', 'CWE-328', 'T1557',
          'Responses from the home server are accepted without Message-Authenticator (BlastRADIUS).',
          'Set require_message_authenticator = yes in each home_server.', 'tree'),
    # ── logging ────────────────────────────────────────────────
    _rule('ORX-100', 'logging', 'medium', 'detail module logs User-Password', 'CWE-532', 'T1552.001',
          'A detail writer has no suppress { User-Password } block, so passwords end up in accounting /'
          ' auth-detail files.',
          'Add suppress { User-Password } to every detail module (auth_log, reply_log, detail).', 'tree'),
    _rule('ORX-101', 'logging', 'medium', 'detail files created world-readable', 'CWE-276', 'T1552.001',
          'permissions = 0644 / 0666 lets local users read accounting and authentication detail.',
          'Set permissions = 0600.', 'tree'),
    _rule('ORX-102', 'logging', 'high', 'Log format expands a password attribute', 'CWE-532', 'T1552.001',
          'A linelog / log message expands %{User-Password}, %{Cleartext-Password} or similar into a log line.',
          'Remove password attributes from linelog formats and msg_* messages.', 'tree'),
    # ── users file ─────────────────────────────────────────────
    _rule('ORX-110', 'users', 'high', 'Cleartext-Password entries in users / authorize file', 'CWE-256', 'T1552.001',
          'Local users are stored with reversible clear-text passwords.',
          'Move users to LDAP / SQL, or store SSHA2-512 / NT hashes (Password-With-Header) with 0640 perms.', 'tree'),
    _rule('ORX-111', 'users', 'critical', 'Auth-Type := Accept grants access without credentials', 'CWE-287', 'T1556',
          'An entry (or an unconditional update control in authorize) forces Auth-Type := Accept: users are'
          ' accepted regardless of password.',
          'Remove the Accept override; restrict it to explicit MAC-auth lists if required.', 'tree'),
    _rule('ORX-112', 'users', 'pass', 'No clear-text passwords in users file', '', '', 'Passwords are hashed.', '—', 'tree'),
    # ── sites ──────────────────────────────────────────────────
    _rule('ORX-120', 'sites', 'medium', 'inner-tunnel is a copy of the default site', 'CWE-1188', 'T1556',
          'sites-enabled/inner-tunnel is (nearly) identical to default: the inner server listens publicly'
          ' and applies outer policy to tunnelled credentials.',
          'Restore the stock inner-tunnel (listen on 127.0.0.1:18120, no proxying, eap inner policy).', 'tree'),
    _rule('ORX-121', 'sites', 'medium', 'inner-tunnel listens on a non-loopback address', 'CWE-1327', 'T1557',
          'The inner-tunnel server accepts packets from the network, bypassing the outer EAP tunnel.',
          'Bind its listen section to 127.0.0.1 port 18120.', 'tree'),
    # ── perms ──────────────────────────────────────────────────
    _rule('ORX-130', 'perms', 'high', 'Secret-bearing file is world-readable', 'CWE-732', 'T1552.001',
          'A file containing RADIUS secrets, bind passwords or user passwords is readable by every local user.',
          'chown root:radiusd and chmod 0640 (directories 0750).', 'all'),
    _rule('ORX-131', 'perms', 'critical', 'TLS private key is world-readable', 'CWE-732', 'T1552.004',
          'Any local user can copy the EAP / RadSec server key and impersonate the server (evil twin).',
          'chmod 0600 / 0640 root:radiusd and rotate the key.', 'all'),
    _rule('ORX-132', 'perms', 'high', 'Configuration file / directory is world-writable', 'CWE-732', 'T1556',
          'Any local user can rewrite the RADIUS policy (e.g. add Auth-Type := Accept).',
          'Remove o+w; keep the tree root-owned.', 'all'),
    _rule('ORX-133', 'perms', 'low', 'certs directory is world-accessible', 'CWE-276', 'T1552.004',
          'The certs directory can be listed / traversed by all users.', 'chmod 0750 the certs directory.', 'tree'),
    # ── hygiene ────────────────────────────────────────────────
    _rule('ORX-190', 'parser', 'low', 'Unbalanced braces / parse problem', 'CWE-1286', '',
          'A section was not closed or closed twice — radiusd will refuse to start or silently ignore parts.',
          'Fix the syntax (radiusd -XC).', 'all'),
    _rule('ORX-191', 'parser', 'info', 'Configuration summary', '', '', 'Parsed configuration overview.', '—'),
    _rule('ORX-192', 'parser', 'info', 'Internal check error', '', '', 'A check raised an exception.', 'Report this to owlsec.org.'),
    _rule('ORX-193', 'parser', 'info', 'File could not be read', '', '', 'I/O error reading a file.', 'Check path and permissions.'),
    _rule('ORX-194', 'parser', 'info', 'No FreeRADIUS configuration found', '', '',
          'The directory does not look like a raddb tree (no radiusd.conf / clients.conf).', 'Point --home at raddb.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
