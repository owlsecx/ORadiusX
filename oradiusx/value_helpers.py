from __future__ import annotations

from typing import Any, List, Optional, Tuple
import ipaddress
import re

from .config import CONFIG
from .knowledge_base import _DEFAULT_SECRETS, _WEAK_CIPHER_TOKENS_RE
from .path_helpers import entropy_bits

# ═══════════════════════════════════════════════════════════════
# Value helpers
# ═══════════════════════════════════════════════════════════════


def tb(v: Any) -> Optional[bool]:
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in ("yes", "true", "on", "1", "enabled"):
        return True
    if s in ("no", "false", "off", "0", "disabled"):
        return False
    return None

def is_reference(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.match(r"^(\$ENV\{|\$\{|%\{|<)", s)) or s == ""

def is_wildcard(addr: Optional[str]) -> bool:
    a = (addr or "").strip().lower()
    return a in ("*", "0.0.0.0", "::", "0.0.0.0/0", "::/0", "[::]", "any")

def is_loopback(addr: Optional[str]) -> bool:
    a = (addr or "").strip().lower()
    if a in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(a.split("/")[0]).is_loopback
    except ValueError:
        return False

def client_prefix(ip: str, netmask: Optional[str]) -> Optional[int]:
    """Prefix length of a client definition; None for hostnames."""
    s = (ip or "").strip()
    if is_wildcard(s):
        return 0
    try:
        if netmask and "/" not in s:
            s = s + "/" + str(netmask).strip()
        net = ipaddress.ip_network(s, strict=False)
        return net.prefixlen if net.version == 4 else max(0, net.prefixlen - 96)
    except ValueError:
        return None

def is_private_host(h: str) -> bool:
    h = re.sub(r"^[a-z]+://", "", (h or "").strip().lower()).split("/")[0].split(":")[0]
    if h in ("localhost", ""):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback
    except ValueError:
        return h.endswith(".sock") or h.startswith("/")

def secret_issue(secret: str, names: List[str]) -> Tuple[Optional[str], str]:
    """Classify a shared secret. Returns (rule, why)."""
    s = secret or ""
    low = s.lower()
    if low == "testing123":
        return "ORX-001", "stock FreeRADIUS secret"
    if low in _DEFAULT_SECRETS or re.fullmatch(r"(.)\1{3,}", s) or low in ("1234567890", "qwerty"):
        return "ORX-003", "dictionary / vendor-default secret"
    for nm in names:
        nm_l = (nm or "").strip().lower()
        if nm_l and (low == nm_l or low == nm_l.replace(".", "") or low == nm_l + "123"):
            return "ORX-003", "secret equals client name / address"
    minlen = int(CONFIG.get("min_secret_length", 16))
    if len(s) < minlen:
        return "ORX-002", str(len(s)) + " chars (< " + str(minlen) + ")"
    if entropy_bits(s.encode()) < 40:
        return "ORX-002", "low entropy (" + str(int(entropy_bits(s.encode()))) + " bits)"
    return None, "length " + str(len(s))

def weak_cipher_tokens(cl: str) -> List[str]:
    out = []
    for tok in re.split(r"[:,\s]+", cl or ""):
        if not tok or tok[0] in "!-":
            continue
        t = tok.lstrip("+@")
        if _WEAK_CIPHER_TOKENS_RE.match(t):
            out.append(t)
    return out

def tls_ver_legacy(v: Optional[str]) -> bool:
    s = (v or "").strip().strip('"').lower().replace("tlsv", "").replace("tls", "")
    return s in ("1.0", "1", "1.1", "1_0", "1_1", "ssl3", "sslv3")

def tls_ver_ok(v: Optional[str]) -> bool:
    s = (v or "").strip().strip('"').lower().replace("tlsv", "").replace("tls", "")
    return s in ("1.2", "1.3", "1_2", "1_3")

def octal_mode(v: Optional[str]) -> Optional[int]:
    try:
        return int(str(v).strip(), 8)
    except (TypeError, ValueError):
        return None

def strip_comments(text: str) -> str:
    out = []
    for ln in text.splitlines():
        s = ln.split("#", 1)[0].strip()
        if s:
            out.append(re.sub(r"\s+", " ", s))
    return "\n".join(out)
