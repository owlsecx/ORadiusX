from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional
import math
import re
import stat

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# Path helpers (--root aware)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|env\(|file\(|@|vault:|<)", s)) or s.lower() in ("", "anonymous")

def entropy_bits(b: bytes) -> float:
    if not b:
        return 0.0
    freq: Dict[int, int] = {}
    for x in b:
        freq[x] = freq.get(x, 0) + 1
    return -sum((c / len(b)) * math.log2(c / len(b)) for c in freq.values()) * len(b)
