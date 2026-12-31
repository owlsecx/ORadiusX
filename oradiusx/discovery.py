from __future__ import annotations

from .presence import path_is_dir
from pathlib import Path
from typing import Dict, List, Optional, Set
import os

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# Discovery
# ═══════════════════════════════════════════════════════════════


_PRUNE = {"proc", "sys", "dev", "run", "tmp", "lost+found", "node_modules", ".git", "snap", "modules",
          "__pycache__", "cache", "docker", "containerd", "overlay2"}
_LOCAL_BASES = ("etc", "usr/local/etc", "opt", "srv", "usr/local")

def discover(root: Path, limit: Optional[int] = None) -> Dict[str, List[Path]]:
    out: Dict[str, List[Path]] = {"tree": [], "clients": [], "eap": []}
    max_depth = int(CONFIG.get("max_depth", 7))
    limit = limit or 64
    bases = [root / b for b in _LOCAL_BASES] if str(root) == "/" else [root]
    seen: Set[str] = set()
    for base in bases:
        if not path_is_dir(base):
            continue
        base_depth = len(base.parts)
        for dp, dn, fn in os.walk(base, followlinks=False):
            depth = len(Path(dp).parts) - base_depth
            dn[:] = [d for d in dn if d not in _PRUNE and depth < max_depth]
            if "radiusd.conf" in fn or ("clients.conf" in fn and ("mods-enabled" in dn or "sites-enabled" in dn)):
                rp = str(Path(dp).resolve())
                if rp not in seen:
                    seen.add(rp)
                    out["tree"].append(Path(dp))
                dn[:] = [d for d in dn if d not in ("mods-available", "sites-available", "certs", "mods-config")]
            if len(out["tree"]) >= limit:
                return out
    return out
