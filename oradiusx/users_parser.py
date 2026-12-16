from __future__ import annotations

from typing import Any, Dict, List, Optional
import re

# ═══════════════════════════════════════════════════════════════
# users file parser
# ═══════════════════════════════════════════════════════════════


def parse_users(text: str) -> List[Dict[str, Any]]:
    """Entries: name, line, check (list of (attr, op, val)), reply list."""
    entries: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    item_re = re.compile(r"([A-Za-z0-9][A-Za-z0-9\-:.]*)\s*(:=|==|\+=|!=|>=|<=|=~|!~|=\*|!\*|=|<|>)\s*"
                         r"(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^,\s]+)")
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        s = line.split("#", 1)[0].rstrip() if '"' not in line.split("#", 1)[0] else line
        if not s.strip():
            continue
        if s[0] not in " \t":
            parts = s.split(None, 1)
            if parts[0].startswith("$INCLUDE"):
                continue
            cur = {"name": parts[0].strip('"'), "line": n, "check": [], "reply": []}
            entries.append(cur)
            rest = parts[1] if len(parts) > 1 else ""
            for m in item_re.finditer(rest):
                cur["check"].append((m.group(1), m.group(2), m.group(3).strip("\"'"), n))
        elif cur is not None:
            for m in item_re.finditer(s):
                cur["reply"].append((m.group(1), m.group(2), m.group(3).strip("\"'"), n))
    return entries
