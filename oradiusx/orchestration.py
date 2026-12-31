from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .audit_checks import audit_tree_checks, tree_summary
from .colour_design_system import C
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers import Ctx
from .rule_catalogue import finding
from .tree import Tree
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Audit orchestration & scoring
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def audit_doc(t: Tree) -> Dict[str, Any]:
    t0 = time.time()
    if not t.files and not t.read_errors:
        t.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in t.read_errors:
        ff.append(finding("ORX-193", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(t.kind, t.kind)
    if not t.files:
        ff.append(finding("ORX-194", file=t.display, evidence="no radiusd.conf / clients.conf / module files"))
    else:
        ff.extend(audit_tree_checks(t))
        try:
            summary = tree_summary(t)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("ORX-192", file=t.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("ORX-191", file=t.display,
                          evidence=role + ", " + str(len(t.files)) + " file(s) parsed"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": t.display, "path": str(t.path), "kind": t.kind, "role": role, "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, group: bool = True) -> Dict[str, Any]:
    """targets: kind ('tree' | 'clients' | 'eap') → list of directories / files."""
    reports: List[Dict[str, Any]] = []
    for kind in ("tree", "clients", "eap"):
        for p in targets.get(kind, []):
            if kind == "tree" and path_is_file(p):
                p = p.parent
            disp = ctx.display(p) + ("/" if kind == "tree" else "")
            reports.append(audit_doc(Tree(kind, p, ctx, disp).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "ORadiusX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
