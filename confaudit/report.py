"""Saídas do ConfAudit: texto agrupado por gravidade e JSON."""
from __future__ import annotations

import json

from .models import Finding

ORDER = ["high", "medium", "low", "info"]


def to_json(findings: list[Finding], target: str) -> str:
    return json.dumps({"target": target, "count": len(findings),
                       "findings": [f.to_dict() for f in findings]},
                      indent=2, ensure_ascii=False)


def to_text(findings: list[Finding], target: str) -> str:
    out = [f"ConfAudit — {target}", f"{len(findings)} problema(s) encontrado(s)", ""]
    for sev in ORDER:
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        out.append(f"== {sev.upper()} ({len(group)}) ==")
        for f in group:
            where = f"linha {f.line}" if f.line else f"({f.origin})"
            out.append(f"[{f.rule}] {f.directive} = {f.value}  — {where}, {f.context}")
            out.append(f"    Porquê:     {f.rationale}")
            out.append(f"    Correção:   {f.fix}")
            out.append(f"    Referência: {f.reference}")
        out.append("")
    return "\n".join(out)
