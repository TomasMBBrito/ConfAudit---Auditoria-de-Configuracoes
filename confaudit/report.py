"""Saídas do ConfAudit: texto agrupado por gravidade e JSON."""
from __future__ import annotations

import json

from .models import Finding

ORDER = ["high", "medium", "low", "info"]


def to_json(findings: list[Finding], target: str) -> str:
    return json.dumps({"target": target, "count": len(findings),
                       "findings": [f.to_dict() for f in findings]},
                      indent=2, ensure_ascii=False)


ORIGEM = {"declarado": "declarado", "herdado": "herdado do nível superior",
          "por_omissao": "não declarado; valor por omissão", "ausente": "não declarado"}


def _where(f: Finding) -> str:
    """Onde está o problema: linha (se houver), origem do valor e contexto."""
    parts = []
    if f.line and f.origin != "por_omissao":
        parts.append(f"linha {f.line}")
    if f.origin != "declarado":
        parts.append(ORIGEM.get(f.origin, f.origin))
    parts.append(f"contexto {f.context}")
    return " · ".join(parts)


def to_text(findings: list[Finding], target: str) -> str:
    por_sev = {s: [f for f in findings if f.severity == s] for s in ORDER}
    resumo = ", ".join(f"{len(g)} {s}" for s, g in por_sev.items() if g)
    out = [f"ConfAudit — {target}",
           f"{len(findings)} problema(s) encontrado(s)" + (f": {resumo}" if resumo else ""), ""]
    for sev in ORDER:
        group = sorted(por_sev[sev], key=lambda f: (f.line or 0, f.rule))
        if not group:
            continue
        out.append(f"== {sev.upper()} ({len(group)}) ==")
        for f in group:
            out.append(f"[{f.rule}] {f.directive} = {f.value}")
            out.append(f"    Onde:       {_where(f)}")
            out.append(f"    Porquê:     {f.rationale}")
            out.append(f"    Correção:   {f.fix}")
            out.append(f"    Referência: {f.reference}")
        out.append("")
    return "\n".join(out)
