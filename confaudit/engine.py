"""Motor de regras (trabalho partilhado, Semana 1).

Cada regra YAML tem um campo `check` com um operador:

  eq / ne            valor igual / diferente (sem distinguir maiúsculas)
  in / not_in        valor (um só) dentro / fora de uma lista
  gt / lt            comparação numérica
  any_in             algum elemento da lista do valor está na lista proibida
                     (sshd: separado por vírgulas; nginx: por espaços)
  any_match          algum elemento corresponde a um padrão regex
  ciphers_match      expande ssl_ciphers com `openssl ciphers -v` e procura padrões
  missing_header     o cabeçalho não está nos add_header efetivos do contexto

Campos opcionais: `contexts` (lista de kinds onde a regra se aplica, por omissão
["global", "match", "server"]) e `tls_only` (só servers com listen ... ssl).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import yaml

from .models import Context, Finding

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def load_rules(rules_dir: Path = RULES_DIR) -> list[dict]:
    rules = []
    for f in sorted(rules_dir.glob("*.yaml")):
        rules.extend(yaml.safe_load(f.read_text(encoding="utf-8")) or [])
    return rules


def _items(value: str, service: str) -> list[str]:
    sep = "," if service == "sshd" else None
    return [v.strip().lower() for v in value.split(sep) if v.strip()]


def expand_ciphers(spec: str) -> list[str] | None:
    """Lista efetiva de suites (TLS <= 1.2) segundo o OpenSSL local; None se indisponível."""
    if not shutil.which("openssl"):
        return None
    try:
        out = subprocess.run(["openssl", "ciphers", "-v", spec], capture_output=True,
                             text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0:
        return []
    return [line.split()[0] for line in out.stdout.splitlines()
            if line.strip() and "TLSv1.3" not in line]


def _check(check: dict, ctx: Context, key: str, service: str) -> tuple[bool, str | None]:
    """Devolve (dispara?, valor relevante)."""
    op = check["op"]
    if op == "missing_header":
        name = check["value"].lower()
        return (name not in ctx.headers), f"(sem {check['value']})"

    d = ctx.get(key)
    if d is None:
        return False, None
    val = d.value.strip().lower()

    if op == "eq":
        return val == str(check["value"]).lower(), d.value
    if op == "ne":
        return val != str(check["value"]).lower(), d.value
    if op == "in":
        return val in [str(v).lower() for v in check["value"]], d.value
    if op == "not_in":
        return val not in [str(v).lower() for v in check["value"]], d.value
    if op in ("gt", "lt"):
        try:
            num = float(val)
        except ValueError:
            return False, d.value
        return (num > check["value"]) if op == "gt" else (num < check["value"]), d.value
    if op == "any_in":
        bad = [i for i in _items(val, service) if i in [str(v).lower() for v in check["value"]]]
        return bool(bad), ", ".join(bad) if bad else d.value
    if op == "any_match":
        pats = [re.compile(p, re.I) for p in check["value"]]
        bad = [i for i in _items(val, service) if any(p.search(i) for p in pats)]
        return bool(bad), ", ".join(bad) if bad else d.value
    if op == "ciphers_match":
        suites = expand_ciphers(d.value)
        if suites is None:
            raise RuntimeError("openssl não encontrado: não é possível expandir ssl_ciphers")
        pats = [re.compile(p, re.I) for p in check["value"]]
        bad = [s for s in suites if any(p.search(s) for p in pats)]
        return bool(bad), ", ".join(bad[:5]) + (" ..." if len(bad) > 5 else "")
    raise ValueError(f"Operador desconhecido: {op}")


def evaluate(contexts: list[Context], rules: list[dict] | None = None) -> list[Finding]:
    rules = load_rules() if rules is None else rules
    findings: list[Finding] = []
    for ctx in contexts:
        for r in rules:
            if r["service"] != ctx.service:
                continue
            if ctx.kind not in r.get("contexts", ["global", "match", "server"]):
                continue
            if r.get("tls_only") and not ctx.tls:
                continue
            key = r.get("directive", "")
            fired, value = _check(r["check"], ctx, key, ctx.service)
            if not fired:
                continue
            d = ctx.get(key) or ctx.get("_location_line")
            findings.append(Finding(
                rule=r["id"], severity=r["severity"], category=r["category"],
                file=d.file if d else "", line=d.line if d else None,
                context=ctx.name, directive=key, value=value or "",
                origin=d.origin if d and key in ctx.directives else "ausente",
                security_objectives=r["objectives"], rationale=r["rationale"].strip(),
                fix=r["fix"], reference=r["reference"],
            ))
    return findings
