"""Modelo comum de dados do ConfAudit (Semana 1, passo 1)."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional

# Origem do valor efetivo de uma diretiva
DECLARED = "declarado"
INHERITED = "herdado"
DEFAULT = "por_omissao"


@dataclass
class Directive:
    service: str            # "sshd" ou "nginx"
    key: str                # nome da diretiva, em minúsculas
    value: str              # valor tal como escrito (sem a chave)
    file: str
    line: Optional[int]     # None quando vem dos defaults
    context: str            # "global", "match user x", "server example:443", ...
    origin: str = DECLARED  # declarado | herdado | por_omissao


@dataclass
class Context:
    """Um contexto onde as regras são avaliadas (global, bloco Match, server, location)."""
    service: str
    name: str
    kind: str                                   # global | match | server | location
    directives: dict[str, Directive] = field(default_factory=dict)
    # Para o Nginx: cabeçalhos efetivos (add_header) neste contexto
    headers: dict[str, Directive] = field(default_factory=dict)
    tls: bool = False                           # server com "listen ... ssl"

    def get(self, key: str) -> Optional[Directive]:
        return self.directives.get(key)


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    file: str
    line: Optional[int]
    context: str
    directive: str
    value: str
    origin: str
    security_objectives: list[str]
    rationale: str
    fix: str
    reference: str

    def to_dict(self) -> dict:
        return asdict(self)
