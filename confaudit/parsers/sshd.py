"""Parser de sshd_config (Filipa, Semana 1).

Subconjunto suportado (documentar no artigo):
- comentários (#) e linhas vazias são ignorados;
- chaves normalizadas para minúsculas;
- o PRIMEIRO valor encontrado vence (comportamento do sshd);
- diretivas dentro de "Match" ficam num contexto próprio e não contam como globais;
- diretiva global ausente -> valor por omissão de defaults/sshd.yaml.

NÃO suportado (limitações):
- Include;
- valores com os prefixos +, - e ^ (alterações à lista por omissão) -> são
  marcados com origem "declarado" mas não expandidos (TODO, se houver tempo);
- avaliação real das condições do Match (para isso usar `sshd -T -C`).
"""
from __future__ import annotations

from pathlib import Path

import yaml

from ..models import Context, Directive, DECLARED, DEFAULT

DEFAULTS_FILE = Path(__file__).resolve().parent.parent / "defaults" / "sshd.yaml"


def load_defaults(path: Path = DEFAULTS_FILE) -> dict[str, str]:
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {str(k).lower(): str(v) for k, v in (data.get("defaults") or {}).items()}


def _split(line: str) -> tuple[str, str]:
    # sshd aceita "Chave valor" ou "Chave=valor"
    line = line.strip()
    if "=" in line.split(None, 1)[0]:
        key, _, value = line.partition("=")
    else:
        parts = line.split(None, 1)
        key, value = parts[0], (parts[1] if len(parts) > 1 else "")
    return key.strip().lower(), value.strip().strip('"')


def parse(path: str | Path, defaults: dict[str, str] | None = None) -> list[Context]:
    path = Path(path)
    defaults = load_defaults() if defaults is None else defaults

    glob = Context(service="sshd", name="global", kind="global")
    contexts = [glob]
    current = glob

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, value = _split(line)
        if key == "match":
            current = Context(service="sshd", name=f"match {value}", kind="match")
            contexts.append(current)
            continue
        if key in current.directives:
            continue  # o primeiro valor vence
        current.directives[key] = Directive(
            service="sshd", key=key, value=value, file=str(path),
            line=lineno, context=current.name, origin=DECLARED,
        )

    # Defaults só no contexto global
    for key, value in defaults.items():
        if key not in glob.directives:
            glob.directives[key] = Directive(
                service="sshd", key=key, value=value, file=str(DEFAULTS_FILE),
                line=None, context="global", origin=DEFAULT,
            )
    return contexts
