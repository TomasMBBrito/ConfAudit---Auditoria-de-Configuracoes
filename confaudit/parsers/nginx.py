"""Parser de configurações Nginx (Brito, Semana 2), com a biblioteca crossplane.

Subconjunto suportado (documentar no artigo):
- blocos http -> server -> location;
- diretivas ssl_protocols, ssl_ciphers, ssl_certificate, server_tokens:
  valor efetivo = server; senão herdado de http; senão defaults/nginx.yaml;
- add_header: um add_header num nível anula TODOS os add_header herdados do
  nível superior (comportamento tradicional, sem add_header_inherit);
- leitura do certificado de ssl_certificate (tamanho da chave RSA e hash da assinatura).

NÃO suportado (limitações): include com globs complexos, if, map, variáveis,
add_header_inherit (versões posteriores), validação de cadeia/revogação/hostname.
"""
from __future__ import annotations

from pathlib import Path

import crossplane
import yaml

from ..models import Context, Directive, DECLARED, INHERITED, DEFAULT

DEFAULTS_FILE = Path(__file__).resolve().parent.parent / "defaults" / "nginx.yaml"
# Caminhos relativos de ssl_certificate: o Nginx resolve-os a partir do prefixo
# (/etc/nginx no contentor). Fora do contentor, procuramos junto do ficheiro e
# depois em lab/nginx/ (onde scripts/gen_ca.sh coloca os certificados).
LAB_NGINX = Path(__file__).resolve().parent.parent.parent / "lab" / "nginx"
INHERITABLE = ("ssl_protocols", "ssl_ciphers", "ssl_certificate", "server_tokens")


def load_defaults(path: Path = DEFAULTS_FILE) -> dict[str, str]:
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return {str(k).lower(): str(v) for k, v in (data.get("defaults") or {}).items()}


def _d(block: dict, file: str, ctx: str, origin: str = DECLARED) -> Directive:
    return Directive(service="nginx", key=block["directive"].lower(),
                     value=" ".join(block.get("args", [])), file=file,
                     line=block.get("line"), context=ctx, origin=origin)


def _collect(blocks: list, file: str, ctx: str) -> tuple[dict, dict]:
    """Devolve (diretivas simples, add_header) declaradas diretamente neste nível."""
    directives, headers = {}, {}
    for b in blocks:
        name = b["directive"].lower()
        if "block" in b:
            continue
        if name == "add_header" and b.get("args"):
            headers[b["args"][0].lower()] = _d(b, file, ctx)
        elif name not in directives:
            directives[name] = _d(b, file, ctx)
    return directives, headers


def _cert_info(cert_path: Path) -> dict[str, str]:
    """Lê o certificado; devolve pseudo-diretivas _cert_rsa_bits e _cert_sig_hash."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa

    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    info = {}
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        info["_cert_rsa_bits"] = str(key.key_size)
    if cert.signature_hash_algorithm is not None:
        info["_cert_sig_hash"] = cert.signature_hash_algorithm.name
    return info


def parse(path: str | Path, defaults: dict[str, str] | None = None) -> list[Context]:
    path = Path(path)
    defaults = load_defaults() if defaults is None else defaults
    payload = crossplane.parse(str(path), combine=True)
    if payload["errors"]:
        raise ValueError(f"Erro ao ler {path}: {payload['errors'][0]['error']}")

    contexts: list[Context] = []
    for cfg in payload["config"]:
        file = cfg["file"]
        for top in cfg["parsed"]:
            if top["directive"] != "http":
                continue
            http_dirs, http_hdrs = _collect(top["block"], file, "http")
            for srv in (b for b in top["block"] if b["directive"] == "server"):
                contexts.extend(_server(srv, file, http_dirs, http_hdrs, defaults, path.parent))
    return contexts


def _server(srv, file, http_dirs, http_hdrs, defaults, base_dir) -> list[Context]:
    names = [b for b in srv["block"] if b["directive"] == "server_name"]
    listens = [b for b in srv["block"] if b["directive"] == "listen"]
    label = (" ".join(names[0]["args"]) if names else "_") + \
            (":" + listens[0]["args"][0] if listens else "")
    name = f"server {label} (linha {srv['line']})"

    dirs, hdrs = _collect(srv["block"], file, name)
    ctx = Context(service="nginx", name=name, kind="server",
                  tls=any("ssl" in b["args"] for b in listens))

    # Ordem de resolução: server -> http (herdado) -> defaults
    for key in set(dirs) | set(http_dirs) | set(defaults):
        if key in dirs:
            ctx.directives[key] = dirs[key]
        elif key in http_dirs and key in INHERITABLE:
            h = http_dirs[key]
            ctx.directives[key] = Directive(**{**h.__dict__, "context": name, "origin": INHERITED})
        elif key in defaults:
            ctx.directives[key] = Directive(service="nginx", key=key, value=defaults[key],
                                            file=str(DEFAULTS_FILE), line=None,
                                            context=name, origin=DEFAULT)

    # add_header: se o server tem algum, os de http não se aplicam
    ctx.headers = hdrs if hdrs else {k: Directive(**{**v.__dict__, "origin": INHERITED})
                                     for k, v in http_hdrs.items()}

    # Certificado
    cert = ctx.get("ssl_certificate")
    if cert is not None:
        cert_path = Path(cert.value)
        if not cert_path.is_absolute():
            candidates = [base_dir / cert_path, LAB_NGINX / cert_path]
            cert_path = next((c for c in candidates if c.exists()), candidates[0])
        if not cert_path.exists():
            import sys
            print(f"AVISO: certificado não encontrado ({cert_path}); TLS-003/TLS-004 não avaliadas",
                  file=sys.stderr)
        else:
            for k, v in _cert_info(cert_path).items():
                ctx.directives[k] = Directive(service="nginx", key=k, value=v,
                                              file=str(cert_path), line=cert.line,
                                              context=name, origin=cert.origin)

    result = [ctx]
    for loc in (b for b in srv["block"] if b["directive"] == "location"):
        lname = f"{name} > location {' '.join(loc['args'])} (linha {loc['line']})"
        _, lh = _collect(loc["block"], file, lname)
        lctx = Context(service="nginx", name=lname, kind="location", tls=ctx.tls)
        lctx.headers = lh if lh else {k: Directive(**{**v.__dict__, "origin": INHERITED})
                                      for k, v in ctx.headers.items()}
        lctx.directives["_location_line"] = Directive(service="nginx", key="location",
                                                      value=" ".join(loc["args"]), file=file,
                                                      line=loc["line"], context=lname)
        result.append(lctx)
    return result
