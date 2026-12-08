"""Testes das regras Nginx/TLS/HTTP (Brito)."""
import shutil
import subprocess
from pathlib import Path

import pytest

from confaudit import engine
from confaudit.parsers import nginx

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "dataset" / "cases" / "nginx"


@pytest.fixture(scope="session")
def certs(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl não disponível")
    d = tmp_path_factory.mktemp("certs")
    subprocess.run(["bash", str(ROOT / "scripts" / "gen_ca.sh"), str(d)], check=True,
                   capture_output=True)
    return d


def conf(tmp_path, certs, cert="good", extra_server="", extra_http="server_tokens off;",
         protocols="ssl_protocols TLSv1.2 TLSv1.3;",
         ciphers="ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;",
         hsts='add_header Strict-Transport-Security "max-age=31536000" always;', location=""):
    text = f"""events {{}}
http {{
    {extra_http}
    server {{
        listen 443 ssl;
        server_name nginx-test;
        ssl_certificate {certs}/{cert}.crt;
        ssl_certificate_key {certs}/{cert}.key;
        {protocols}
        {ciphers}
        {hsts}
        {extra_server}
        location / {{ {location} }}
    }}
}}
"""
    f = tmp_path / "nginx.conf"
    f.write_text(text)
    return {x.rule for x in engine.evaluate(nginx.parse(f))}


def test_seguro(tmp_path, certs):
    assert conf(tmp_path, certs) == set()


def test_tls001_tokens_exatos(tmp_path, certs):
    assert "TLS-001" in conf(tmp_path, certs, protocols="ssl_protocols TLSv1 TLSv1.2;")
    assert "TLS-001" not in conf(tmp_path, certs, protocols="ssl_protocols TLSv1.2;")


def test_tls001_default_quando_ausente(tmp_path, certs):
    # depende de defaults/nginx.yaml (versão do laboratório)
    assert "TLS-001" not in conf(tmp_path, certs, protocols="")


def test_tls002_exclusoes_nao_disparam(tmp_path, certs):
    assert "TLS-002" not in conf(tmp_path, certs, ciphers="ssl_ciphers HIGH:!3DES:!MD5:!aNULL;")


def test_tls002_suite_fraca(tmp_path, certs):
    assert "TLS-002" in conf(tmp_path, certs, ciphers="ssl_ciphers HIGH:NULL-SHA256;")


def test_tls003_chave_curta(tmp_path, certs):
    assert "TLS-003" in conf(tmp_path, certs, cert="short")


def test_tls004_sha1(tmp_path, certs):
    assert "TLS-004" in conf(tmp_path, certs, cert="sha1")


def test_tls005_sem_hsts(tmp_path, certs):
    assert "TLS-005" in conf(tmp_path, certs, hsts="")


def test_tls005_add_header_no_location_anula_hsts(tmp_path, certs):
    assert "TLS-005" in conf(tmp_path, certs, location='add_header X-Frame-Options "DENY";')


def test_tls006_default_on(tmp_path, certs):
    assert "TLS-006" in conf(tmp_path, certs, extra_http="")


def test_heranca_http_para_server(tmp_path, certs):
    assert "TLS-001" in conf(tmp_path, certs, protocols="",
                             extra_http="server_tokens off; ssl_protocols TLSv1.1 TLSv1.2;")
