"""Testes das regras SSH (Filipa). Um teste por regra e um por caso difícil."""
from pathlib import Path

import pytest

from confaudit import engine
from confaudit.parsers import sshd

CASES = Path(__file__).resolve().parent.parent / "dataset" / "cases" / "sshd"
SAFE = (CASES / "ssh_00_seguro.conf").read_text()


def fired(text, tmp_path):
    f = tmp_path / "sshd_config"
    f.write_text(text)
    return {x.rule for x in engine.evaluate(sshd.parse(f))}


def test_caso_seguro_nao_dispara(tmp_path):
    assert fired(SAFE, tmp_path) == set()


@pytest.mark.parametrize("line,rule", [
    ("KexAlgorithms diffie-hellman-group1-sha1", "SSH-001"),
    ("PermitRootLogin yes", "SSH-002"),
    ("PasswordAuthentication yes", "SSH-003"),
    ("PermitEmptyPasswords yes", "SSH-004"),
    ("MaxAuthTries 6", "SSH-005"),
    ("Ciphers aes128-cbc,aes256-ctr", "SSH-006"),
    ("MACs hmac-md5,hmac-sha2-256", "SSH-007"),
    ("X11Forwarding yes", "SSH-008"),
])
def test_uma_regra(tmp_path, line, rule):
    # a linha fraca vem primeiro -> é a que vale
    assert fired(line + "\n" + SAFE, tmp_path) == {rule}


def test_primeiro_valor_vence(tmp_path):
    assert "SSH-002" not in fired(SAFE + "\nPermitRootLogin yes\n", tmp_path)


def test_maxauthtries_ausente_usa_default(tmp_path):
    text = "\n".join(l for l in SAFE.splitlines() if not l.startswith("MaxAuthTries"))
    assert "SSH-005" in fired(text, tmp_path)


def test_match_tem_contexto_proprio(tmp_path):
    findings = engine.evaluate(sshd.parse(_w(tmp_path, SAFE + "\nMatch User admin\n    PermitRootLogin yes\n")))
    ctx = {f.context for f in findings if f.rule == "SSH-002"}
    assert ctx == {"match User admin"}


def test_sintaxe_com_igual(tmp_path):
    assert "SSH-002" in fired("PermitRootLogin=yes\n" + SAFE, tmp_path)


def _w(tmp_path, text):
    f = tmp_path / "sshd_config"
    f.write_text(text)
    return f
