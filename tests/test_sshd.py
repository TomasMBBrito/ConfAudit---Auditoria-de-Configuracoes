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
    ("MACs hmac-md5-etm@openssh.com,hmac-sha2-256", "SSH-007"),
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


def test_permitrootlogin_ausente_usa_default(tmp_path):
    # Default real do OpenSSH 9.2 (sshd -T): without-password -> SSH-002 dispara
    # mesmo sem a diretiva no ficheiro (ver paper/decisoes.md).
    text = "\n".join(l for l in SAFE.splitlines() if not l.startswith("PermitRootLogin"))
    findings = engine.evaluate(sshd.parse(_w(tmp_path, text)))
    f = [x for x in findings if x.rule == "SSH-002"]
    assert f and f[0].origin == "por_omissao"


def test_match_tem_contexto_proprio(tmp_path):
    findings = engine.evaluate(sshd.parse(_w(tmp_path, SAFE + "\nMatch User admin\n    PermitRootLogin yes\n")))
    ctx = {f.context for f in findings if f.rule == "SSH-002"}
    assert ctx == {"match User admin"}


def test_sintaxe_com_igual(tmp_path):
    assert "SSH-002" in fired("PermitRootLogin=yes\n" + SAFE, tmp_path)


# --- Casos do dataset (Semana 2) -------------------------------------------------

import csv  # noqa: E402

GROUND_TRUTH = CASES.parent.parent / "ground_truth.csv"


def _esperado():
    """{caso: conjunto de regras com expected = 1} para os casos SSH da ground truth."""
    exp = {}
    with GROUND_TRUTH.open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["service"] == "sshd":
                exp.setdefault(r["case_id"], set())
                if r["expected"] == "1":
                    exp[r["case_id"]].add(r["rule_id"])
    return exp


def _scan_caso(nome):
    return engine.evaluate(sshd.parse(CASES / f"{nome}.conf"))


@pytest.mark.parametrize("caso", sorted(p.stem for p in CASES.glob("*.conf")))
def test_caso_bate_com_ground_truth(caso):
    # cada caso SSH tem de estar na ground truth e disparar exatamente as regras esperadas
    exp = _esperado()
    assert caso in exp, f"{caso} não está na ground_truth.csv"
    assert {f.rule for f in _scan_caso(caso)} == exp[caso]


def test_caso_hard_primeiro_vence():
    # PermitRootLogin no (linha 3) e yes no fim: vale o primeiro -> nada dispara
    assert _scan_caso("ssh_hard_primeiro_vence") == []


def test_caso_hard_maxauthtries_ausente():
    # sem MaxAuthTries: SSH-005 dispara pelo default (6), sem linha e com origem por_omissao
    (f,) = _scan_caso("ssh_hard_maxauthtries_ausente")
    assert (f.rule, f.value, f.origin, f.line) == ("SSH-005", "6", "por_omissao", None)


def test_caso_hard_match_root():
    # o global é seguro; o PermitRootLogin yes só existe no contexto Match
    (f,) = _scan_caso("ssh_hard_match_root")
    assert (f.rule, f.context, f.line) == ("SSH-002", "match User admin", 12)


def test_caso_composto():
    # três erros independentes, cada um na sua linha
    got = {(f.rule, f.line) for f in _scan_caso("ssh_composto")}
    assert got == {("SSH-002", 3), ("SSH-006", 9), ("SSH-008", 7)}


def _w(tmp_path, text):
    f = tmp_path / "sshd_config"
    f.write_text(text)
    return f
