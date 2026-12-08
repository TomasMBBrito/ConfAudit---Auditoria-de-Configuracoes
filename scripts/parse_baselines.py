"""Converte os JSON do ssh-audit e do sslyze em results/<ferramenta>.csv (Brito, Semana 3).

Formato de saída igual ao de results/confaudit.csv: case_id,service,rule_id,detected
A correspondência alerta -> regra está em dataset/baseline_mapping.csv.
Só são escritas observações para regras COMPARABLE em dataset/coverage.csv.

ATENÇÃO: a estrutura dos JSON muda entre versões das ferramentas. Confirmar as
chaves usadas abaixo com um ficheiro real de results/raw/ antes de confiar nos números.
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_mapping():
    m = {}
    with (ROOT / "dataset" / "baseline_mapping.csv").open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            m.setdefault(row["tool"], []).append(row)
    return m


def comparable(tool):
    with (ROOT / "dataset" / "coverage.csv").open(encoding="utf-8") as f:
        return {r["rule_id"] for r in csv.DictReader(f)
                if r["tool"] == tool and r["status"] == "COMPARABLE"}


def ssh_audit_detected(data: dict, row: dict) -> bool:
    """row: section (kex|enc|mac), algorithms (separados por ;), levels (fail;warn)."""
    algos = {a.strip().lower() for a in row["algorithms"].split(";") if a.strip()}
    levels = {lv.strip() for lv in row["levels"].split(";")}
    for entry in data.get(row["section"], []):          # TODO: confirmar estrutura
        name = entry.get("algorithm", "").lower()
        notes = entry.get("notes", {})
        flagged = any(notes.get(lv) for lv in levels)
        if flagged and (not algos or name in algos):
            return True
    return False


def sslyze_detected(data: dict, row: dict) -> bool:
    # TODO (Brito): implementar depois de ver um JSON real do sslyze da versão usada.
    # Ex.: protocolos aceites em scan_result -> ssl_3_0/tls_1_0/tls_1_1_cipher_suites,
    # certificado em certificate_info, HSTS em http_headers.
    raise NotImplementedError("Mapear o JSON do sslyze (ver docstring)")


def main():
    mapping = load_mapping()
    for tool, service, fn in (("ssh-audit", "sshd", ssh_audit_detected),
                              ("sslyze", "nginx", sslyze_detected)):
        raw = ROOT / "results" / "raw" / tool
        files = sorted(raw.glob("*.json"))
        if not files:
            print(f"{tool}: sem resultados em {raw}")
            continue
        scope = comparable(tool)
        rows = []
        for fjson in files:
            data = json.loads(fjson.read_text(encoding="utf-8"))
            for row in mapping.get(tool, []):
                if row["rule_id"] in scope:
                    rows.append({"case_id": fjson.stem, "service": service,
                                 "rule_id": row["rule_id"], "detected": int(fn(data, row))})
        out = ROOT / "results" / f"{tool}.csv"
        with out.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["case_id", "service", "rule_id", "detected"])
            w.writeheader()
            w.writerows(rows)
        print(f"{tool}: {len(rows)} observações -> {out}")


if __name__ == "__main__":
    main()
