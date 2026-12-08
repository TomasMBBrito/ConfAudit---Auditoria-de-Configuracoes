"""Corre o ConfAudit em todos os casos e grava results/confaudit.csv e o JSON de cada caso.

Formato (unidade de avaliação = caso + regra): case_id,service,rule_id,detected
"""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from confaudit import engine, report  # noqa: E402
from confaudit.cli import scan  # noqa: E402

rules = engine.load_rules()
raw = ROOT / "results" / "raw" / "confaudit"
raw.mkdir(parents=True, exist_ok=True)
rows = []
for service in ("sshd", "nginx"):
    for case in sorted((ROOT / "dataset" / "cases" / service).glob("*.conf")):
        findings = scan(case, service)
        (raw / f"{case.stem}.json").write_text(report.to_json(findings, str(case)), encoding="utf-8")
        fired = {f.rule for f in findings}
        for r in rules:
            if r["service"] == service:
                rows.append({"case_id": case.stem, "service": service,
                             "rule_id": r["id"], "detected": int(r["id"] in fired)})

out = ROOT / "results" / "confaudit.csv"
with out.open("w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["case_id", "service", "rule_id", "detected"])
    w.writeheader()
    w.writerows(rows)
print(f"{len(rows)} observações -> {out}")
