"""Métricas por ferramenta e serviço (Filipa, Semana 3).

Unidade de avaliação: par caso + regra (plano, secção 4.4).
- ConfAudit: avaliado em todas as regras da ground truth.
- ssh-audit / sslyze: só nas regras COMPARABLE de dataset/coverage.csv;
  as regras OUT_OF_SCOPE não contam como FN e aparecem na tabela de cobertura.
Saída: results/metrics.csv, results/coverage_table.csv e resumo no ecrã.
"""
import csv
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ("confaudit", "ssh-audit", "sslyze")


def read(path):
    with path.open(encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main():
    truth = {(r["case_id"], r["rule_id"]): (r["service"], int(r["expected"]))
             for r in read(ROOT / "dataset" / "ground_truth.csv")}
    coverage = read(ROOT / "dataset" / "coverage.csv")
    scope = defaultdict(set)
    for r in coverage:
        if r["status"] == "COMPARABLE":
            scope[r["tool"]].add(r["rule_id"])

    out_rows = []
    for tool in TOOLS:
        path = ROOT / "results" / f"{tool}.csv"
        if not path.exists():
            print(f"[{tool}] sem {path.name} — ignorado")
            continue
        detected = {(r["case_id"], r["rule_id"]): int(r["detected"]) for r in read(path)}
        counts = defaultdict(lambda: {"VP": 0, "FP": 0, "FN": 0, "VN": 0, "sem_resultado": 0})
        for (case, rule), (service, exp) in truth.items():
            if tool != "confaudit" and rule not in scope[tool]:
                continue  # OUT_OF_SCOPE: fora das métricas
            c = counts[service]
            if (case, rule) not in detected:
                c["sem_resultado"] += 1  # p.ex. caso "só análise estática"
                continue
            got = detected[(case, rule)]
            c["VP" if exp and got else "FN" if exp else "FP" if got else "VN"] += 1

        for service, c in sorted(counts.items()):
            p = c["VP"] / (c["VP"] + c["FP"]) if c["VP"] + c["FP"] else float("nan")
            rc = c["VP"] / (c["VP"] + c["FN"]) if c["VP"] + c["FN"] else float("nan")
            f1 = 2 * p * rc / (p + rc) if p == p and rc == rc and p + rc else float("nan")
            out_rows.append({"tool": tool, "service": service, **c,
                             "precision": round(p, 3), "recall": round(rc, 3), "f1": round(f1, 3)})

    with (ROOT / "results" / "metrics.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["tool", "service", "VP", "FP", "FN", "VN",
                                          "sem_resultado", "precision", "recall", "f1"])
        w.writeheader()
        w.writerows(out_rows)
    with (ROOT / "results" / "coverage_table.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["tool", "rule_id", "status"])
        w.writeheader()
        w.writerows(coverage)

    print(f"{'ferramenta':<10} {'serviço':<6} VP FP FN VN  P      R      F1")
    for r in out_rows:
        print(f"{r['tool']:<10} {r['service']:<6} {r['VP']:>2} {r['FP']:>2} {r['FN']:>2} {r['VN']:>2}"
              f"  {r['precision']:<6} {r['recall']:<6} {r['f1']}")


if __name__ == "__main__":
    main()
