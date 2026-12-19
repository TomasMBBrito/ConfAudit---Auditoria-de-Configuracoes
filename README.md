# ConfAudit

Auditor estático de configurações de segurança de **OpenSSH** (`sshd_config`) e **Nginx** (TLS e HTTP).
Projeto de SRC · MCIF 2026/2027 · Tema 22 — Tomás Brito e Filipa Capucho.

O ConfAudit lê o ficheiro de configuração, calcula o valor efetivo de cada diretiva
(declarado, herdado ou por omissão), aplica 14 regras em YAML e indica a diretiva, a linha,
a gravidade, a justificação, a correção e a referência. Os resultados são comparados com
`ssh-audit` e `sslyze`, que auditam o serviço pela rede.

> As chaves, palavras-passe e certificados deste repositório são **apenas de teste**.

## Estrutura

```
confaudit/            código (modelo de dados, motor, parsers, relatório, CLI)
  parsers/sshd.py     parser sshd_config (primeiro valor vence, Match, defaults)
  parsers/nginx.py    parser Nginx (crossplane; herança http->server; add_header; certificados)
  defaults/           valores por omissão por versão (sshd.yaml, nginx.yaml)
rules/                regras YAML (sshd.yaml: SSH-001..008; tls.yaml: TLS-001..006)
lab/                  laboratório Docker isolado (sshd, nginx, ferramentas)
dataset/
  cases/sshd|nginx/   casos de teste escritos à mão
  ground_truth.csv    resposta esperada por par caso + regra
  coverage.csv        regras comparáveis / OUT_OF_SCOPE por ferramenta
  baseline_mapping.csv  correspondência alerta da ferramenta -> regra
scripts/              geração da CA, defaults, baselines e métricas
results/              resultados (raw/ = saídas brutas das ferramentas)
tests/                testes pytest
paper/                artigo (template SRC)
```

## Pré-requisitos

- Python 3.11+ e OpenSSL no PATH (usado para expandir `ssl_ciphers`)
- Bash (no Windows: Git Bash). Se o `openssl` não estiver no PATH, os testes do Nginx
  são ignorados; no PowerShell: `$env:Path += ";C:\Program Files\Git\usr\bin;C:\Program Files\Git\bin"`
- Docker com Docker Compose (só para o laboratório e as ferramentas de comparação)

## Instalação

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
bash scripts/gen_ca.sh          # CA privada + certificados good/short/sha1 em lab/nginx/certs
python -m pytest -q
```

## Auditar um ficheiro

```bash
python -m confaudit scan dataset/cases/sshd/ssh_01_root_login.conf
python -m confaudit scan dataset/cases/nginx/tls_hard_add_header.conf --format json
```

O serviço é detetado automaticamente; pode forçar-se com `--service sshd|nginx`.
O código de saída é 1 quando há problemas encontrados.

## Laboratório

```bash
docker compose -f lab/docker-compose.yml up -d --build
bash scripts/list_ssh_algorithms.sh     # algoritmos suportados (fechar listas SSH-001/006/007)
bash scripts/gen_sshd_defaults.sh       # gera confaudit/defaults/sshd.yaml com sshd -T
```

A rede `confaudit-lab` é interna (sem acesso ao exterior).

## Reproduzir a tabela principal

```bash
python scripts/run_confaudit.py         # results/confaudit.csv
bash scripts/run_baselines.sh           # results/raw/ssh-audit|sslyze/*.json
python scripts/parse_baselines.py       # results/ssh-audit.csv, results/sslyze.csv
python scripts/compute_metrics.py       # results/metrics.csv + coverage_table.csv
```

Unidade de avaliação: par **caso + regra** (VP, FP, FN, VN). As regras `OUT_OF_SCOPE` de cada
ferramenta não entram nas métricas dessa ferramenta e aparecem só na tabela de cobertura.

## Versões utilizadas

| Componente | Versão |
|---|---|
| Imagem sshd | `debian:12-slim`, OpenSSH 9.2p1 (Debian-2+deb12u10) |
| Imagem Nginx | `nginx:1.26.3-bookworm`, Nginx 1.26.3, OpenSSL 3.0.11 (compilado) / 3.0.15 (em execução) |
| ssh-audit | 3.3.0 |
| sslyze | 6.1.0 |
| Python / OpenSSL local | 3.14.7 / 3.5.9 |

## Estado

Semana 1 (concluída):

- [x] Laboratório Docker com versões fixas (tabela acima)
- [x] Defaults reais em `confaudit/defaults/sshd.yaml` (`gen_sshd_defaults.sh`, `sshd -T`)
- [x] `confaudit/defaults/nginx.yaml` confirmado para o nginx 1.26.3 (documentação oficial)
- [x] Listas de algoritmos fechadas com `ssh -Q` (`results/ssh_supported_*.txt`)
- [x] Referências das regras SSH confirmadas (RFC 9142, CIS Debian Linux 12 v2.0.0, NIST)
- [x] Estrutura do JSON do ssh-audit confirmada em `ssh_audit_detected`
- [x] Primeiro resultado com 5 casos SSH (`results/primeiro_resultado.md`)
- [x] Decisões registadas em `paper/decisoes.md`

Semana 2:

- [x] 13 casos SSH (`dataset/cases/sshd/`) e as respetivas linhas na `ground_truth.csv`
- [x] Testes dos casos SSH (`tests/test_sshd.py`) e relatório em texto revisto
- [ ] 11–12 casos Nginx/TLS, validados com `nginx -t`, e as linhas TLS na `ground_truth.csv`
- [ ] Referências das regras TLS (TLS-006) e expansão de `ssl_ciphers` vs. OpenSSL do contentor

Por fazer (Semana 3 em diante):

- [ ] Implementar `sslyze_detected` em `scripts/parse_baselines.py` (ver um JSON real)
- [ ] Confirmar se o sslyze reporta HSTS (TLS-005 em `coverage.csv`: `A_CONFIRMAR`)
- [ ] Validação do parser com `sshd -T` (`results/validacao_sshd_T.csv`)
- [ ] Métricas finais, análise de FP/FN e artigo

## Limitações conhecidas

- Análise estática: não substitui testes ao serviço em execução.
- sshd: não suporta `Include` nem os prefixos `+`, `-`, `^` nas listas de algoritmos;
  as condições dos blocos `Match` não são avaliadas (usar `sshd -T -C` para validar).
- Nginx: só o subconjunto implementado (http → server → location, `add_header` sem
  `add_header_inherit`); sem `if`, `map` ou variáveis.
- Certificados: apenas tamanho da chave RSA e hash da assinatura (sem cadeia, revogação ou hostname).
- Defaults e expansão de `ssl_ciphers` dependem das versões de OpenSSH, Nginx e OpenSSL.
