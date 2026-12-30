#!/usr/bin/env bash
# Corre ssh-audit e sslyze em todos os casos (Brito, Semana 3).
# Para cada caso: copia a configuração para o contentor, valida, reinicia e audita.
# Casos que o serviço recusa (sshd -t / nginx -t falham) ficam registados como
# "só análise estática" em results/static_only.txt.
set -uo pipefail
cd "$(dirname "$0")/.."
DC="docker compose -f lab/docker-compose.yml"
: > results/static_only.txt

for cfg in dataset/cases/sshd/*.conf; do
  case=$(basename "$cfg" .conf)
  $DC cp "$cfg" sshd:/etc/ssh/sshd_config
  if ! $DC exec -T sshd sshd -t; then echo "$case sshd -t falhou" >> results/static_only.txt; continue; fi
  $DC restart sshd >/dev/null && sleep 2
  $DC exec -T tools ssh-audit -j sshd-test > "results/raw/ssh-audit/$case.json"
  echo "ssh-audit: $case"
done

for cfg in dataset/cases/nginx/*.conf; do
  case=$(basename "$cfg" .conf)
  $DC cp "$cfg" nginx:/etc/nginx/nginx.conf
  if ! $DC exec -T nginx nginx -t; then echo "$case nginx -t falhou" >> results/static_only.txt; continue; fi
  $DC exec -T nginx nginx -s reload && sleep 1
  $DC exec -T tools sslyze --sslv2 --sslv3 --tlsv1 --tlsv1_1 --tlsv1_2 --tlsv1_3 --certinfo --http_headers --json_out=- nginx-test:443 > "results/raw/sslyze/$case.json"
  echo "sslyze: $case"
done
echo "Casos só análise estática:"; cat results/static_only.txt
