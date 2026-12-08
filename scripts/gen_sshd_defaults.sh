#!/usr/bin/env bash
# Gera confaudit/defaults/sshd.yaml a partir do próprio sshd do laboratório (Brito, Semana 1).
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(docker compose -f lab/docker-compose.yml run --rm --no-deps sshd sh -c 'ssh -V 2>&1')
{
  echo "# Gerado por scripts/gen_sshd_defaults.sh com: sshd -T -f /tmp/vazio"
  echo "version: \"$VER\""
  echo "defaults:"
  docker compose -f lab/docker-compose.yml run --rm --no-deps sshd \
    sh -c 'touch /tmp/vazio && sshd -T -f /tmp/vazio' \
  | awk '{k=$1; $1=""; sub(/^ /,""); gsub(/"/,"\\\""); printf "  %s: \"%s\"\n", k, $0}'
} > confaudit/defaults/sshd.yaml
echo "OK: confaudit/defaults/sshd.yaml ($VER)"
