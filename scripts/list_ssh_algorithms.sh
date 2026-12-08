#!/usr/bin/env bash
# Algoritmos suportados pelo OpenSSH do laboratório (fechar listas de SSH-001/006/007).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results
for q in kex cipher mac; do
  docker compose -f lab/docker-compose.yml run --rm --no-deps sshd ssh -Q "$q" \
    > "results/ssh_supported_${q}.txt"
  echo "== $q ($(wc -l < results/ssh_supported_${q}.txt) algoritmos) -> results/ssh_supported_${q}.txt"
done
