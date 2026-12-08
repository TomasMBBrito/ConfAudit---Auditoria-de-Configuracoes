#!/usr/bin/env bash
# CA privada e certificados de TESTE (Brito, Semana 2) — como na aula 2.
#   good.crt    RSA 2048, assinatura SHA-256
#   short.crt   RSA 1024, assinatura SHA-256   -> TLS-003
#   sha1.crt    RSA 2048, assinatura SHA-1     -> TLS-004
# Chaves e certificados servem APENAS para o laboratório.
set -euo pipefail
OUT="${1:-$(dirname "$0")/../lab/nginx/certs}"
mkdir -p "$OUT" && OUT="$(cd "$OUT" && pwd)" && cd "$OUT"

openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
  -keyout ca.key -out ca.crt -subj "/CN=ConfAudit Lab CA" 2>/dev/null

issue() {  # nome bits hash
  openssl req -newkey "rsa:$2" -nodes -keyout "$1.key" -out "$1.csr" \
    -subj "/CN=nginx-test" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days 365 "-$3" -out "$1.crt" 2>/dev/null
  rm -f "$1.csr"
}
issue good  2048 sha256
issue short 1024 sha256   # pode exigir @SECLEVEL=0 no Nginx com OpenSSL 3
issue sha1  2048 sha1     # idem
echo "Certificados em $OUT:"; ls "$OUT"
