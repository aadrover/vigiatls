#!/usr/bin/env bash
# Uso: ./pruebas/ejecutar.sh
# Necesita PHP 8.1+, Python 3 con cryptography y, para los servidores TLS, Node con OpenSSL 3.5+.
set -euo pipefail
aqui=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d /tmp/vigiatls.XXXXXX)
servidor=
trap '[ -z "$servidor" ] || kill "$servidor" 2>/dev/null; rm -r -- "$tmp"' EXIT
cd "$tmp"
for f in "$aqui"/../web/*.php "$aqui"/../web/inc/*.php; do php -l "$f" >/dev/null; done
python3 "$aqui/generar.py"
extra=()
if command -v node >/dev/null && node -e 'const [a,b]=process.versions.openssl.split(".");process.exit(a>3||(a==3&&b>=5)?0:1)'; then
  node "$aqui/servidores.js" >salida.txt 2>&1 &
  servidor=$!
  for _ in $(seq 50); do grep -q listos salida.txt && break; sleep 0.1; done
else
  echo "Aviso: hace falta Node con OpenSSL 3.5 o superior para los servidores TLS; se omiten."
  extra=(--sin-tls)
fi
php "$aqui/comprobar.php" "${extra[@]}"
