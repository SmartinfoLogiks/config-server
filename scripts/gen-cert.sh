#!/usr/bin/env bash
# Creates a private CA and a server certificate for LOCAL DEVELOPMENT or an
# internal network. For public deployments use certificates from a real CA.
#
# Usage: bash scripts/gen-cert.sh [extra-hostname-or-IPv4 ...]
set -euo pipefail
umask 077

DIR="${CERT_DIR:-$(cd "$(dirname "$0")/.." && pwd)/certs}"
mkdir -p "$DIR"
if [ -e "$DIR/server.key" ]; then
  echo "$DIR/server.key already exists; remove the certs folder to regenerate." >&2
  exit 1
fi

SAN="DNS:localhost,IP:127.0.0.1,IP:::1"
for host in "$@"; do
  if ! [[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
    echo "Not a hostname: '$host'. Usage: npm run cert -- name.example.com" >&2
    exit 1
  fi
  # Clients match an IP address only against an IP entry, never a DNS one.
  if [[ "$host" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    SAN="$SAN,IP:$host"
  else
    SAN="$SAN,DNS:$host"
  fi
done

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/openssl.cnf" <<CNF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = Config Server Dev CA
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = $SAN
CNF

openssl req -x509 -newkey rsa:3072 -nodes -days 825 -sha256 \
  -config "$TMP/openssl.cnf" -extensions ca -keyout "$TMP/ca.key" -out "$DIR/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -sha256 -config "$TMP/openssl.cnf" -subj "/CN=localhost" \
  -keyout "$DIR/server.key" -out "$TMP/server.csr" 2>/dev/null
openssl x509 -req -in "$TMP/server.csr" -CA "$DIR/ca.pem" -CAkey "$TMP/ca.key" -set_serial "0x$(openssl rand -hex 16)" \
  -days 397 -sha256 -extfile "$TMP/openssl.cnf" -extensions server -out "$DIR/server.pem" 2>/dev/null

# The CA private key is deliberately discarded with the temp folder.
chmod 600 "$DIR/server.key"
chmod 644 "$DIR/ca.pem" "$DIR/server.pem"
echo "Wrote $DIR/server.pem, $DIR/server.key and $DIR/ca.pem"
echo "Give ca.pem (public) to clients so they can verify the server."
