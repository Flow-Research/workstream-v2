#!/usr/bin/env bash
# Generate short-lived credentials for an isolated local test. Never reuse this
# developer CA across deployments. The output directory must not yet exist.
#
# Environment:
#   WORKSTREAM_DEV_TLS_DAYS       Leaf certificate validity in days (default 1).
#   WORKSTREAM_DEV_TLS_CA_DAYS    CA validity in days (default 2, must be >= leaf).
#   WORKSTREAM_DEV_TLS_EXTRA_SANS Extra comma-separated SAN entries appended to
#                                 every role certificate, e.g. "DNS:localhost,IP:127.0.0.1".
# The node certificate always carries DNS:localhost and IP:127.0.0.1 SANs so
# the browser API is reachable at https://localhost:8443 without re-issuing.
set -euo pipefail
umask 077

OUT_DIR="${1:?supply a new identity directory}"
LEAF_DAYS="${WORKSTREAM_DEV_TLS_DAYS:-1}"
CA_DAYS="${WORKSTREAM_DEV_TLS_CA_DAYS:-2}"
EXTRA_SANS="${WORKSTREAM_DEV_TLS_EXTRA_SANS:-}"

for value in "$LEAF_DAYS" "$CA_DAYS"; do
  case "$value" in
    ''|*[!0-9]*) echo "error: TLS validity days must be a positive integer, got '$value'" >&2; exit 1 ;;
  esac
  if [ "$value" -lt 1 ]; then
    echo "error: TLS validity days must be at least 1, got '$value'" >&2; exit 1
  fi
done
if [ "$LEAF_DAYS" -gt "$CA_DAYS" ]; then
  echo "error: WORKSTREAM_DEV_TLS_DAYS ($LEAF_DAYS) must not exceed WORKSTREAM_DEV_TLS_CA_DAYS ($CA_DAYS)" >&2
  exit 1
fi

mkdir -- "$OUT_DIR"
ROOT="$(cd -- "$OUT_DIR" && pwd)"
cd -- "$OUT_DIR"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$CA_DAYS" \
  -subj /CN=WorkStream-local-test-CA -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -out ca.pem -keyout ca.key
ROLES="${WORKSTREAM_DEV_TLS_ROLES:-node sequencer prover}"
for role in $ROLES; do
  mkdir "$role"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$role.workstream.internal" -out "$role/request" -keyout "$role/key.pem"
  sans="DNS:$role.workstream.internal"
  if [ "$role" = node ]; then
    sans="$sans,DNS:localhost,IP:127.0.0.1"
  fi
  if [ -n "$EXTRA_SANS" ]; then
    sans="$sans,$EXTRA_SANS"
  fi
  cat > "$role/extensions" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth,serverAuth
subjectAltName=$sans
authorityKeyIdentifier=keyid
subjectKeyIdentifier=hash
EOF
  openssl x509 -req -in "$role/request" -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days "$LEAF_DAYS" -extfile "$role/extensions" -out "$role/cert.pem"
  openssl pkcs8 -topk8 -nocrypt -in "$role/key.pem" -outform DER -out "$role/key.der"
  openssl x509 -in "$role/cert.pem" -outform DER -out "$role/cert.der"
  openssl x509 -in ca.pem -outform DER -out "$role/ca.der"
done
# Peer pins exist only when both roles were generated (subset role lists
# such as "node indexer" skip the writer/worker pins they do not need).
if [ -f node/cert.der ] && [ -f sequencer/cert.der ]; then
  cp node/cert.der sequencer/allowed-client.der
fi
if [ -f sequencer/cert.der ] && [ -f prover/cert.der ]; then
  cp sequencer/cert.der prover/allowed-client.der
fi
rm ca.key

cat > TRUST.md <<EOF
# Local dev identities: trust and rotation

Generated for: $ROOT
Leaf validity: $LEAF_DAYS day(s); CA validity: $CA_DAYS day(s).
The CA private key was deleted after issuance; regenerate everything to
rotate (see below). Never reuse this test CA outside a local machine.

## Trust the CA (browser access to https://localhost:8443)

The node certificate already carries DNS:localhost and IP:127.0.0.1 SANs,
so browser access needs only this one trust step (no re-issuance):

    sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$ROOT/ca.pem"

Remove it when discarding these identities:

    sudo security delete-certificate -z "\$(openssl x509 -in "$ROOT/ca.pem" -noout -fingerprint -sha1 | cut -d= -f2 | tr -d :)"
    rm -rf "$ROOT"

Firefox keeps its own trust store: Settings → Privacy & Security →
Certificates → View Certificates → Authorities → Import → "$ROOT/ca.pem".

## Rotation

Certificates are pinned between peers (sequencer/allowed-client.der holds
the node certificate; prover/allowed-client.der holds the sequencer
certificate), and the CA key no longer exists, so rotation means
regenerating the whole set and restarting consumers together:

1. Generate a fresh directory: bash scripts/dev-service-identities.sh <new-directory>
   (the generator refreshes both allowed-client.der pin copies).
2. Stop node, sequencer and prover.
3. Point each process's WORKSTREAM_IDENTITY_DIR at the new directory's
   matching role subdirectory (<new-directory>/node, .../sequencer,
   .../prover).
4. Re-trust the new ca.pem (command above, new path) and start the
   services. Discard the old directory.

To rotate only the validity window, set WORKSTREAM_DEV_TLS_DAYS (and
WORKSTREAM_DEV_TLS_CA_DAYS if needed) before running the generator;
add role SANs with WORKSTREAM_DEV_TLS_EXTRA_SANS="DNS:...,IP:...".
EOF

echo "Generated dev identities in $ROOT"
echo "Trust the CA for browser access with:"
echo "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"$ROOT/ca.pem\""
echo "See $ROOT/TRUST.md for removal and rotation steps."
