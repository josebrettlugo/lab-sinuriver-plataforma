#!/usr/bin/env bash
# Crea una autoridad certificadora (CA) de laboratorio y los certificados de prueba
set -euo pipefail
cd "$(dirname "$0")/../config"
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=CA Laboratorio Sinu River" \
  -keyout ca.key -out ca.crt 2>/dev/null
firmar () {  # $1=nombre $2=CN $3=extensiones
  openssl req -newkey rsa:3072 -nodes -subj "/CN=$2" -keyout "$1.key" -out "$1.csr" 2>/dev/null
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
    -out "$1.crt" -extfile <(printf "%s" "$3") 2>/dev/null
  rm -f "$1.csr"
}
firmar servidor localhost "subjectAltName=DNS:localhost,IP:127.0.0.1"
firmar web      localhost "subjectAltName=DNS:localhost,IP:127.0.0.1"
firmar adm_jperez adm_jperez "extendedKeyUsage=clientAuth"   # el CN debe ser el usuario de la BD
chmod 600 *.key
echo "Certificados creados en config/"
