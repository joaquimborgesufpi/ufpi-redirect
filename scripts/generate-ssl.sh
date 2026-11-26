#!/bin/bash
# Script para gerar certificados SSL self-signed para HTTPS
set -euo pipefail

CERT_DIR="/etc/ssl/certs"
KEY_DIR="/etc/ssl/private"
DOMAIN="${1:-localhost}"

echo "Gerando certificado SSL self-signed para: $DOMAIN"

# Criar diretórios se não existirem
mkdir -p "$CERT_DIR" "$KEY_DIR"

# Gerar chave privada
openssl genrsa -out "$KEY_DIR/nginx-selfsigned.key" 2048

# Gerar certificado
openssl req -new -x509 -key "$KEY_DIR/nginx-selfsigned.key" -out "$CERT_DIR/nginx-selfsigned.crt" -days 365 \
    -subj "/C=BR/ST=Piaui/L=Teresina/O=UFPI/OU=IT/CN=$DOMAIN" \
    -addext "subjectAltName=DNS:$DOMAIN,DNS:localhost,IP:127.0.0.1"

# Configurar permissões
chmod 600 "$KEY_DIR/nginx-selfsigned.key"
chmod 644 "$CERT_DIR/nginx-selfsigned.crt"

echo "Certificado gerado com sucesso!"
echo "Certificado: $CERT_DIR/nginx-selfsigned.crt"
echo "Chave privada: $KEY_DIR/nginx-selfsigned.key"
echo ""
echo "Para usar HTTPS, descomente a seção HTTPS no nginx.conf"
