#!/usr/bin/env bash
set -euo pipefail

if [ ! -f .env ]; then
  echo "[*] Generating .env from .env.example with fresh random secrets..."
  cp .env.example .env 2>/dev/null || cat .env.example > .env
  rand_hex() { python3 -c "import secrets; print(secrets.token_hex($1))"; }
  fernet_key() { python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" 2>/dev/null || python3 -c "import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"; }

  sed -i.bak "s|CHANGEME_POSTGRES_SUPERUSER|$(rand_hex 24)|g" .env
  sed -i.bak "s|CHANGEME_DD_DB_PASSWORD|$(rand_hex 24)|g" .env
  sed -i.bak "s|CHANGEME_ORCH_DB_PASSWORD|$(rand_hex 24)|g" .env
  sed -i.bak "s|CHANGEME_REDIS_PASSWORD|$(rand_hex 24)|g" .env
  sed -i.bak "s|CHANGEME_DD_ADMIN_PASSWORD|$(rand_hex 16)|g" .env
  sed -i.bak "s|CHANGEME_DD_SECRET_KEY_64_CHARS|$(rand_hex 32)|g" .env
  sed -i.bak "s|CHANGEME_DD_AES_32_BYTES_KEY|$(rand_hex 16)|g" .env
  sed -i.bak "s|CHANGEME_ORCH_JWT_SECRET_64_CHARS|$(rand_hex 32)|g" .env
  sed -i.bak "s|CHANGEME_FERNET_BASE64_KEY|$(fernet_key)|g" .env
  sed -i.bak "s|CHANGEME_WORKER_API_TOKEN|$(rand_hex 24)|g" .env
  sed -i.bak "s|CHANGEME_LITELLM_MASTER_KEY|sk-$(rand_hex 24)|g" .env
  rm -f .env.bak
fi

echo "[*] Building and starting Internal Security Auditor stack..."
docker compose up -d --build
echo "[+] Stack is starting. Access Dashboard at https://localhost/ and DefectDojo at https://localhost/defectdojo/"
