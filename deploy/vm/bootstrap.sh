#!/usr/bin/env bash
set -euo pipefail

# Provision E2E Encrypted Code Bin v1.0.0 on Ubuntu 24.04 / Debian VM with systemd
APP_DIR="/opt/e2e-encrypted-code-bin"
sudo mkdir -p "${APP_DIR}/data"
sudo cp -r . "${APP_DIR}/app"
cd "${APP_DIR}/app"

npm ci --omit=dev --no-audit --no-fund
if [ ! -f "${APP_DIR}/.env" ]; then
  cp .env.example "${APP_DIR}/.env"
  sed -i "s|DATA_DIR=./data|DATA_DIR=${APP_DIR}/data|" "${APP_DIR}/.env"
fi

sudo tee /etc/systemd/system/e2e-encrypted-code-bin.service >/dev/null <<EOF
[Unit]
Description=E2E Encrypted Code Bin v1.0.0
After=network.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}/app
EnvironmentFile=${APP_DIR}/.env
ExecStart=/usr/bin/node server.js
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${APP_DIR}/data

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now e2e-encrypted-code-bin.service
echo "e2e-encrypted-code-bin active on port 3000"
