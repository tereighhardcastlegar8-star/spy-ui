#!/usr/bin/env bash
set -euo pipefail

REPO="tereighhardcastlegar8-star/spy-ui"
BIN_DEST="/usr/local/bin/spy-ui"
DATA_DIR="/etc/spy-ui"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root: sudo bash install.sh"
  exit 1
fi

echo "==> Installing Spy-UI (Stable Xray v26 Admin Panel)..."
mkdir -p "$DATA_DIR"

if [[ -f "$(dirname "$0")/spy-ui-linux-amd64" ]]; then
  cp -f "$(dirname "$0")/spy-ui-linux-amd64" "$BIN_DEST"
else
  ARCH=$(uname -m)
  if [[ "$ARCH" != "x86_64" && "$ARCH" != "amd64" ]]; then
    echo "Unsupported architecture: $ARCH (currently amd64/x86_64)"
    exit 1
  fi
  curl -fL "https://github.com/$REPO/raw/main/spy-ui-linux-amd64" -o "$BIN_DEST"
fi

chmod +x "$BIN_DEST"

cat >/etc/systemd/system/spy-ui.service <<EOF
[Unit]
Description=Spy-UI Xray Admin Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$BIN_DEST -data $DATA_DIR
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now spy-ui

if command -v ufw >/dev/null 2>&1; then
  ufw allow 2053/tcp >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 8443/tcp >/dev/null 2>&1 || true
fi

IP=$(curl -s4 ifconfig.me || hostname -I | awk '{print $1}')
echo ""
echo "=========================================="
echo " Spy-UI installed & running successfully!"
echo " URL: http://${IP}:2053"
echo " Default Login: admin / admin"
echo "=========================================="
