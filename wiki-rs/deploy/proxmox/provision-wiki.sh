#!/usr/bin/env bash
set -euo pipefail

# Запускать ВНУТРИ Debian 12 LXC-контейнера на Proxmox VE.
# Настраивает sysctl anti-DDoS, UFW, Docker Engine + Compose v2, .env и запускает стек с WAF.

APP_DIR="${APP_DIR:-/opt/oplot-wiki}"
WIKI_DOMAIN="${WIKI_DOMAIN:-wiki.internal.local}"
ENABLE_WAF="${ENABLE_WAF:-true}"

cd "${APP_DIR}"

echo "[1/5] Установка базовых пакетов и Docker Engine..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg openssl ufw fail2ban unattended-upgrades jq

install -m 0755 -d /etc/apt/keyrings
if [[ ! -f /etc/apt/keyrings/docker.gpg ]]; then
  curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
fi
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  > /etc/apt/sources.list.d/docker.list

apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  docker-ce docker-ce-cli containerd.io docker-compose-plugin

echo "[2/5] Применение сетевого sysctl hardening (SYN flood / spoofing)..."
cat > /etc/sysctl.d/99-oplot-wiki-security.conf <<'EOF'
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 2
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.core.somaxconn = 4096
EOF
sysctl --system || true

echo "[3/5] Настройка UFW и автоматических обновлений безопасности..."
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH (ограничить по подсети админов)'
ufw allow 80/tcp comment 'HTTP redirect / ACME'
ufw allow 443/tcp comment 'HTTPS TLS 1.3'
ufw --force enable
systemctl enable --now fail2ban unattended-upgrades

echo "[4/5] Генерация секретов .env (если файл отсутствует)..."
if [[ ! -f .env ]]; then
  cat > .env <<EOF
WIKI_DOMAIN=${WIKI_DOMAIN}
ALLOWED_ORIGIN=https://${WIKI_DOMAIN}
POSTGRES_DB=oplot_wiki
POSTGRES_USER=wiki_app
POSTGRES_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
MFA_MASTER_KEY_HEX=$(openssl rand -hex 32)
GOST_TRANSFER_KEY_HEX=$(openssl rand -hex 32)
COOKIE_SECURE=true
SSO_ENABLED=false
EOF
  chmod 600 .env
fi

mkdir -p deploy/nginx/certs
if [[ ! -f deploy/nginx/certs/fullchain.pem ]]; then
  echo "Внимание: TLS-сертификат не найден. Создаётся временный self-signed сертификат."
  openssl req -x509 -nodes -newkey rsa:4096 -days 30 \
    -keyout deploy/nginx/certs/privkey.pem \
    -out deploy/nginx/certs/fullchain.pem \
    -subj "/CN=${WIKI_DOMAIN}"
fi

echo "[5/5] Запуск Oplot Wiki..."
if [[ "${ENABLE_WAF}" == "true" && -f deploy/waf/docker-compose.waf.yml ]]; then
  docker compose -f docker-compose.yml -f deploy/waf/docker-compose.waf.yml up -d --build
else
  docker compose up -d --build
fi

echo "Готово! Проверьте статус: docker compose ps && curl -kfsS https://127.0.0.1/health"
