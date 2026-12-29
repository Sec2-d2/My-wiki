#!/usr/bin/env bash
set -euo pipefail

# Proxmox VE: создание непривилегированного LXC-контейнера для Oplot Wiki
# Запускать на хосте Proxmox VE от root.
# Пример: CTID=210 HOSTNAME=oplot-wiki IP_CIDR=192.168.10.50/24 GW=192.168.10.1 ./create-lxc.sh

CTID="${CTID:-210}"
HOSTNAME="${HOSTNAME:-oplot-wiki}"
TEMPLATE="${TEMPLATE:-local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst}"
STORAGE="${STORAGE:-local-lvm}"
DISK_GB="${DISK_GB:-24}"
CORES="${CORES:-2}"
MEMORY_MB="${MEMORY_MB:-4096}"
SWAP_MB="${SWAP_MB:-512}"
BRIDGE="${BRIDGE:-vmbr0}"
IP_CIDR="${IP_CIDR:-dhcp}"
GW="${GW:-}"
VLAN_TAG="${VLAN_TAG:-}"
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-/root/.ssh/authorized_keys}"

if ! command -v pct >/dev/null 2>&1; then
  echo "Ошибка: скрипт должен запускаться на узле Proxmox VE (команда pct не найдена)." >&2
  exit 1
fi

NET0="name=eth0,bridge=${BRIDGE},firewall=1,ip=${IP_CIDR}"
if [[ -n "${GW}" && "${IP_CIDR}" != "dhcp" ]]; then
  NET0="${NET0},gw=${GW}"
fi
if [[ -n "${VLAN_TAG}" ]]; then
  NET0="${NET0},tag=${VLAN_TAG}"
fi

if [[ ! -f "${SSH_PUBKEY_FILE}" ]]; then
  echo "Предупреждение: ${SSH_PUBKEY_FILE} не найден. Добавьте SSH-ключ вручную после создания." >&2
  SSH_ARGS=()
else
  SSH_ARGS=(--ssh-public-keys "${SSH_PUBKEY_FILE}")
fi

echo "Создание непривилегированного LXC ${CTID} (${HOSTNAME})..."
pct create "${CTID}" "${TEMPLATE}" \
  --hostname "${HOSTNAME}" \
  --unprivileged 1 \
  --features "nesting=1,keyctl=1" \
  --cores "${CORES}" \
  --memory "${MEMORY_MB}" \
  --swap "${SWAP_MB}" \
  --rootfs "${STORAGE}:${DISK_GB}" \
  --net0 "${NET0}" \
  --onboot 1 \
  --start 0 \
  --ostype debian \
  "${SSH_ARGS[@]}"

# Безопасные параметры AppArmor и лимиты процессов (fork-bomb / DDoS mitigation на уровне LXC)
cat >> "/etc/pve/lxc/${CTID}.conf" <<EOF
# Oplot Wiki hardening
lxc.prlimit.nproc: 4096
lxc.prlimit.nofile: 65536
EOF

echo "Запуск контейнера ${CTID}..."
pct start "${CTID}"

echo "Готово! Скопируйте каталог wiki-rs в контейнер и выполните provision-wiki.sh:"
echo "  pct exec ${CTID} -- mkdir -p /opt/oplot-wiki"
echo "  tar -C . -cf - . | pct exec ${CTID} -- tar -C /opt/oplot-wiki -xf -"
echo "  pct exec ${CTID} -- bash /opt/oplot-wiki/deploy/proxmox/provision-wiki.sh"
