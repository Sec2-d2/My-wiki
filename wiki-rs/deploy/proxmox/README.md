# Развёртывание Oplot Wiki в LXC-контейнере Proxmox VE

Поддерживается запуск в **непривилегированном Debian 12 LXC** с `nesting=1,keyctl=1`, изоляцией на уровне PVE Firewall, sysctl Anti-DDoS и профилем OWASP ModSecurity CRS WAF.

## Быстрый запуск

1. На **хосте Proxmox VE**:
   ```bash
   CTID=210 HOSTNAME=oplot-wiki IP_CIDR=192.168.10.50/24 GW=192.168.10.1 \
     bash deploy/proxmox/create-lxc.sh
   ```
2. Скопируйте каталог `wiki-rs/` в `/opt/oplot-wiki` внутри контейнера:
   ```bash
   pct exec 210 -- mkdir -p /opt/oplot-wiki
   tar -C wiki-rs -cf - . | pct exec 210 -- tar -C /opt/oplot-wiki -xf -
   ```
3. Запустите установщик (Docker + sysctl Anti-DDoS + UFW + fail2ban + WAF + автопатчинг):
   ```bash
   pct exec 210 -- env WIKI_DOMAIN=wiki.company.ru ENABLE_WAF=true \
     bash /opt/oplot-wiki/deploy/proxmox/provision-wiki.sh
   ```
4. Включите правила PVE Firewall:
   ```bash
   cp deploy/proxmox/oplot-wiki.fw.example /etc/pve/firewall/210.fw
   pve-firewall restart
   ```
5. Откройте `https://wiki.company.ru` и создайте первого администратора (`POST /api/v1/setup/admin`).

## Резервное копирование

- Регулярные снимки LXC (`vzdump 210 --mode snapshot --compress zstd`) плюс ежедневный `pg_dump -Fc` (Redis бэкапить не требуется).
