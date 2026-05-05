#!/bin/bash

DOMAIN="group32.hp.edu.technet.howest.be"

echo "[1] Services"
systemctl is-active nginx
systemctl is-active honeypot-webapp
systemctl is-active tcp-honeypot
if systemctl list-unit-files | grep -q '^filebeat.service'; then
    systemctl is-active filebeat
fi

echo "[2] Listening ports"
ss -tulpn | grep -E ':80|:443|:2323|:8000' || true

echo "[3] HTTPS"
curl -k -I "https://$DOMAIN/" || true

echo "[4] Web honeypot route"
curl -k -I "https://$DOMAIN/.env" || true

echo "[5] Logs"
sudo tail -n 5 /var/log/nginx/access.log || true
sudo tail -n 5 /var/log/honeypot-project/app_security.log || true
sudo tail -n 5 /var/log/honeypot-project/web_honeypot.log || true
sudo tail -n 5 /var/log/honeypot-project/tcp_honeypot.log || true
