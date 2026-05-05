#!/bin/bash
set -e

sudo apt update
sudo apt install -y nginx python3 python3-venv python3-pip sqlite3 git curl openssl netcat-openbsd

sudo mkdir -p /var/log/honeypot-project
sudo chown -R www-data:www-data /var/log/honeypot-project
sudo chmod -R 750 /var/log/honeypot-project

cd /opt/honeypot-project/app
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

mkdir -p /opt/honeypot-project/app/uploads
sudo chown -R www-data:www-data /opt/honeypot-project/app/uploads
sudo chmod -R 750 /opt/honeypot-project/app/uploads

echo "Install complete."
