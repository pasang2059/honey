#!/bin/bash
set -e

cd /opt/honeypot-project/app
source venv/bin/activate

export FLASK_APP=app.py

flask init-db

echo "Creating admin user."
echo "Change this password after setup if needed."
flask create-admin admin StrongAdminPassword123

sudo chown www-data:www-data /opt/honeypot-project/app/database.sqlite
sudo chmod 640 /opt/honeypot-project/app/database.sqlite

echo "Database initialized."
