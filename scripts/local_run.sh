#!/bin/bash
set -e

cd app

if [ ! -d "venv" ]; then
    python3 -m venv venv
fi

source venv/bin/activate
pip install -r requirements.txt

export FLASK_APP=app.py
export HONEYPOT_LOG_DIR="../logs"
export SESSION_COOKIE_SECURE=false

flask init-db

echo "Run this once if no admin exists:"
echo "flask create-admin admin StrongAdminPassword123"
echo ""
echo "Starting local dev server on http://127.0.0.1:8000"

python app.py
