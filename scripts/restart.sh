#!/bin/bash
set -e

sudo nginx -t

sudo systemctl restart honeypot-webapp
sudo systemctl restart tcp-honeypot
sudo systemctl reload nginx

if systemctl list-unit-files | grep -q '^filebeat.service'; then
    sudo systemctl restart filebeat
fi

sudo systemctl status honeypot-webapp --no-pager
sudo systemctl status tcp-honeypot --no-pager
sudo systemctl status nginx --no-pager

if systemctl list-unit-files | grep -q '^filebeat.service'; then
    sudo systemctl status filebeat --no-pager
fi
