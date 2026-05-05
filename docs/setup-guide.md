# Setup Guide — Group32

## 1. Pull project on VM

```bash
sudo mkdir -p /opt/honeypot-project
sudo chown -R luke:luke /opt/honeypot-project
cd /opt/honeypot-project
git clone YOUR_GITLAB_REPO_URL .
```

## 2. Install dependencies

```bash
chmod +x scripts/*.sh
./scripts/install.sh
```

## 3. Initialize database

```bash
./scripts/init_db.sh
```

## 4. Configure web app service

```bash
sudo cp systemd/honeypot-webapp.service.example /etc/systemd/system/honeypot-webapp.service
sudo nano /etc/systemd/system/honeypot-webapp.service
sudo systemctl daemon-reload
sudo systemctl enable honeypot-webapp
sudo systemctl start honeypot-webapp
sudo systemctl status honeypot-webapp
```

## 5. Configure HTTPS files

```bash
sudo mkdir -p /etc/nginx/ssl
sudo cp ~/server.key /etc/nginx/ssl/group32.key
sudo cp ~/server.crt /etc/nginx/ssl/group32.crt
sudo chown root:root /etc/nginx/ssl/group32.key
sudo chmod 600 /etc/nginx/ssl/group32.key
```

If `~/server.crt` does not exist, HTTPS is not complete yet.

## 6. Configure Nginx

```bash
sudo cp nginx/group32.conf.example /etc/nginx/conf.d/group32.conf
sudo nginx -t
sudo systemctl reload nginx
```

## 7. Configure TCP honeypot

```bash
sudo cp systemd/tcp-honeypot.service.example /etc/systemd/system/tcp-honeypot.service
sudo systemctl daemon-reload
sudo systemctl enable tcp-honeypot
sudo systemctl start tcp-honeypot
sudo systemctl status tcp-honeypot
```

## 8. Configure Filebeat

```bash
cd ~
sudo dpkg -i filebeat-9.3.0-amd64.deb

sudo mkdir -p /etc/filebeat/certs
sudo cp ~/elastic_http_ca.crt /etc/filebeat/certs/
sudo cp ~/kibana_http_ca.crt /etc/filebeat/certs/

sudo cp /opt/honeypot-project/filebeat/filebeat.yml.example /etc/filebeat/filebeat.yml
sudo nano /etc/filebeat/filebeat.yml

sudo filebeat test config
sudo filebeat test output
sudo systemctl enable filebeat
sudo systemctl restart filebeat
```
