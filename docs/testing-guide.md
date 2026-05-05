# Testing Guide — Group32

## Service checks

```bash
sudo systemctl status nginx
sudo systemctl status honeypot-webapp
sudo systemctl status tcp-honeypot
sudo systemctl status filebeat
```

## Port checks

```bash
ss -tulpn | grep -E ':80|:443|:2323|:8000'
```

Expected:
- 80 nginx
- 443 nginx
- 8000 gunicorn on 127.0.0.1
- 2323 TCP honeypot

## Web checks

```bash
curl -k -I https://group32.hp.edu.technet.howest.be/
curl -k https://group32.hp.edu.technet.howest.be/.env
curl -k https://group32.hp.edu.technet.howest.be/phpmyadmin
```

## TCP honeypot check

```bash
nc group32.hp.edu.technet.howest.be 2323
```

## Log checks

```bash
sudo tail -n 20 /var/log/nginx/access.log
sudo tail -n 20 /var/log/nginx/error.log
sudo tail -n 20 /var/log/honeypot-project/app_security.log
sudo tail -n 20 /var/log/honeypot-project/web_honeypot.log
sudo tail -n 20 /var/log/honeypot-project/tcp_honeypot.log
```
