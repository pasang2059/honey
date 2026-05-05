# Group32 Web Security & Honeypot Project

## Project Overview

This project is for the Web Security & Honeypot course.

The project contains:
- Secure HTTPS web application
- User registration and login
- Profile update
- Avatar upload
- Admin panel
- Integrated web honeypot
- Second TCP honeypot on port 2323
- Filebeat log forwarding
- Kibana dashboards

## Group Information

| Item | Value |
|---|---|
| Group | group32 |
| Domain | group32.hp.edu.technet.howest.be |
| Server | Howest group32 VM |
| Stack | Debian, Nginx, Flask, SQLite, Filebeat, Kibana |

## Architecture

Nginx receives HTTP/HTTPS traffic. HTTP is redirected to HTTPS. HTTPS traffic is forwarded to Gunicorn running Flask on localhost port 8000.

The Flask app provides the secure web application and integrated honeypot routes.

A second Python TCP honeypot runs on port 2323.

Filebeat forwards logs to the Howest Elasticsearch/Kibana environment.

## Secure Web Environment

Features:
- Register
- Login
- Logout
- Profile update
- Avatar upload
- Admin panel
- Admin can view all users
- Admin can enable and disable users

Security:
- Password hashing
- CSRF protection
- Secure cookies
- Input validation
- Upload validation
- SQL injection prevention through parameterized SQL
- XSS prevention through Jinja2 escaping
- Admin authorization
- HTTPS security headers

## Honeypots

### Integrated Web Honeypot

Fake suspicious routes:
- `/.env`
- `/backup.zip`
- `/phpmyadmin`
- `/debug`
- `/admin-old`
- `/server-status`
- `/config.php`
- `/.git/config`
- `/wp-admin`
- `/wp-login.php`

These routes log interaction but do not expose real data.

### TCP Honeypot

Port: `2323`

The TCP honeypot simulates a fake device management console. It logs:
- source IP
- source port
- timestamp
- entered username
- redacted password-like input

It does not execute commands.

## Logs

Application logs:
- `/var/log/honeypot-project/app_security.log`
- `/var/log/honeypot-project/web_honeypot.log`
- `/var/log/honeypot-project/tcp_honeypot.log`

Nginx logs:
- `/var/log/nginx/access.log`
- `/var/log/nginx/error.log`

## Setup

See `docs/setup-guide.md`.

## Testing

See `docs/testing-guide.md`.

## Incident Journal

See `docs/incident-journal.md`.
