# Security Hardening — Group32

## Nginx

- HTTP redirects to HTTPS.
- Security headers are enabled.
- Autoindex is disabled.
- Upload size is limited to 2 MB.
- Gunicorn is only exposed on localhost.

## Web App

- Passwords are hashed.
- SQL queries use parameters.
- Admin routes check role on the backend.
- Disabled users cannot log in.
- CSRF protection is enabled for POST requests.
- Debug mode is disabled.

## Uploads

- Only jpg, jpeg, png, and gif are accepted.
- SVG and PHP files are rejected.
- Uploaded filenames are randomized.
- Original filenames are not trusted.

## Logs

- Logs do not store plaintext passwords.
- TCP honeypot redacts password-like input.
- Filebeat forwards logs to Elasticsearch.
