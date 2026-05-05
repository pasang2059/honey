import socket
import datetime
import json
import os


HOST = "0.0.0.0"
PORT = 2323
LOG_FILE = os.environ.get("TCP_HONEYPOT_LOG", "/var/log/honeypot-project/tcp_honeypot.log")


def utc_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def write_log(data):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False) + "\n")


def log_event(event_type, source_ip=None, source_port=None, details=None, user_input=None):
    event = {
        "timestamp": utc_now(),
        "event_type": event_type,
        "source_ip": source_ip,
        "source_port": source_port,
        "local_port": PORT,
        "details": details,
        "input": user_input,
        "possible_attack_category": "tcp_honeypot_interaction"
    }
    write_log(event)


def handle_client(conn, addr):
    source_ip, source_port = addr

    log_event(
        "tcp_honeypot_connection",
        source_ip=source_ip,
        source_port=source_port,
        details="New TCP connection"
    )

    try:
        conn.settimeout(15)

        conn.sendall(b"Welcome to Device Management Console\n")
        conn.sendall(b"Username: ")
        username = conn.recv(1024).decode(errors="ignore").strip()

        log_event(
            "tcp_honeypot_input",
            source_ip=source_ip,
            source_port=source_port,
            details="Username entered",
            user_input=username[:200]
        )

        conn.sendall(b"Password: ")
        password = conn.recv(1024).decode(errors="ignore").strip()

        log_event(
            "tcp_honeypot_input",
            source_ip=source_ip,
            source_port=source_port,
            details="Password-like input entered. Value intentionally redacted.",
            user_input="[redacted]"
        )

        conn.sendall(b"Authentication failed\n")
        conn.sendall(b"Connection closed\n")

    except socket.timeout:
        log_event(
            "tcp_honeypot_timeout",
            source_ip=source_ip,
            source_port=source_port,
            details="Connection timed out"
        )

    except Exception as e:
        log_event(
            "tcp_honeypot_error",
            source_ip=source_ip,
            source_port=source_port,
            details=str(e)
        )

    finally:
        conn.close()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(50)

        print(f"TCP honeypot listening on {HOST}:{PORT}")

        while True:
            conn, addr = server.accept()
            handle_client(conn, addr)


if __name__ == "__main__":
    main()
