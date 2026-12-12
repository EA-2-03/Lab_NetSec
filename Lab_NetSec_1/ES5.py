"""Onion service v3 con client authorization + endpoint /claim sull'IP VPN.

"""
import argparse
import errno
import os
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path(__file__).resolve().parent
SERVICE_DIR = BASE / "onion_service"   # chiavi del servizio: non cancellarla
DATA_DIR = BASE / "tor_data"
TORRC = BASE / "torrc"
AUTH_FILE = BASE / "netsec.auth"
LOCAL_PORT = 5000   # backend locale del servizio onion
VPN_PORT = 8090

# Stato condiviso tra i due server (stesso processo)
last_token = b""
lock = threading.Lock()


class BaseHandler(BaseHTTPRequestHandler):
    def reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def route(self):
        return self.path.split("?", 1)[0]


class OnionHandler(BaseHandler):
    """Raggiungibile solo tramite Tor."""

    def do_GET(self):
        if self.route() == "/":
            self.reply(200, b"netsec onion service\n")
        else:
            self.reply(404)

    def do_POST(self):
        global last_token
        if self.route() != "/claim":
            self.reply(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        if length > 65536:
            self.reply(413)
            return
        token = self.rfile.read(length)
        with lock:
            last_token = token
        print(f"[claim] token ricevuto: {token!r}", flush=True)
        self.reply(200, b"OK\n")


class VpnHandler(BaseHandler):
    """Raggiungibile dal checker attraverso la VPN."""

    def do_GET(self):
        if self.route() != "/claim":
            self.reply(404)
            return
        with lock:
            token = last_token
        self.reply(200, token)


def serve_in_background(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()


def start_vpn_server(vpn_ip):
    """Riprova finché l'IP della VPN non esiste (cioè finché WireGuard è spento)."""
    warned = False
    while True:
        try:
            server = ThreadingHTTPServer((vpn_ip, VPN_PORT), VpnHandler)
            break
        except OSError as e:
            if e.errno not in (errno.EADDRNOTAVAIL, 10049):
                print(f"ERRORE sulla porta {VPN_PORT}: {e}", flush=True)
                return
            if not warned:
                print("\n" + "=" * 60)
                print(">>> ORA ATTIVA LA VPN WIREGUARD <<<")
                print(f"Attendo che compaia l'indirizzo {vpn_ip}...")
                print("=" * 60 + "\n", flush=True)
                warned = True
            time.sleep(2)
    serve_in_background(server)
    print(f"\n[OK] http://{vpn_ip}:{VPN_PORT}/claim attivo.")
    print("Attendi 1-2 minuti e poi avvia il test.\n", flush=True)


def prepare_tor():
    if not AUTH_FILE.is_file():
        sys.exit(f"Manca il file {AUTH_FILE}")
    clients = SERVICE_DIR / "authorized_clients"
    clients.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(exist_ok=True)
    shutil.copyfile(AUTH_FILE, clients / "netsec.auth")
    TORRC.write_text(
        f'DataDirectory "{DATA_DIR.as_posix()}"\n'
        "SocksPort 0\n"
        f'HiddenServiceDir "{SERVICE_DIR.as_posix()}"\n'
        "HiddenServiceVersion 3\n"
        f"HiddenServicePort 80 127.0.0.1:{LOCAL_PORT}\n"
        "Log notice stdout\n"
        # Tor si chiude da solo se lo script viene terminato (es. Stop di PyCharm)
        f"__OwningControllerProcess {os.getpid()}\n",
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vpn-ip", required=True, help="il tuo IP nella VPN WireGuard")
    parser.add_argument("--tor", default="tor.exe", help="percorso di tor.exe")
    args = parser.parse_args()

    tor_path = shutil.which(args.tor)
    if not tor_path:
        sys.exit(f"tor.exe non trovato: {args.tor}")

    prepare_tor()
    serve_in_background(ThreadingHTTPServer(("127.0.0.1", LOCAL_PORT), OnionHandler))

    tor = subprocess.Popen(
        [tor_path, "-f", str(TORRC)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    started = False
    try:
        for line in tor.stdout:
            print("[tor]", line.rstrip(), flush=True)
            if not started and "Bootstrapped 100%" in line:
                started = True
                onion = (SERVICE_DIR / "hostname").read_text().strip()
                print("\n" + "=" * 60)
                print("Indirizzo da inserire nel sito:")
                print(onion)
                print("=" * 60, flush=True)
                threading.Thread(
                    target=start_vpn_server, args=(args.vpn_ip,), daemon=True
                ).start()
        print("Tor si è chiuso: controlla i messaggi qui sopra.")
    except KeyboardInterrupt:
        print("\nChiusura...")
    finally:
        tor.terminate()


if __name__ == "__main__":
    main()
