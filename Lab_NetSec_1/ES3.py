import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
 
HOST = "0.0.0.0"
PORT_TLS = 8443
PORT_MTLS = 8444
 
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
 
 
def path(env_name, default):
    
    return os.path.join(BASE_DIR, os.environ.get(env_name, default))
 
 
SERVER_CERT = path("SERVER_CERT", "server.crt")
SERVER_KEY = path("SERVER_KEY", "server.key")
CA_CERT = path("CA_CERT", "ca.crt")
PASSWORD = "netsec"
COOKIE_NAME = "sid"
 
sessions = {}                       
sessions_lock = threading.Lock()
 
 
class BaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30                   
    ssl_context = None              
 
    def setup(self):
        self.request.settimeout(10)
        self.request = self.ssl_context.wrap_socket(self.request, server_side=True)
        super().setup()
 
    def finish(self):
        try:
            super().finish()
        finally:
            try:
                self.connection.close()
            except OSError:
                pass
 
    def log_message(self, *args):
        pass
 
   
    def send_body(self, status, body, ctype, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
 
    def send_json(self, status, obj, extra_headers=None):
        self.send_body(status, json.dumps(obj).encode(), "application/json", extra_headers)
 
    def send_text(self, status, text):
        self.send_body(status, text.encode("utf-8"), "text/plain; charset=utf-8")
 
    def read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return b""
        return self.rfile.read(length) if length > 0 else b""
 
    def not_found(self):
        self.send_json(404, {"error": "not found"})
 
    def not_allowed(self, allowed):
        self.send_json(405, {"error": "method not allowed"}, {"Allow": allowed})
 
    def dispatch(self):
        body = self.read_body()
        path = self.path.split("?", 1)[0]
        if path == "/":
            if self.command == "GET":
                return self.send_json(200, {"status": "ok"})
            return self.not_allowed("GET")
        self.route(self.command, path, body)
 
    def route(self, method, path, body):
        self.not_found()
 
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = dispatch
 
 
class AppHandler(BaseHandler):
 
    def route(self, method, path, body):
        if path == "/login":
            if method != "POST":
                return self.not_allowed("POST")
            return self.login(body)
        if path == "/me":
            if method != "GET":
                return self.not_allowed("GET")
            return self.me()
        self.not_found()
 
    def login(self, body):
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self.send_json(400, {"error": "malformed JSON"})
        if not isinstance(data, dict):
            return self.send_json(400, {"error": "expected an object"})
        user, password = data.get("user"), data.get("password")
        if not isinstance(user, str) or not user or not isinstance(password, str):
            return self.send_json(400, {"error": "user and password required"})
        if not secrets.compare_digest(password.encode(), PASSWORD.encode()):
            return self.send_json(401, {"error": "invalid credentials"})   # no cookie
        sid = secrets.token_urlsafe(32)
        with sessions_lock:
            sessions[sid] = user
        cookie = f"{COOKIE_NAME}={sid}; Path=/; Secure; HttpOnly; SameSite=Strict"
        self.send_json(200, {"user": user}, {"Set-Cookie": cookie})
 
    def me(self):
        user = None
        raw = self.headers.get("Cookie")
        if raw:
            try:
                jar = SimpleCookie()
                jar.load(raw)
                morsel = jar.get(COOKIE_NAME)
                if morsel:
                    with sessions_lock:
                        user = sessions.get(morsel.value)
            except CookieError:
                user = None
        if user is None:
            return self.send_json(401, {"error": "not authenticated"})
        self.send_json(200, {"user": user})
 
 
class MtlsHandler(BaseHandler):
 
    def route(self, method, path, body):
        if path == "/whoami":
            if method != "GET":
                return self.not_allowed("GET")
            return self.whoami()
        self.not_found()
 
    def whoami(self):
        cert = self.connection.getpeercert() or {}
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    return self.send_text(200, value)
        self.send_text(403, "no common name")
 
 
class Server(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True
 
    def handle_error(self, request, client_address):
        
        exc = sys.exc_info()[1]
        if not isinstance(exc, (ssl.SSLError, OSError)):
            super().handle_error(request, client_address)
 
 
def ensure_certificate():
    if os.path.isfile(SERVER_CERT) and os.path.isfile(SERVER_KEY):
        return
    if os.path.isfile(SERVER_CERT) != os.path.isfile(SERVER_KEY):
        sys.exit(f"Only one of {SERVER_CERT} / {SERVER_KEY} exists: remove it or add the other.")
    config = (
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
        "[dn]\nCN=server.netsec.lab\n"
        "[v3]\nsubjectAltName=DNS:server.netsec.lab\nextendedKeyUsage=serverAuth\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as f:
        f.write(config)
        cnf = f.name
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
             "-keyout", SERVER_KEY, "-out", SERVER_CERT, "-config", cnf],
            check=True, capture_output=True)
    except FileNotFoundError:
        sys.exit("openssl not found: install it or create server.crt/server.key by hand.")
    except subprocess.CalledProcessError as e:
        sys.exit("openssl failed:\n" + e.stderr.decode(errors="replace"))
    finally:
        os.unlink(cnf)
    print(f"Generated {SERVER_CERT} and {SERVER_KEY}", flush=True)
 
 
def make_context(require_client_cert):
    needed = [SERVER_CERT, SERVER_KEY] + ([CA_CERT] if require_client_cert else [])
    missing = [p for p in needed if not os.path.isfile(p)]
    if missing:
        sys.exit("File not found:\n  " + "\n  ".join(missing) +
                 f"\nFiles in {BASE_DIR}:\n  " + "\n  ".join(sorted(os.listdir(BASE_DIR))))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(SERVER_CERT, SERVER_KEY)
    if require_client_cert:
        ctx.load_verify_locations(CA_CERT)
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx
 
 
def main():
    ensure_certificate()
    AppHandler.ssl_context = make_context(False)
    MtlsHandler.ssl_context = make_context(True)
 
    mtls = Server((HOST, PORT_MTLS), MtlsHandler)
    tls = Server((HOST, PORT_TLS), AppHandler)
    threading.Thread(target=mtls.serve_forever, daemon=True).start()
    print(f"HTTPS on :{PORT_TLS}, mTLS on :{PORT_MTLS}", flush=True)
    tls.serve_forever()
 
 
if __name__ == "__main__":
    main()
 