import asyncio
import hashlib
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
 
try:
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ProtocolNegotiated
    HAVE_AIOQUIC = True
except ImportError:
    HAVE_AIOQUIC = False
 
HOST = "0.0.0.0"
PORT = 4433                       
ALT_SVC = 'h3=":4433"'
 
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
 
 
def cfg_path(env_name, default):
    return os.path.join(BASE_DIR, os.environ.get(env_name, default))
 
 
SERVER_CERT = cfg_path("SERVER_CERT", "server.crt")
SERVER_KEY = cfg_path("SERVER_KEY", "server.key")
 
 

def route(method, path, proto, get_digest):
    if path == "/":
        if method == "GET":
            return 200, "ok", []
        return 405, "method not allowed", [("allow", "GET")]
    if path == "/proto":
        if method == "GET":
            return 200, proto, []
        return 405, "method not allowed", [("allow", "GET")]
    if path == "/hash":
        if method == "POST":
            return 200, get_digest(), []
        return 405, "method not allowed", [("allow", "POST")]
    return 404, "not found", []
 
 

class StreamRouter:
   
    def __init__(self, respond):
        self.respond = respond    
        self.streams = {}
 
    def on_headers(self, stream_id, headers, ended):
        if stream_id in self.streams:            
            if ended:
                self.finish(stream_id)
            return
        h = {k.decode("latin-1"): v.decode("latin-1") for k, v in headers}
        self.streams[stream_id] = {
            "method": h.get(":method", ""),
            "path": h.get(":path", "/").split("?", 1)[0],
            "sha": hashlib.sha256(),             
        }
        if ended:
            self.finish(stream_id)
 
    def on_data(self, stream_id, data, ended):
        state = self.streams.get(stream_id)
        if state is None:
            return
        state["sha"].update(data)
        if ended:
            self.finish(stream_id)
 
    def finish(self, stream_id):
        state = self.streams.pop(stream_id)       
        status, body, extra = route(state["method"], state["path"], "HTTP/3",
                                    state["sha"].hexdigest)
        self.respond(stream_id, status, body, extra)
 
 
if HAVE_AIOQUIC:
    class H3Protocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._http = None
            self._router = StreamRouter(self._respond)
 
        def _respond(self, stream_id, status, body, extra):
            data = body.encode("utf-8")
            headers = [
                (b":status", str(status).encode()),
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(data)).encode()),
            ] + [(k.encode(), v.encode()) for k, v in extra]
            self._http.send_headers(stream_id=stream_id, headers=headers)
            self._http.send_data(stream_id=stream_id, data=data, end_stream=True)
            self.transmit()
 
        def quic_event_received(self, event):
            if isinstance(event, ProtocolNegotiated):
                if event.alpn_protocol and event.alpn_protocol.startswith("h3"):
                    self._http = H3Connection(self._quic)
            if self._http is None:
                return
            for ev in self._http.handle_event(event):
                if isinstance(ev, HeadersReceived):
                    self._router.on_headers(ev.stream_id, ev.headers, ev.stream_ended)
                elif isinstance(ev, DataReceived):
                    self._router.on_data(ev.stream_id, ev.data, ev.stream_ended)
 
 

class TcpHandler(BaseHTTPRequestHandler):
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
 
    def read_body(self):
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            body = b""
            while True:
                size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline().strip():  
                        pass
                    return body
                body += self.rfile.read(size)
                self.rfile.readline()                       
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return b""
        return self.rfile.read(length) if length > 0 else b""
 
    def dispatch(self):
        try:
            body = self.read_body()
        except ValueError:
            self.close_connection = True
            return self.reply(400, "bad request", [])
        path = self.path.split("?", 1)[0]
        status, text, extra = route(self.command, path, "HTTP/1.1",
                                    lambda: hashlib.sha256(body).hexdigest())
        self.reply(status, text, extra)
 
    def reply(self, status, text, extra):
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Alt-Svc", ALT_SVC)
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)
 
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = dispatch
 
 
class TcpServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True
 
    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ssl.SSLError, OSError)):
            super().handle_error(request, client_address)
 
 
def check_files():
    missing = [p for p in (SERVER_CERT, SERVER_KEY) if not os.path.isfile(p)]
    if missing:
        sys.exit("File not found (run ES3 once to create the certificate, or set "
                 "SERVER_CERT / SERVER_KEY):\n  " + "\n  ".join(missing))
 
 
def start_tcp():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(SERVER_CERT, SERVER_KEY)
    ctx.set_alpn_protocols(["http/1.1"])
    TcpHandler.ssl_context = ctx
    server = TcpServer((HOST, PORT), TcpHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
 
 
async def run_quic():
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    config.load_cert_chain(SERVER_CERT, SERVER_KEY)
    config.max_data = 64 * 1024 * 1024           
    config.max_stream_data = 8 * 1024 * 1024     
    await serve(HOST, PORT, configuration=config, create_protocol=H3Protocol)
    print(f"Listening: TCP {PORT} (HTTPS) and UDP {PORT} (HTTP/3)", flush=True)
    await asyncio.Event().wait()
 
 
def main():
    check_files()
    start_tcp()
    if not HAVE_AIOQUIC:
        print(f"HTTP/3 DISABLED: aioquic not installed (pip install aioquic). "
              f"Only HTTPS on TCP {PORT}.", flush=True)
        threading.Event().wait()
    try:
        asyncio.run(run_quic())
    except KeyboardInterrupt:
        pass
 
 
if __name__ == "__main__":
    main()
 