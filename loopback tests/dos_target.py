"""
Tiny HTTP target for the NETSAFE DoS demo. It serves a ~12 KB body on 127.0.0.1:80,
which is the response size the MLP learned DoS Hulk from (CICIDS2017 used port 80 with
large, fast replies). `python -m http.server` won't do: it serves port 8080 and a tiny
directory listing, which the model reads as Benign.

Run it in its own terminal, as Administrator (binding port 80 needs admin on Windows):
    python dos_target.py
Leave it running, then start NETSAFE and run dos_hulk.py. Stop it with Ctrl+C.
"""
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY = b"NETSAFE-DOS-DEMO " * 768          # ~12 KB, matches the DoS Hulk response profile


# The window the server advertises in its SYN-ACK ("Init_Win_bytes_backward"). CICIDS2017's Hulk victim
# advertised a tiny window (235); the model reads anything above ~4096 as Benign. Windows uses the
# listening socket's receive buffer for this, and accepted connections inherit it.
SERVER_WINDOW = 1024


class Server(ThreadingHTTPServer):
    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SERVER_WINDOW)
        super().server_bind()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *a):            # keep the terminal quiet under a flood
        pass


if __name__ == "__main__":
    srv = Server(("127.0.0.1", 80), Handler)
    print("DoS demo target serving ~12 KB on http://127.0.0.1:80  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
