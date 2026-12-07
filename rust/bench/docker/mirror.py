"""Local HTTPS mirror of the core checksums of api.wordpress.org.

wpatrol keeps the core checksums only in memory (internal/checks/core.go),
so a run without network cannot verify the core. The timed runs have no
network: this server answers /core/checksums/1.0/?version=V&locale=L from the
files saved by the warm-up (core-checksums-V-L.json in DIR) and 404 to
anything else. Usage: python3 mirror.py DIR CERT KEY
"""
import http.server
import os
import ssl
import sys
import urllib.parse

DIR, CERT, KEY = sys.argv[1:4]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        body = None
        if u.path == "/core/checksums/1.0/":
            name = "core-checksums-%s-%s.json" % (
                q.get("version", [""])[0],
                q.get("locale", [""])[0],
            )
            if "/" not in name:
                try:
                    with open(os.path.join(DIR, name), "rb") as f:
                        body = f.read()
                except OSError:
                    pass
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
