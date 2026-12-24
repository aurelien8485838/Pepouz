#!/usr/bin/env python3
"""CI-only loopback HTTPS fixture server. Never serves directories or production data."""
import http.server
import pathlib
import ssl
import sys

manifest, cert, key = map(pathlib.Path, sys.argv[1:])
body = manifest.read_bytes()
if not 0 < len(body) <= 2048:
    raise ValueError("Invalid fixture size")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/manifest":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with http.server.ThreadingHTTPServer(("127.0.0.1", 18443), Handler) as server:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
