#!/usr/bin/env python3
"""Disposable stand-in for GitHub Releases, for a rehearsal on an emulator only.

Serves whatever the file STATE describes: {"status":404} or {"version","apk","digest"}.
"""
import http.server
import json
import pathlib
import ssl
import sys

state, cert, key = map(pathlib.Path, sys.argv[1:4])
REPO = "/aurelien8485838/Pepouz/releases/download/"


class Host(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, code, body=b"", **headers):
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        s = json.loads(state.read_text())
        name = self.headers.get("Host", "")
        print("REQUETE", name + self.path, flush=True)
        if name == "api.github.com":
            if s.get("status"):
                return self.reply(s["status"], b"{}")
            tag = "v" + s["version"]
            apk = pathlib.Path(s["apk"])
            return self.reply(200, json.dumps({"tag_name": tag, "draft": False, "prerelease": False, "assets": [{
                "name": "Pepouz.apk", "state": "uploaded", "size": apk.stat().st_size, "digest": "sha256:" + s["digest"],
                "browser_download_url": "https://github.com" + REPO + tag + "/Pepouz.apk"}]}).encode(),
                Content_Type="application/json")
        if name == "pepouz-menaces.pages.dev":
            # The signed threat list of a rehearsal: a folder beside the state file.
            wanted = state.parent / "menaces" / pathlib.PurePosixPath(self.path).name
            return self.reply(200, wanted.read_bytes(), Content_Type="text/plain; charset=utf-8") if wanted.is_file() else self.reply(404)
        if name == "github.com" and self.path.startswith(REPO):
            return self.reply(302, Location="https://release-assets.githubusercontent.com/github-production-release-asset/essai")
        if name == "release-assets.githubusercontent.com":
            return self.reply(200, pathlib.Path(s["apk"]).read_bytes(), Content_Type="application/octet-stream")
        return self.reply(404)

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Host)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
