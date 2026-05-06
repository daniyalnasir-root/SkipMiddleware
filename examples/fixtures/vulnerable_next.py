"""Tiny stand-in for a Next.js app that's vulnerable to CVE-2025-29927.

Without the bypass header, /admin returns 403 (the middleware blocks).
With x-middleware-subrequest set to any of the known payload values,
the middleware short-circuits and the underlying handler returns 200.

Run with: python3 vulnerable_next.py 8765
"""
import http.server
import socketserver
import sys

BYPASS_HEADER = "x-middleware-subrequest"
KNOWN_PAYLOADS = {
    "middleware",
    "src/middleware",
    "middleware:middleware",
    "middleware:middleware:middleware:middleware:middleware",
}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path == "/healthz":
            self._reply(200, b"ok")
            return
        if self.path == "/public":
            self._reply(200, b"<html>public page</html>")
            return
        if self.path == "/admin" or self.path.startswith("/admin/"):
            payload = self.headers.get(BYPASS_HEADER, "")
            if payload in KNOWN_PAYLOADS:
                self._reply(200, b"<html>admin dashboard (bypassed)</html>")
            else:
                self._reply(403, b"forbidden")
            return
        self._reply(404, b"not found")

    def _reply(self, code, body):
        self.send_response(code)
        self.send_header("content-type", "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    with socketserver.ThreadingTCPServer(("127.0.0.1", port), Handler) as srv:
        srv.allow_reuse_address = True
        print(f"vulnerable_next listening on 127.0.0.1:{port}", flush=True)
        srv.serve_forever()


if __name__ == "__main__":
    main()
