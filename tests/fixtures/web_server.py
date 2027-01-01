#!/usr/bin/env python3
"""A local web server for the web_fetch / web_search tests: an HTML page,
redirects, a PNG, plain text, and a SearXNG-style /search JSON endpoint,
plus release downloads for `oi update`.
Prints its port on stdout, then serves until killed."""
import base64, http.server, json, socketserver, sys, urllib.parse

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEUlEQVR4nGP4z8DwH4QZYAwAR8oH+WdZbrcAAAAASUVORK5CYII=")
PAGE = b"""<!doctype html><html><head><title>Fixture Page</title><style>.x{}</style><script>var leaked=1</script></head>
<body><nav><a href="/other">Other</a></nav><h1>Main Heading</h1><p>Hello <b>web</b> &amp; friends.</p>
<ul><li>first</li><li>second</li></ul><pre><code class="language-zig">const x = 1;</code></pre></body></html>"""

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, ctype, body, extra=()):
        self.send_response(code)
        self.send_header("content-type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == "/page":
            return self.send(200, "text/html; charset=utf-8", PAGE)
        if u.path == "/moved":
            return self.send(302, "text/plain", b"", [("location", "/page")])
        # releases, sent on twice like GitHub's: to the tag, then to a CDN
        if u.path == "/releases/latest/download/latest.json":
            return self.send(302, "text/html", b"", [("location", "/releases/download/v9.8.7/latest.json")])
        if u.path == "/releases/download/v9.8.7/latest.json":
            return self.send(302, "text/html", b"", [("location", "http://%s/cdn/latest?sig=a%%2Bb" % self.headers["host"])])
        if u.path == "/cdn/latest" and u.query == "sig=a%2Bb":
            return self.send(200, "application/octet-stream", b'{"version":"9.8.7"}')
        if u.path == "/loop/latest/download/latest.json":
            return self.send(302, "text/html", b"", [("location", self.path)])
        if u.path == "/logo.png":
            return self.send(200, "image/png", PNG)
        if u.path == "/echo-auth":
            return self.send(200, "text/plain", ("auth=" + self.headers.get("authorization", "")).encode())
        if u.path == "/long.txt":
            return self.send(200, "text/plain", ("line\n" * 20000).encode())
        if u.path == "/search":
            q = urllib.parse.parse_qs(u.query).get("q", [""])[0]
            res = {"results": [
                {"title": "Zig Language", "url": "https://ziglang.org/", "content": "result for " + q},
                {"title": "Blocked", "url": "https://blocked.example/", "content": "nope"},
            ]}
            return self.send(200, "application/json", json.dumps(res).encode())
        return self.send(404, "text/plain", b"not found")

class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

srv = S(("127.0.0.1", 0), H)
print(srv.server_address[1], flush=True)
srv.serve_forever()
