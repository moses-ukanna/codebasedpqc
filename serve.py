"""Local test server with the same headers Vercel sends. Run: python serve.py"""
import functools, http.server, os
class H(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        super().end_headers()
H.extensions_map[".wasm"] = "application/wasm"
here = os.path.dirname(os.path.abspath(__file__))
print("Serving on http://localhost:8000")
http.server.ThreadingHTTPServer(("127.0.0.1", 8000), functools.partial(H, directory=here)).serve_forever()
