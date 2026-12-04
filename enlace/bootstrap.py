"""Nó de arranque (RF3). Só anuncia endereços: não é âncora de confiança (A3).

API HTTP mínima:
    POST /announce   {"name", "host", "port", "ik"}  -> regista/atualiza
    GET  /peers      -> lista de anúncios
TODO: anúncios assinados pela IK do nó; modo --malicious para o ensaio D3.
"""
import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_peers: dict[str, dict] = {}
_lock = threading.Lock()
MAX_BODY = 4096


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/peers":
            with _lock:
                self._send(200, list(_peers.values()))
        elif self.path == "/healthz":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/announce":
            return self._send(404, {"error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        if not 0 < length <= MAX_BODY:
            return self._send(400, {"error": "bad length"})
        try:
            ann = json.loads(self.rfile.read(length))
            entry = {k: ann[k] for k in ("name", "host", "port", "ik")}
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": "bad announcement"})
        with _lock:
            _peers[entry["name"]] = entry
        self._send(200, {"ok": True})


def main() -> None:
    ap = argparse.ArgumentParser(description="Enlace - nó de arranque")
    ap.add_argument("--port", type=int, default=9000)
    args = ap.parse_args()
    print(f"[bootstrap] a escutar em :{args.port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
