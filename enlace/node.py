"""Processo de um nó: anuncia-se no bootstrap e serve a GUI.

Por agora a GUI é uma página provisória com a lista de pares descobertos.
TODO: protocolo P2P em TCP (porta --p2p-port), GUI real (RF8).
"""
import argparse
import html
import json
import os
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def fetch_peers(bootstrap: str) -> list[dict]:
    try:
        with urllib.request.urlopen(f"{bootstrap}/peers", timeout=2) as r:
            return json.load(r)
    except OSError:
        return []


def announce_loop(args) -> None:
    ann = {"name": args.name, "host": args.advertise, "port": args.p2p_port, "ik": "TODO"}
    data = json.dumps(ann).encode()
    while True:
        try:
            req = urllib.request.Request(f"{args.bootstrap}/announce", data=data,
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=2).close()
        except OSError as e:
            print(f"[{args.name}] bootstrap indisponível: {e}", flush=True)
        time.sleep(10)


def make_handler(args):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/healthz":
                body = b'{"ok": true}'
                ctype = "application/json"
            else:
                rows = "".join(
                    f"<li>{html.escape(str(p['name']))} &mdash; "
                    f"{html.escape(str(p['host']))}:{html.escape(str(p['port']))}</li>"
                    for p in fetch_peers(args.bootstrap) if p.get("name") != args.name)
                body = (f"<!doctype html><meta charset=utf-8><title>Enlace - {html.escape(args.name)}</title>"
                        f"<h1>Enlace &middot; {html.escape(args.name)}</h1>"
                        f"<p>GUI provisória. Pares anunciados no bootstrap:</p><ul>{rows or '<li>(nenhum)</li>'}</ul>"
                        ).encode()
                ctype = "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    return Handler


def main() -> None:
    ap = argparse.ArgumentParser(description="Enlace - nó")
    ap.add_argument("--name", default=os.environ.get("NODE_NAME", "node"))
    ap.add_argument("--bootstrap", default=os.environ.get("BOOTSTRAP", "http://bootstrap:9000"))
    ap.add_argument("--advertise", default=os.environ.get("ADVERTISE", ""),
                    help="endereço anunciado aos pares (por omissão, o nome do nó)")
    ap.add_argument("--gui-port", type=int, default=8080)
    ap.add_argument("--p2p-port", type=int, default=7000)
    ap.add_argument("--data", default=os.environ.get("DATA_DIR", "/data"))
    args = ap.parse_args()
    args.advertise = args.advertise or args.name
    threading.Thread(target=announce_loop, args=(args,), daemon=True).start()
    print(f"[{args.name}] GUI em :{args.gui_port}, P2P em :{args.p2p_port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", args.gui_port), make_handler(args)).serve_forever()


if __name__ == "__main__":
    main()
