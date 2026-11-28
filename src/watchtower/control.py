"""HTTP status/control endpoint — kill-switch layer 3 and live monitoring.

Localhost only. GET /status is open (it exposes no secrets); the POST
control verbs require a bearer token when WATCHTOWER_CONTROL_TOKEN is set.
"""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ControlServer:
    def __init__(self, port: int, status_provider, on_stop, on_pause, on_resume) -> None:
        self._status_provider = status_provider
        self._on_stop = on_stop
        self._on_pause = on_pause
        self._on_resume = on_resume
        token = os.environ.get("WATCHTOWER_CONTROL_TOKEN", "")

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):  # keep stdout clean
                pass

            def _reply(self, code: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _authorised(self) -> bool:
                if not token:
                    return True
                return self.headers.get("Authorization", "") == f"Bearer {token}"

            def do_GET(self):
                if self.path == "/status":
                    self._reply(200, outer._status_provider())
                else:
                    self._reply(404, {"error": "not found"})

            def do_POST(self):
                if not self._authorised():
                    self._reply(401, {"error": "unauthorised"})
                    return
                if self.path == "/stop":
                    outer._on_stop()
                    self._reply(200, {"stopping": True})
                elif self.path == "/pause":
                    outer._on_pause()
                    self._reply(200, {"paused": True})
                elif self.path == "/resume":
                    outer._on_resume()
                    self._reply(200, {"paused": False})
                else:
                    self._reply(404, {"error": "not found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="watchtower-control", daemon=True
        )

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
