"""First-request gate: lets Nginx ask, before it proxies a request, whether
Suricata has already flagged that request.

Without the gate Suricata only watches traffic: the request that raises the
alert has already reached the real web by the time the Decision Engine updates
the Nginx map. With the gate, Nginx holds a risky request for a short time
(`auth_request`) and asks this endpoint. The Decision Engine records every
decision it makes under the TCP connection Suricata saw (client IP and port, or
127.0.0.2 and the edge port on the HTTPS inspection hop). If that connection
got a redirect_web decision within the wait, the answer is "honeypot" and Nginx
sends this same request to the honeypot; otherwise "real".

    GET /check
    X-Trap-Flow:   "<ip> <port>" of the TCP connection Suricata inspects
    X-Trap-Client: client IP (also matched, for decisions made a moment ago)
    -> 204, X-Trap-Verdict: honeypot | real, X-Trap-Gate-Ms: <waited>

The gate never blocks: when it is down or slow, Nginx falls back to the normal
route (fail open), and the engine still redirects the source afterwards.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import threading
import time

KEEP_SECONDS = 120.0
# Requests held at the same time. Over the per-client cap the request goes to
# the honeypot (one address holding many risky requests open is itself an
# attack on the gate); over the total cap the gate answers at once (fail open)
# so a flood cannot make the real site slow for everyone.
MAX_PER_CLIENT = 8
MAX_WAITING = 256


def flow_key(ip: str, port) -> tuple[str, int] | None:
    try:
        return str(ipaddress.ip_address(str(ip).strip())), int(port)
    except (TypeError, ValueError):
        return None


class Gate:
    def __init__(self, wait_seconds: float = 0.2, redirect_seconds: float = 1800.0, clock=time.monotonic,
                 max_per_client: int = MAX_PER_CLIENT, max_waiting: int = MAX_WAITING):
        self.max_per_client, self.max_waiting = max_per_client, max_waiting
        self.waiting: dict[str, int] = {}
        self.wait_seconds = wait_seconds
        self.redirect_seconds = redirect_seconds
        self.clock = clock
        self.flows: dict[tuple[str, int], tuple[str, float]] = {}
        self.clients: dict[str, float] = {}
        self.changed = threading.Condition()

    def record(self, flow: tuple[str, int] | None, client_ip: str, action: str) -> None:
        """Called by the Decision Engine for every decision on a client request."""
        now = self.clock()
        with self.changed:
            if flow is not None:
                previous = self.flows.get(flow)
                # A redirect on the connection is never downgraded by a later, weaker alert.
                if previous is None or not previous[0].startswith("redirect_") or action.startswith("redirect_"):
                    self.flows[flow] = (action, now)
            if action == "redirect_web":
                self.clients[client_ip] = now
            self._prune(now)
            self.changed.notify_all()

    def release(self, client_ip: str) -> None:
        """Forget every redirect for this address (operator released it)."""
        with self.changed:
            self.clients.pop(client_ip, None)
            self.flows = {k: v for k, v in self.flows.items() if k[0] != client_ip}

    def _prune(self, now: float) -> None:
        if len(self.flows) > 50000 or len(self.flows) % 512 == 0:
            self.flows = {k: v for k, v in self.flows.items() if now - v[1] <= KEEP_SECONDS}
            self.clients = {k: v for k, v in self.clients.items() if now - v <= self.redirect_seconds}

    def _verdict(self, flow, client_ip: str, now: float) -> str | None:
        entry = self.flows.get(flow) if flow else None
        if entry and entry[0] == "redirect_web":
            return "honeypot"
        seen = self.clients.get(client_ip)
        if seen is not None and now - seen <= self.redirect_seconds:
            return "honeypot"  # decided a moment ago; the Nginx map may not be reloaded yet
        return None

    def check(self, flow, client_ip: str) -> tuple[str, float]:
        """Wait up to wait_seconds for a redirect decision on this request."""
        start = self.clock()
        deadline = start + self.wait_seconds
        with self.changed:
            verdict = self._verdict(flow, client_ip, start)
            if verdict:
                return verdict, 0.0
            if self.waiting.get(client_ip, 0) >= self.max_per_client:
                return "honeypot", 0.0
            if sum(self.waiting.values()) >= self.max_waiting:
                return "real", 0.0
            self.waiting[client_ip] = self.waiting.get(client_ip, 0) + 1
            try:
                while True:
                    now = self.clock()
                    verdict = self._verdict(flow, client_ip, now)
                    if verdict:
                        return verdict, now - start
                    if now >= deadline:
                        return "real", now - start
                    self.changed.wait(deadline - now)
            finally:
                self.waiting[client_ip] -= 1
                if not self.waiting[client_ip]:
                    del self.waiting[client_ip]


def make_handler(gate: Gate):
    class Handler(BaseHTTPRequestHandler):
        server_version = "trap-gate"
        sys_version = ""

        def do_GET(self):  # noqa: N802 (http.server API)
            if self.path.split("?", 1)[0] != "/check":
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            parts = (self.headers.get("X-Trap-Flow") or "").split()
            flow = flow_key(parts[0], parts[1]) if len(parts) == 2 else None
            client = (self.headers.get("X-Trap-Client") or "").strip()
            client = str(ipaddress.ip_address(client)) if flow_key(client, 0) else ""
            verdict, waited = gate.check(flow, client)
            self.send_response(204)
            self.send_header("X-Trap-Verdict", verdict)
            self.send_header("X-Trap-Gate-Ms", str(int(waited * 1000)))
            self.end_headers()

        def log_message(self, *_):
            return

    return Handler


def serve(gate: Gate, host: str, port: int) -> ThreadingHTTPServer:
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("gate must listen on loopback")
    server = ThreadingHTTPServer((host, port), make_handler(gate))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, name="trap-gate", daemon=True).start()
    return server
