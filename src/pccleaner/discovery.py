"""UDP broadcast discovery (0.2.2): the phone finds the PC with no IP.

User real test after the 0.2.1 update: phone said "PC unreachable:
failed to connect to /192.168.3.104 (port 8765)", Reconnecting
forever, pairing screen "could not reach PC". Even when the server
IS listening, a changed IP / stale saved address strands the phone.
Subnet scan (0.2.0) only ran for an already-paired phone and took
seconds of TCP probes.

Now the server also answers UDP broadcast on the same port number:
  phone -> broadcast "WINCARE_DISCOVER v1"  (no secret, no token)
  PC    -> unicast JSON identity {server, version, pc_id, hostname,
           lan_ip, port}  (same public identity as GET /api/identity)
The phone matches pc_id (when it has one) and still proves pairing
with its token over HTTP before trusting the address, so discovery
cannot be used to spray tokens or impersonate the PC. On the
pairing screen (no token yet) it simply fills in the found PC's
address — the 6-digit code is still required to pair.
"""
from __future__ import annotations

import json
import socket
import threading

DISCOVER_MAGIC = b"WINCARE_DISCOVER v1"
REPLY_MAGIC = "WINCARE_HERE v1"


def _disable_udp_connreset(sock) -> None:
    """Windows SIO_UDP_CONNRESET off: stop ICMP-unreachable from
    poisoning later recvfrom calls with WinError 10054."""
    try:
        import struct
        SIO_UDP_CONNRESET = 0x9800000C
        sock.ioctl(SIO_UDP_CONNRESET, struct.pack("I", 0))
    except Exception:
        pass  # non-Windows / unsupported: recv loop also guards


def discovery_reply(identity: dict) -> bytes:
    payload = dict(identity)
    payload["magic"] = REPLY_MAGIC
    return json.dumps(payload).encode("utf-8")


def parse_discovery_reply(data: bytes) -> dict | None:
    """Pure parser (unit-tested): a valid reply or None."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("magic") != REPLY_MAGIC or obj.get("server") != "wincare":
        return None
    if not obj.get("lan_ip") or not obj.get("port"):
        return None
    return obj


class DiscoveryResponder:
    """Answers broadcast discovery probes while the server runs.
    Best-effort: if the UDP port cannot be bound (another process),
    TCP remote still works — discovery failure must never take the
    server down with it."""

    def __init__(self, port: int, identity_fn) -> None:
        self.port = int(port)
        self._identity_fn = identity_fn
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.bound = False
        self.error = ""

    def start(self) -> bool:
        if self._thread is not None:
            return self.bound
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            except OSError:
                pass
            _disable_udp_connreset(sock)
            sock.bind(("0.0.0.0", self.port))
            sock.settimeout(0.5)
        except OSError as exc:
            self.error = str(exc)
            sock.close()
            return False
        self._sock = sock
        self.bound = True
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._serve, daemon=True, name="wincare-discovery")
        self._thread.start()
        return True

    def _serve(self) -> None:
        sock = self._sock
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except ConnectionResetError:
                # Windows (WinError 10054): a previous reply went to
                # a probe socket that had already closed, ICMP port
                # unreachable comes back and the NEXT recvfrom
                # raises. That killed the responder on Windows CI
                # (run 50507352685) — it is not fatal, keep serving.
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            if data.strip() != DISCOVER_MAGIC:
                continue
            try:
                sock.sendto(discovery_reply(self._identity_fn()), addr)
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._thread = None
        self.bound = False


def discover_pc(port: int = 8765, timeout_s: float = 2.0,
                broadcast_addrs: tuple[str, ...] = ("255.255.255.255",),
                ) -> dict | None:
    """Client side (tests / diagnostics): broadcast a probe and
    return the first valid identity reply, or None. Probes are
    re-sent until the deadline (a single UDP packet is easily lost
    while the responder thread is still starting, especially on
    Windows), and WinError 10054 resets are survived."""
    import time as _time
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deadline = _time.monotonic() + max(0.1, timeout_s)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        _disable_udp_connreset(sock)
        next_probe = 0.0
        while _time.monotonic() < deadline:
            now = _time.monotonic()
            if now >= next_probe:
                for addr in broadcast_addrs:
                    try:
                        sock.sendto(DISCOVER_MAGIC, (addr, int(port)))
                    except OSError:
                        pass
                next_probe = now + 0.3
            sock.settimeout(max(0.05, min(0.3, deadline - now)))
            try:
                data, _addr = sock.recvfrom(4096)
            except (socket.timeout, ConnectionResetError):
                continue
            reply = parse_discovery_reply(data)
            if reply is not None:
                return reply
        return None
    except OSError:
        return None
    finally:
        sock.close()
