"""Low-latency Python binary IPC client matching templates/android_ldpreload_ipc/include/protocol.h."""

from __future__ import annotations

import socket
import struct
import subprocess
from dataclasses import dataclass

REGAME_MAGIC = 0x52474D45
REGAME_VERSION = 1

MSG_HELLO = 1
MSG_PING = 2
MSG_READ = 3
MSG_RESULT = 4

_HDR_FMT = "<IBBH"
_HELLO_FMT = "<IIQ"
_REQ_FMT = "<IIQ"
_RES_FMT = "<IIQ64s"


@dataclass
class HelloInfo:
    pid: int
    profile_ok: bool
    lib_base: int


@dataclass
class ResultInfo:
    req_id: int
    status: int
    value: int
    message: str


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def forward_abstract_socket(adb: str, serial: str, socket_name: str = "regame_ipc") -> int:
    port = pick_free_port()
    subprocess.run(
        [adb, "-s", serial, "forward", f"tcp:{port}", f"localabstract:{socket_name}"],
        check=True,
        capture_output=True,
        text=True,
    )
    return port


class RegameIpcClient:
    """Synchronous binary IPC client with TCP_NODELAY enabled."""

    def __init__(self) -> None:
        self._sock: socket.socket | None = None
        self._next_id = 0
        self.hello: HelloInfo | None = None

    def connect(self, port: int, timeout_s: float = 5.0) -> HelloInfo:
        self.close()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(timeout_s)
        s.connect(("127.0.0.1", port))
        self._sock = s

        ftype, payload = self._recv_frame()
        if ftype != MSG_HELLO or len(payload) != struct.calcsize(_HELLO_FMT):
            self.close()
            raise RuntimeError("Unexpected handshake frame.")
        pid, ok, base = struct.unpack(_HELLO_FMT, payload)
        self.hello = HelloInfo(pid=pid, profile_ok=bool(ok), lib_base=base)
        return self.hello

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self.hello = None

    def _recv_exact(self, n: int) -> bytes:
        assert self._sock is not None
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Peer closed IPC socket.")
            buf.extend(chunk)
        return bytes(buf)

    def _recv_frame(self) -> tuple[int, bytes]:
        hdr = self._recv_exact(struct.calcsize(_HDR_FMT))
        magic, ver, ftype, length = struct.unpack(_HDR_FMT, hdr)
        if magic != REGAME_MAGIC or ver != REGAME_VERSION:
            raise RuntimeError(f"Invalid frame header: magic=0x{magic:x} ver={ver}")
        payload = self._recv_exact(length) if length else b""
        return ftype, payload

    def request(self, msg_type: int, arg0: int = 0, arg1: int = 0) -> ResultInfo:
        assert self._sock is not None
        self._next_id += 1
        req_id = self._next_id
        body = struct.pack(_REQ_FMT, req_id, arg0, arg1)
        hdr = struct.pack(_HDR_FMT, REGAME_MAGIC, REGAME_VERSION, msg_type, len(body))
        self._sock.sendall(hdr + body)

        ftype, payload = self._recv_frame()
        if ftype != MSG_RESULT or len(payload) != struct.calcsize(_RES_FMT):
            raise RuntimeError(f"Unexpected response frame type={ftype} len={len(payload)}")
        rid, status, val, raw_msg = struct.unpack(_RES_FMT, payload)
        msg = raw_msg.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        return ResultInfo(req_id=rid, status=status, value=val, message=msg)

    def ping(self) -> ResultInfo:
        return self.request(MSG_PING)
