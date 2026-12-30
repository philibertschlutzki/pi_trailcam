"""CS2 "PPPP" P2P transport, the reliable-UDP layer the KJK230 speaks.

Every datagram is ``F1 <type> <length:u16be> <payload>``. Reliable data ("DRW")
carries ``D1 <channel:u8> <index:u16be>`` in front of the data. Each channel is
an independent, ordered byte stream with its own index counter. See
Protocol_analysis.md for how this was derived.
"""

import logging
import socket
import struct
import time

logger = logging.getLogger(__name__)

MSG_LAN_SEARCH = 0x30
MSG_PUNCH_PKT = 0x41
MSG_P2P_RDY = 0x42
MSG_DRW = 0xD0
MSG_DRW_ACK = 0xD1
MSG_ALIVE = 0xE0
MSG_ALIVE_ACK = 0xE1
MSG_CLOSE = 0xF0

MSG_NAMES = {
    MSG_LAN_SEARCH: "LAN_SEARCH",
    MSG_PUNCH_PKT: "PUNCH_PKT",
    MSG_P2P_RDY: "P2P_RDY",
    MSG_DRW: "DRW",
    MSG_DRW_ACK: "DRW_ACK",
    MSG_ALIVE: "ALIVE",
    MSG_ALIVE_ACK: "ALIVE_ACK",
    MSG_CLOSE: "CLOSE",
}

LAN_SEARCH_PORT = 32108
DIRECT_PORTS = (40611, 3333)
# Device id LBCS-000000-CCCJJ, the same on every capture of this camera.
DEFAULT_DID = bytes.fromhex("4c42435300000000000000004343434a4a000000")

MAX_CHUNK = 1024
MAX_ACKS_PER_PACKET = 17
TX_WINDOW = 32

ALIVE_INTERVAL = 1.0
RESEND_INTERVAL = 0.2
PEER_TIMEOUT = 10.0


class TransportError(Exception):
    """The connection to the camera could not be opened or was lost."""


def build_message(msg_type, payload=b""):
    return struct.pack(">BBH", 0xF1, msg_type, len(payload)) + payload


def parse_message(datagram):
    """Return ``(type, payload)``, or None if this is not a PPPP datagram."""
    if len(datagram) < 4 or datagram[0] != 0xF1:
        return None
    length = struct.unpack(">H", datagram[2:4])[0]
    if len(datagram) < 4 + length:
        return None
    return datagram[1], datagram[4 : 4 + length]


def build_drw(channel, index, data):
    return build_message(MSG_DRW, struct.pack(">BBH", 0xD1, channel, index) + data)


def build_drw_ack(channel, indexes):
    """The field after the channel is the *number* of acknowledged indexes."""
    header = struct.pack(">BBH", 0xD1, channel, len(indexes))
    return build_message(MSG_DRW_ACK, header + struct.pack(f">{len(indexes)}H", *indexes))


def parse_drw(payload):
    """Return ``(channel, index, data)`` of a DRW payload."""
    _, channel, index = struct.unpack(">BBH", payload[:4])
    return channel, index, payload[4:]


def parse_drw_ack(payload):
    """Return ``(channel, [index, ...])`` of a DRW_ACK payload."""
    _, channel, count = struct.unpack(">BBH", payload[:4])
    count = min(count, (len(payload) - 4) // 2)
    return channel, list(struct.unpack(f">{count}H", payload[4 : 4 + 2 * count]))


class _RxChannel:
    """Puts the packets of one channel back in order and drops duplicates."""

    def __init__(self):
        self.next_index = 0
        self.pending = {}
        self.stream = bytearray()

    def add(self, index, data):
        if (index - self.next_index) & 0xFFFF >= 0x8000:
            return  # already delivered
        self.pending[index] = data
        while self.next_index in self.pending:
            self.stream += self.pending.pop(self.next_index)
            self.next_index = (self.next_index + 1) & 0xFFFF


class PPPPSession:
    """One connection to the camera.

    There is no background thread: ``poll()`` receives, acknowledges, resends and
    keeps the connection alive, so callers must keep calling it while they wait.
    """

    def __init__(self, host, search_port=LAN_SEARCH_PORT, direct_ports=DIRECT_PORTS):
        self.host = host
        self.search_port = search_port
        self.direct_ports = direct_ports
        self.peer = None
        self.sock = None
        self._rx = {}
        self._tx_index = {}
        self._unacked = {}  # (channel, index) -> [packet, time of last send]
        self._tx_queue = []
        self._last_alive = 0.0
        self._last_rx = 0.0

    # -- connection -----------------------------------------------------------

    def connect(self, timeout=15.0):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.sock.bind(("", 0))

        start = time.monotonic()
        next_search = start
        while time.monotonic() - start < timeout:
            now = time.monotonic()
            if now >= next_search:
                next_search = now + 0.5
                self._search(direct=now - start >= 1.5)
            received = self._receive(0.1)
            if received is None:
                continue
            msg_type, _, addr = received
            if msg_type == MSG_PUNCH_PKT:
                # Echo the camera's id back to the port it answered from.
                self._send(build_message(MSG_PUNCH_PKT, received[1]), addr)
            elif msg_type == MSG_P2P_RDY:
                self.peer = addr
                self._last_rx = time.monotonic()
                self._send_alive()
                logger.info("Connected to camera at %s:%d", *addr)
                return
        self.close()
        raise TransportError(
            f"no answer from the camera at {self.host}; is the Pi on the camera's Wi-Fi?"
        )

    def _search(self, direct):
        broadcast = self.host.rsplit(".", 1)[0] + ".255"
        for address in (self.host, broadcast):
            self._send(build_message(MSG_LAN_SEARCH), (address, self.search_port))
        if direct:
            for port in self.direct_ports:
                self._send(build_message(MSG_PUNCH_PKT, DEFAULT_DID), (self.host, port))

    def close(self):
        if self.sock is None:
            return
        if self.peer is not None:
            for _ in range(3):
                self._send(build_message(MSG_CLOSE), self.peer)
        self.sock.close()
        self.sock = None
        self.peer = None

    # -- data -----------------------------------------------------------------

    def send(self, channel, data):
        """Queue ``data`` on a channel; ``poll()`` resends it until acknowledged."""
        for offset in range(0, len(data), MAX_CHUNK):
            index = self._tx_index.get(channel, 0)
            self._tx_index[channel] = (index + 1) & 0xFFFF
            packet = build_drw(channel, index, data[offset : offset + MAX_CHUNK])
            self._tx_queue.append(((channel, index), packet))
        self._flush_queue()

    @property
    def all_sent(self):
        """True once the camera has acknowledged everything sent so far."""
        return not self._tx_queue and not self._unacked

    def read(self, channel):
        """Take everything received in order on a channel so far."""
        rx = self._rx.get(channel)
        if rx is None or not rx.stream:
            return b""
        data = bytes(rx.stream)
        rx.stream.clear()
        return data

    def poll(self, timeout=0.05):
        """Process incoming packets for up to ``timeout`` seconds."""
        if self.sock is None:
            raise TransportError("connection is closed")
        acks = {}
        received = self._receive(timeout)
        # Handle everything already queued, but stay responsive under load.
        for _ in range(256):
            if received is None:
                break
            msg_type, payload, addr = received
            if addr == self.peer:
                self._last_rx = time.monotonic()
                self._handle(msg_type, payload, acks)
            received = self._receive(0)
        for channel, indexes in acks.items():
            self._send_acks(channel, indexes)

        now = time.monotonic()
        if now - self._last_rx > PEER_TIMEOUT:
            raise TransportError("the camera stopped answering")
        if now - self._last_alive >= ALIVE_INTERVAL:
            self._send_alive()
        for entry in self._unacked.values():
            if now - entry[1] >= RESEND_INTERVAL:
                entry[1] = now
                self._send(entry[0], self.peer)
        self._flush_queue()

    def _handle(self, msg_type, payload, acks):
        if msg_type == MSG_DRW and len(payload) >= 4:
            channel, index, data = parse_drw(payload)
            pending_acks = acks.setdefault(channel, [])
            # Repeats are acknowledged again, their first ack may have been lost.
            pending_acks.append(index)
            self._rx.setdefault(channel, _RxChannel()).add(index, data)
            if len(pending_acks) >= MAX_ACKS_PER_PACKET:
                self._send_acks(channel, pending_acks)
                pending_acks.clear()
        elif msg_type == MSG_DRW_ACK and len(payload) >= 4:
            channel, indexes = parse_drw_ack(payload)
            for index in indexes:
                self._unacked.pop((channel, index), None)
        elif msg_type == MSG_ALIVE:
            self._send(build_message(MSG_ALIVE_ACK), self.peer)
        elif msg_type == MSG_P2P_RDY:
            self._send_alive()
        elif msg_type == MSG_CLOSE:
            raise TransportError("the camera closed the connection")

    def _send_acks(self, channel, indexes):
        for start in range(0, len(indexes), MAX_ACKS_PER_PACKET):
            packet = build_drw_ack(channel, indexes[start : start + MAX_ACKS_PER_PACKET])
            self._send(packet, self.peer)

    def _flush_queue(self):
        while self._tx_queue and len(self._unacked) < TX_WINDOW:
            key, packet = self._tx_queue.pop(0)
            self._unacked[key] = [packet, time.monotonic()]
            self._send(packet, self.peer)

    def _send_alive(self):
        self._last_alive = time.monotonic()
        self._send(build_message(MSG_ALIVE), self.peer)

    # -- socket ---------------------------------------------------------------

    def _send(self, packet, addr):
        self._log("TX", packet, addr)
        try:
            self.sock.sendto(packet, addr)
        except OSError as error:
            # Wi-Fi may be briefly down; resends and the peer timeout cover it.
            logger.debug("send to %s failed: %s", addr, error)

    def _receive(self, timeout):
        """Return the next ``(type, payload, addr)`` from the camera, or None."""
        deadline = time.monotonic() + timeout
        while True:
            self.sock.settimeout(max(0.0, deadline - time.monotonic()))
            try:
                datagram, addr = self.sock.recvfrom(65535)
            except (BlockingIOError, socket.timeout):
                return None
            except OSError as error:
                logger.debug("receive failed: %s", error)
                time.sleep(0.01)
                return None
            message = parse_message(datagram)
            if message is not None and addr[0] == self.host:
                self._log("RX", datagram, addr)
                return message[0], message[1], addr

    @staticmethod
    def _log(direction, packet, addr):
        if logger.isEnabledFor(logging.DEBUG):
            name = MSG_NAMES.get(packet[1], f"0x{packet[1]:02x}")
            logger.debug(
                "%s %s:%d %s len=%d %s", direction, *addr, name, len(packet), packet[:48].hex()
            )
