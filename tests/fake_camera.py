"""A camera simulator on loopback.

It follows what the captures in MITM_Captures/ show and what libArLink.so expects:
in-order delivery per channel, resends until acknowledged, and closing the
connection when keep-alives go unanswered. It can also lose packets. It is no
substitute for a test against the real camera.
"""

import random
import socket
import struct
import threading
import time

from trailcam import artemis, pppp


def jpeg(size, seed):
    return b"\xff\xd8" + random.Random(seed).randbytes(size - 4) + b"\xff\xd9"


class FakeCamera:
    WINDOW = 64

    def __init__(self, photos, loss=0.0, alive_timeout=2.0, close_after=None, corrupt=()):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.photos = photos  # {media_num: jpeg}
        self.loss = loss
        self.alive_timeout = alive_timeout
        self.close_after = close_after  # drop the first connection after N downloads
        self.corrupt = set(corrupt)  # media numbers damaged on their first download
        self.random = random.Random(1)
        self.search = self._socket()
        self.sock = self._socket()
        self.search_port = self.search.getsockname()[1]
        self.commands = []
        self.connections = 0
        self.closed_by_client = False
        self.error = None
        self.running = True
        self._reset()

    @staticmethod
    def _socket():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        sock.bind(("127.0.0.1", 0))
        return sock

    def _reset(self):
        self.client = None
        self.logged_in = False
        self.rx = pppp._RxChannel()
        self.parser = artemis.FrameParser()
        self.tx_index = {}
        self.unacked = {}
        self.queue = []
        self.last_alive_ack = time.monotonic()
        self.last_alive = 0.0

    def start(self):
        self.thread.start()

    def stop(self):
        self.running = False
        self.thread.join(5)
        self.search.close()
        self.sock.close()
        if self.error:
            raise self.error

    def _run(self):
        try:
            while self.running:
                self._step()
        except Exception as error:
            self.error = error

    def _send(self, packet, lossy=True):
        if self.client and not (lossy and self.random.random() < self.loss):
            self.sock.sendto(packet, self.client)

    def _write(self, channel, data):
        for offset in range(0, len(data), 1024):
            index = self.tx_index.get(channel, 0)
            self.tx_index[channel] = (index + 1) & 0xFFFF
            packet = pppp.build_drw(channel, index, data[offset : offset + 1024])
            self.queue.append(((channel, index), packet))

    def _step(self):
        self.search.settimeout(0)
        try:
            data, addr = self.search.recvfrom(100)
            if data == bytes.fromhex("f1300000") and self.client is None:
                self.sock.sendto(pppp.build_message(pppp.MSG_PUNCH_PKT, pppp.DEFAULT_DID), addr)
        except BlockingIOError:
            pass

        self.sock.settimeout(0.002)
        for _ in range(100):
            try:
                data, addr = self.sock.recvfrom(2000)
            except (BlockingIOError, socket.timeout):
                break
            self.sock.settimeout(0)
            self._handle(*pppp.parse_message(data), addr)

        if self.client is None:
            return
        now = time.monotonic()
        if now - self.last_alive > 0.3:
            self.last_alive = now
            self._send(pppp.build_message(pppp.MSG_ALIVE))
        if now - self.last_alive_ack > self.alive_timeout:
            self._send(pppp.build_message(pppp.MSG_CLOSE), lossy=False)
            self._reset()
            return
        while self.queue and len(self.unacked) < self.WINDOW:
            key, packet = self.queue.pop(0)
            self.unacked[key] = [packet, 0.0]
        for entry in self.unacked.values():
            if now - entry[1] > 0.05:
                entry[1] = now
                self._send(entry[0])

    def _handle(self, msg_type, payload, addr):
        if msg_type == pppp.MSG_PUNCH_PKT:
            if self.client is None:
                assert payload == pppp.DEFAULT_DID
                self._reset()
                self.client = addr
                self.connections += 1
                self._send(pppp.build_message(pppp.MSG_P2P_RDY, payload), lossy=False)
                self._write(0, b"ACK")
            return
        if addr != self.client or self.random.random() < self.loss:
            return
        if msg_type == pppp.MSG_ALIVE:
            self._send(pppp.build_message(pppp.MSG_ALIVE_ACK))
        elif msg_type == pppp.MSG_ALIVE_ACK:
            self.last_alive_ack = time.monotonic()
        elif msg_type == pppp.MSG_CLOSE:
            self.closed_by_client = True
            self._reset()
        elif msg_type == pppp.MSG_DRW_ACK:
            channel, indexes = pppp.parse_drw_ack(payload)
            for index in indexes:
                self.unacked.pop((channel, index), None)
        elif msg_type == pppp.MSG_DRW:
            channel, index, data = pppp.parse_drw(payload)
            self._send(pppp.build_drw_ack(channel, [index]))
            self.rx.add(index, data)
            stream = bytes(self.rx.stream)
            self.rx.stream.clear()
            for frame in self.parser.feed(stream):
                self._command(frame)

    def _answer(self, seq, obj):
        body = artemis.encrypt_json(obj) + bytes(16)
        self._write(0, artemis.build_frame(artemis.TYPE_RESPONSE, seq, body))

    def _command(self, frame):
        command = artemis.decrypt_json(frame.body)
        cmd = command["cmdId"]
        self.commands.append(command)
        ok = {"cmdId": cmd, "result": 0, "errorMsg": "Success"}
        if cmd == 0:
            self.logged_in = command["password"] == "admin"
            self._answer(frame.seq, {**ok, "token": 4711} if self.logged_in else {**ok, "result": 254})
        elif cmd == 525:
            pass
        elif not self.logged_in or command["token"] != 4711:
            self._answer(frame.seq, {**ok, "result": 253})
        elif cmd == 512:
            # Padded so that the answer spans several packets, as on the camera.
            info = {"modelName": "KJK230", "fwVerName": "2.3.0.4", "capability": "x" * 2000}
            self._answer(frame.seq, {**info, **ok})
        elif cmd == 768:
            numbers = sorted(self.photos, reverse=True)
            start = command["pageNo"] * command["itemCntPerPage"]
            files = [
                {
                    "fileType": 0,
                    "mediaDirNum": 100,
                    "mediaNum": number,
                    "durationMs": 0,
                    "mediaId": number + 1000,
                    "mediaTime": 1766527938,
                }
                for number in numbers[start : start + command["itemCntPerPage"]]
            ]
            self._answer(frame.seq, {"mediaFiles": files, **ok, "getMediaListRet": 0})
        elif cmd == 772:
            self._answer(frame.seq, {**ok, "cmdRet": 0})
            for request in command["thumbnailReqs"]:
                number = request["mediaNum"]
                self._write(4, media_frame(8, number, jpeg(900 + number, number)))
        elif cmd == 1285:
            self._answer(frame.seq, {**ok, "cmdRet": 0})
            (request,) = command["downloadReqs"]
            number = request["mediaNum"]
            frame = media_frame(5, number, self.photos[number])
            if number in self.corrupt:
                self.corrupt.remove(number)
                frame = frame[:-1] + b"\0"
            self._write(3, frame)
            if self.close_after is not None:
                self.close_after -= 1
                if self.close_after < 0:
                    self.close_after = None
                    self._send(pppp.build_message(pppp.MSG_CLOSE), lossy=False)
                    self._reset()


def media_frame(msg_type, number, data):
    header = b"LBCS-000000-CCCJJ".ljust(32, b"\0") + struct.pack("<HHI", 100, number, len(data))
    if msg_type == 5:
        header += data[-8:]
    header += struct.pack("<I", number + 1000)
    return artemis.build_frame(msg_type, 1, header.ljust(0x48, b"\0") + data)
