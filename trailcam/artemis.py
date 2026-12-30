"""ARTEMIS application frames: header, AES-encrypted JSON and media payloads."""

import base64
import json
import struct
from dataclasses import dataclass

from Crypto.Cipher import AES

# Fixed key in the vendor's libArLink.so; AES-128-CBC with an all-zero IV.
AES_KEY = b"xs38nul7cqf7m1va"

MAGIC = b"ARTEMIS"
HEADER = struct.Struct("<8sIII")  # magic, message type, sequence, body length

TYPE_REQUEST = 2
TYPE_RESPONSE = 3
TYPE_FILE = 5
TYPE_THUMBNAIL = 8

CHANNEL_COMMAND = 0
CHANNEL_FILE = 3
CHANNEL_THUMBNAIL = 4

MEDIA_HEADER_SIZE = 0x48
MAX_BODY = 64 * 1024 * 1024


class MediaError(Exception):
    """A photo or thumbnail arrived damaged or empty."""


@dataclass
class Frame:
    msg_type: int
    seq: int
    body: bytes


@dataclass
class MediaData:
    dir_num: int
    media_num: int
    media_id: int
    data: bytes


def encrypt_json(obj):
    plain = json.dumps(obj, separators=(",", ":")).encode()
    plain += bytes(-len(plain) % 16)
    encrypted = AES.new(AES_KEY, AES.MODE_CBC, bytes(16)).encrypt(plain)
    return base64.b64encode(encrypted) + b"\0"


def decrypt_json(body):
    encrypted = base64.b64decode(body.split(b"\0", 1)[0])
    plain = AES.new(AES_KEY, AES.MODE_CBC, bytes(16)).decrypt(encrypted)
    # The app pads with whatever was in memory after the terminating NUL.
    return json.loads(plain.split(b"\0", 1)[0])


def build_frame(msg_type, seq, body):
    return HEADER.pack(MAGIC + b"\0", msg_type, seq, len(body)) + body


class FrameParser:
    """Cuts one channel's byte stream into frames."""

    def __init__(self):
        self._buffer = bytearray()

    def feed(self, data):
        self._buffer += data
        frames = []
        while True:
            start = self._buffer.find(MAGIC)
            if start < 0:
                # Keep a possible partial magic; the rest is not frame data,
                # such as the bare "ACK" the camera sends after connecting.
                del self._buffer[: max(0, len(self._buffer) - len(MAGIC) + 1)]
                return frames
            del self._buffer[:start]
            if len(self._buffer) < HEADER.size:
                return frames
            _, msg_type, seq, length = HEADER.unpack_from(self._buffer)
            if length > MAX_BODY:
                del self._buffer[: len(MAGIC)]
                continue
            end = HEADER.size + length
            if len(self._buffer) < end:
                return frames
            frames.append(Frame(msg_type, seq, bytes(self._buffer[HEADER.size : end])))
            del self._buffer[:end]


def _media_payload(body):
    if len(body) < MEDIA_HEADER_SIZE:
        raise MediaError("media frame is too short")
    dir_num, media_num, size = struct.unpack_from("<HHI", body, 0x20)
    data = body[MEDIA_HEADER_SIZE : MEDIA_HEADER_SIZE + size]
    if size == 0:
        raise MediaError(f"camera sent no data for {dir_num:03d}/{media_num:04d}")
    if len(data) != size:
        raise MediaError(f"{dir_num:03d}/{media_num:04d}: {len(data)} of {size} bytes")
    return dir_num, media_num, data


def parse_file(body):
    """Decode a TYPE_FILE body; its header repeats the file's last 8 bytes."""
    dir_num, media_num, data = _media_payload(body)
    if data[-8:] != body[0x28:0x30]:
        raise MediaError(f"{dir_num:03d}/{media_num:04d}: check bytes do not match")
    return MediaData(dir_num, media_num, struct.unpack_from("<I", body, 0x30)[0], data)


def parse_thumbnail(body):
    dir_num, media_num, data = _media_payload(body)
    return MediaData(dir_num, media_num, struct.unpack_from("<I", body, 0x28)[0], data)
