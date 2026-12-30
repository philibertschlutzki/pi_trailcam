"""High-level camera API: log in, list media, download photos and thumbnails."""

import binascii
import calendar
import logging
import subprocess
import time
from dataclasses import dataclass

from . import artemis
from .pppp import PPPPSession, TransportError

logger = logging.getLogger(__name__)

CMD_LOGIN = 0
CMD_DEVICE_INFO = 512
CMD_HEARTBEAT = 525
CMD_MEDIA_LIST = 768
CMD_THUMBNAILS = 772
CMD_FILE_DOWNLOAD = 1285

FILE_TYPE_PHOTO = 0

HEARTBEAT_INTERVAL = 3.0
FIRST_HEARTBEAT_SEQ = 0x10001
PAGE_SIZE = 45


class CameraError(Exception):
    """The camera rejected a command or did not deliver what was asked for."""


@dataclass(frozen=True)
class MediaItem:
    file_type: int
    dir_num: int
    media_num: int
    media_id: int
    media_time: int

    @property
    def is_photo(self):
        return self.file_type == FILE_TYPE_PHOTO

    @property
    def filename(self):
        # The camera stores local wall-clock time as if it were UTC.
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(self.media_time))
        return f"{self.dir_num:03d}_{self.media_num:04d}_{stamp}.jpg"

    def request(self):
        return {
            "fileType": self.file_type,
            "dirNum": self.dir_num,
            "mediaNum": self.media_num,
        }


def camera_time():
    """Local wall-clock time as an epoch value, which is what the app sends."""
    return calendar.timegm(time.localtime())


def clock_is_synchronized():
    """Whether this computer's clock was set from the network.

    A Raspberry Pi without a clock battery can be far off when it starts offline.
    """
    try:
        result = subprocess.run(
            ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.stdout.strip() == "yes"


class Camera:
    def __init__(self, session: PPPPSession):
        self.session = session
        self.token = None
        self._seq = 0
        self._heartbeat_seq = FIRST_HEARTBEAT_SEQ
        self._last_heartbeat = 0.0
        self._parsers = {}
        self._responses = {}
        self._media = []

    # -- commands -------------------------------------------------------------

    def login(self, user="admin", password="admin"):
        command = {
            "cmdId": CMD_LOGIN,
            "usrName": user,
            "password": password,
            "needVideo": 0,
            "needAudio": 0,
            "supportHeartBeat": True,
        }
        # The camera sets its clock from utcTime and keeps it if the field is missing.
        if clock_is_synchronized():
            command["utcTime"] = camera_time()
        info = self._command(command)
        if "token" not in info:
            raise CameraError(f"login answer has no token: {info}")
        self.token = info["token"]
        self._settle()
        logger.info("Logged in, battery %s%%", info.get("bat_percent", "?"))
        return info

    def _settle(self, timeout=5.0):
        """Get one heartbeat acknowledged before the first command.

        A related camera (TC100) goes silent when commands follow the login too
        early; see issue #198.
        """
        self._last_heartbeat = float("-inf")
        deadline = time.monotonic() + timeout
        self._pump()
        while not self.session.all_sent and time.monotonic() < deadline:
            self._pump()

    def device_info(self):
        return self._command({"cmdId": CMD_DEVICE_INFO})

    def list_media(self):
        """Return every item on the memory card, newest first."""
        items = {}
        page = 0
        while True:
            answer = self._command(
                {"cmdId": CMD_MEDIA_LIST, "itemCntPerPage": PAGE_SIZE, "pageNo": page}
            )
            if answer.get("getMediaListRet", 0) != 0:
                raise CameraError(f"media list failed: {answer}")
            files = answer.get("mediaFiles") or []
            known = len(items)
            for entry in files:
                item = MediaItem(
                    entry["fileType"],
                    entry["mediaDirNum"],
                    entry["mediaNum"],
                    entry.get("mediaId", 0),
                    entry.get("mediaTime", 0),
                )
                items[(item.file_type, item.dir_num, item.media_num)] = item
            if len(files) < PAGE_SIZE or len(items) == known:
                return list(items.values())
            page += 1

    def download(self, item, timeout=20.0):
        """Download one original photo. ``timeout`` counts from the last progress."""
        self._media.clear()
        self._command({"cmdId": CMD_FILE_DOWNLOAD, "downloadReqs": [item.request()]})
        for media in self._receive_media(artemis.TYPE_FILE, timeout):
            if (media.dir_num, media.media_num) == (item.dir_num, item.media_num):
                return media.data
        raise CameraError(f"timed out downloading {item.filename}")

    def thumbnails(self, items, timeout=10.0):
        """Yield ``(item, jpeg)`` for each preview the camera delivers."""
        for start in range(0, len(items), PAGE_SIZE):
            batch = items[start : start + PAGE_SIZE]
            wanted = {(item.dir_num, item.media_num): item for item in batch}
            self._media.clear()
            self._command(
                {"cmdId": CMD_THUMBNAILS, "thumbnailReqs": [item.request() for item in batch]}
            )
            for media in self._receive_media(artemis.TYPE_THUMBNAIL, timeout):
                item = wanted.pop((media.dir_num, media.media_num), None)
                if item is not None:
                    yield item, media.data
                if not wanted:
                    break

    # -- plumbing -------------------------------------------------------------

    def _command(self, command, timeout=15.0):
        if self.token is not None:
            command = {**command, "token": self.token}
        self._seq += 1
        seq = self._seq
        self._send(seq, command)
        deadline = time.monotonic() + timeout
        while seq not in self._responses:
            if time.monotonic() > deadline:
                raise CameraError(f"no answer to command {command['cmdId']}")
            self._pump()
        answer = self._responses.pop(seq)
        if answer.get("result", 0) != 0 or answer.get("cmdRet", 0) != 0:
            raise CameraError(f"command {command['cmdId']} failed: {answer}")
        return answer

    def _receive_media(self, frame_type, timeout):
        """Yield media frames until nothing arrives for ``timeout`` seconds."""
        last_progress = time.monotonic()
        while time.monotonic() - last_progress < timeout:
            while self._media:
                frame = self._media.pop(0)
                if frame.msg_type != frame_type:
                    continue
                if frame_type == artemis.TYPE_FILE:
                    yield artemis.parse_file(frame.body)
                else:
                    try:
                        yield artemis.parse_thumbnail(frame.body)
                    except artemis.MediaError as error:
                        logger.warning("Skipping thumbnail: %s", error)
                last_progress = time.monotonic()
            if self._pump():
                last_progress = time.monotonic()

    def _send(self, seq, command):
        body = artemis.encrypt_json(command)
        frame = artemis.build_frame(artemis.TYPE_REQUEST, seq, body)
        self.session.send(artemis.CHANNEL_COMMAND, frame)

    def _pump(self):
        """Run the connection for a moment; return True if media data arrived."""
        now = time.monotonic()
        if self.token is not None and now - self._last_heartbeat >= HEARTBEAT_INTERVAL:
            self._last_heartbeat = now
            self._send(self._heartbeat_seq, {"cmdId": CMD_HEARTBEAT})
            self._heartbeat_seq += 1

        self.session.poll()

        for frame in self._frames(artemis.CHANNEL_COMMAND)[1]:
            if frame.msg_type != artemis.TYPE_RESPONSE:
                continue
            try:
                self._responses[frame.seq] = artemis.decrypt_json(frame.body)
            except (ValueError, binascii.Error) as error:
                logger.warning("Unreadable answer to command %d: %s", frame.seq, error)
        progress = False
        for channel in (artemis.CHANNEL_FILE, artemis.CHANNEL_THUMBNAIL):
            received, frames = self._frames(channel)
            progress = progress or received
            self._media += frames
        return progress

    def _frames(self, channel):
        data = self.session.read(channel)
        parser = self._parsers.setdefault(channel, artemis.FrameParser())
        return bool(data), parser.feed(data) if data else []


__all__ = ["Camera", "CameraError", "MediaItem", "TransportError"]
