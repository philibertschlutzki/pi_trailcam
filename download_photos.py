#!/usr/bin/env python3
"""Download the photos of a KJK230 trail camera to this Raspberry Pi."""

import argparse
import logging
import os
import sys
import time
from pathlib import Path

from trailcam.artemis import MediaError
from trailcam.camera import Camera, CameraError
from trailcam.pppp import PPPPSession, TransportError
from trailcam.wakeup import current_connection, join_wifi, restore_connection, wake_camera

logger = logging.getLogger("download_photos")

DEFAULT_HOST = "192.168.43.1"
DEFAULT_BLE_MAC = "C6:1E:0D:E0:32:E8"
DEFAULT_SSID = "KJK_E0FF"
DEFAULT_PASSWORD = "85087127"
MAX_FAILED_CONNECTIONS = 3


def save(path, data):
    """Write through a temporary file so an aborted run leaves no half photo."""
    partial = path.with_name(path.name + ".part")
    partial.write_bytes(data)
    os.replace(partial, path)


class Downloader:
    def __init__(self, args):
        self.args = args
        self.output = Path(args.output)
        self.saved = 0
        self.failed = set()

    def run(self):
        """Reconnect after errors; photos that are already on disk are skipped."""
        failures = 0
        while True:
            before = self.saved
            session = PPPPSession(self.args.host)
            try:
                session.connect()
                camera = Camera(session)
                camera.login(password=self.args.camera_password)
                self.transfer(camera)
                return not self.failed
            except (TransportError, CameraError) as error:
                failures = 1 if self.saved > before else failures + 1
                logger.warning("%s (attempt %d of %d)", error, failures, MAX_FAILED_CONNECTIONS)
                if failures >= MAX_FAILED_CONNECTIONS:
                    return False
                time.sleep(2)
            finally:
                session.close()

    def transfer(self, camera):
        info = camera.device_info()  # the app also asks for this before the list
        logger.info("Camera %s, firmware %s", info.get("modelName"), info.get("fwVerName"))
        media = camera.list_media()
        photos = [item for item in media if item.is_photo]
        logger.info("%d photos and %d videos on the card", len(photos), len(media) - len(photos))
        if self.args.limit is not None:
            photos = photos[: self.args.limit]
        if self.args.list:
            for item in photos:
                print(item.filename)
            return

        target = self.output / "thumbnails" if self.args.thumbnails else self.output
        target.mkdir(parents=True, exist_ok=True)
        missing = [item for item in photos if not (target / item.filename).exists()]
        logger.info("%d of %d photos still to download", len(missing), len(photos))
        if self.args.thumbnails:
            self.failed = {item.filename for item in missing}
            for item, data in camera.thumbnails(missing):
                try:
                    self.store(target, item, data)
                    self.failed.discard(item.filename)
                except MediaError as error:
                    logger.warning("%s", error)
        else:
            for item in missing:
                self.download(camera, target, item)
        for name in sorted(self.failed):
            logger.error("Not downloaded: %s", name)

    def download(self, camera, target, item):
        for _ in range(2):
            try:
                self.store(target, item, camera.download(item))
                self.failed.discard(item.filename)
                return
            except (MediaError, CameraError) as error:
                logger.warning("%s", error)
        self.failed.add(item.filename)

    def store(self, target, item, data):
        # Some cameras may pad the file, so the end marker need not be the last bytes.
        if not data.startswith(b"\xff\xd8") or b"\xff\xd9" not in data[-65536:]:
            raise MediaError(f"{item.filename} is not a complete JPEG")
        save(target / item.filename, data)
        self.saved += 1
        logger.info("Saved %s (%d KB)", item.filename, len(data) // 1024)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-o", "--output", default="downloads", help="target folder")
    parser.add_argument("--limit", type=int, help="only the newest N photos")
    parser.add_argument("--list", action="store_true", help="only print the photos")
    parser.add_argument("--thumbnails", action="store_true", help="previews, not originals")
    parser.add_argument("--ble", action="store_true", help="wake the camera over Bluetooth")
    parser.add_argument("--ble-mac", default=DEFAULT_BLE_MAC)
    parser.add_argument("--wifi", action="store_true", help="join the camera's Wi-Fi with nmcli")
    parser.add_argument("--ssid", help="default: as reported over Bluetooth, or " + DEFAULT_SSID)
    parser.add_argument("--wifi-password")
    parser.add_argument("--interface", default="wlan0")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--camera-password", default="admin", help="app access password")
    parser.add_argument("--debug", action="store_true", help="log packets to trailcam_debug.log")
    return parser.parse_args(argv)


def setup_logging(debug):
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    handlers = [console]
    if debug:
        handlers.append(logging.FileHandler("trailcam_debug.log", mode="w"))
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )


def main(argv=None):
    args = parse_args(argv)
    setup_logging(args.debug)

    ssid, password = DEFAULT_SSID, DEFAULT_PASSWORD
    if args.ble:
        # On failure carry on: the hotspot may already be running.
        ssid, password = wake_camera(args.ble_mac) or (ssid, password)
    ssid, password = args.ssid or ssid, args.wifi_password or password

    previous = ""
    if args.wifi:
        previous = current_connection(args.interface)
    try:
        if args.wifi and not join_wifi(ssid, password, args.interface):
            return 2
        downloader = Downloader(args)
        complete = downloader.run()
        logger.info("Done, %d files saved", downloader.saved)
        return 0 if complete else 1
    finally:
        if previous and previous != ssid:
            restore_connection(previous)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
