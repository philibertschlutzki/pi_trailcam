"""Wake the camera over Bluetooth LE and join its Wi-Fi hotspot."""

import asyncio
import json
import logging
import os
import struct
import subprocess
import time

logger = logging.getLogger(__name__)

WRITE_UUID = "00000002-0000-1000-8000-00805f9b34fb"
NOTIFY_UUID = "00000003-0000-1000-8000-00805f9b34fb"
WAKE_COMMAND = bytes.fromhex("1357010000000000")


def parse_wake_answer(data):
    """Decode ``13 57 <id:u16> <length:u32> <json>``; None while incomplete."""
    if len(data) < 8:
        return None
    if data[:2] != b"\x13\x57":
        raise ValueError("unexpected Bluetooth answer")
    length = struct.unpack_from("<I", data, 4)[0]
    if len(data) < 8 + length:
        return None
    return json.loads(data[8 : 8 + length])


async def _wake(mac, timeout):
    from bleak import BleakClient, BleakScanner

    device = await BleakScanner.find_device_by_address(mac, timeout=30.0)
    if device is None:
        return None
    buffer = bytearray()
    answer = asyncio.get_running_loop().create_future()

    def on_notify(_, data):
        buffer.extend(data)
        if answer.done():
            return
        try:
            parsed = parse_wake_answer(bytes(buffer))
        except ValueError as error:
            answer.set_exception(error)
            return
        if parsed is not None:
            answer.set_result(parsed)

    async with BleakClient(device, timeout=20.0) as client:
        await client.start_notify(NOTIFY_UUID, on_notify)
        await client.write_gatt_char(WRITE_UUID, WAKE_COMMAND, response=True)
        return await asyncio.wait_for(answer, timeout)


def wake_camera(mac, timeout=20.0):
    """Start the camera's hotspot; return ``(ssid, password)`` or None."""
    logger.info("Waking camera %s over Bluetooth", mac)
    try:
        answer = asyncio.run(_wake(mac, timeout))
    except Exception as error:  # bleak raises many backend-specific types
        logger.warning("Bluetooth wake-up failed: %s: %s", type(error).__name__, error)
        return None
    if answer is None:
        logger.warning("Camera not found over Bluetooth")
        return None
    if answer.get("ret") != 0:
        logger.warning("Camera could not start its Wi-Fi: ret=%s", answer.get("ret"))
        return None
    logger.info("Camera started its Wi-Fi %s", answer["ssid"])
    return answer["ssid"], answer["pwd"]


def _run(*command):
    if os.geteuid() != 0:
        command = ("sudo", *command)
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(command, 1, "", str(error))


def current_connection(interface):
    result = _run("nmcli", "-g", "GENERAL.CONNECTION", "device", "show", interface)
    return result.stdout.strip() if result.returncode == 0 else ""


def join_wifi(ssid, password, interface, timeout=60.0):
    if current_connection(interface) == ssid:
        return True
    logger.info("Joining Wi-Fi %s", ssid)
    # A stale profile makes nmcli fail with a key-mgmt error.
    _run("nmcli", "connection", "delete", "id", ssid)
    deadline = time.monotonic() + timeout
    while True:
        _run("nmcli", "device", "wifi", "rescan", "ifname", interface)
        time.sleep(3)
        result = _run(
            "nmcli", "device", "wifi", "connect", ssid, "password", password, "ifname", interface
        )
        if result.returncode == 0:
            # Otherwise the Pi would prefer the camera over the home network later.
            _run("nmcli", "connection", "modify", "id", ssid, "connection.autoconnect", "no")
            _run("iw", "dev", interface, "set", "power_save", "off")
            return True
        if time.monotonic() > deadline:
            logger.error("Could not join %s: %s", ssid, result.stderr.strip())
            return False


def restore_connection(name):
    logger.info("Switching Wi-Fi back to %s", name)
    result = _run("nmcli", "connection", "up", "id", name)
    if result.returncode != 0:
        logger.warning("Could not reconnect to %s: %s", name, result.stderr.strip())
