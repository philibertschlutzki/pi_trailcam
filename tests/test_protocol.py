"""Checks the protocol code against traffic captured from the vendor's app."""

import re
from pathlib import Path

import pytest

from trailcam import artemis, pppp
from trailcam.wakeup import parse_wake_answer

CAPTURES = Path(__file__).parent / "MITM_Captures"
HEX_LINE = re.compile(r"^[0-9a-f]{10}  ((?:[0-9a-f]{2} )*[0-9a-f]{2})(?:\s|$)")


def read_capture(name):
    """Yield ``(direction, datagram)`` from a Frida hexdump log."""
    direction, data = None, b""
    for line in (CAPTURES / name).read_text(errors="replace").splitlines():
        header = re.search(r"\[(?:UDP )?(RX|TX)\].*\(\d+ bytes\)", line)
        if header:
            if direction:
                yield direction, data
            direction, data = header[1], b""
        elif direction and (match := HEX_LINE.match(line)):
            data += bytes.fromhex(match[1])
    if direction:
        yield direction, data


def command_frames(name, wanted):
    frames = {}
    for direction, datagram in read_capture(name):
        msg_type, payload = pppp.parse_message(datagram)
        if direction != wanted or msg_type != pppp.MSG_DRW:
            continue
        channel, index, data = pppp.parse_drw(payload)
        if channel == 0 and data.startswith(artemis.MAGIC):
            for frame in artemis.FrameParser().feed(data):
                frames[index] = frame
    return [frames[index] for index in sorted(frames)]


@pytest.mark.parametrize(
    "name", ["ble_udp_1.log", "ble_udp_2.log", "udp_traffic_1.log", "frida_udp_traffic.log"]
)
def test_captured_login_is_readable(name):
    login = artemis.decrypt_json(command_frames(name, "TX")[0].body)
    answer = artemis.decrypt_json(command_frames(name, "RX")[0].body)
    assert login["cmdId"] == 0 and login["usrName"] == "admin"
    assert answer["result"] == 0 and answer["token"] > 0


def test_login_request_matches_the_app():
    captured = command_frames("ble_udp_1.log", "TX")[0]
    ours = artemis.encrypt_json(artemis.decrypt_json(captured.body))
    # Only the last block differs, where the app pads with leftover memory.
    assert len(ours) == len(captured.body)
    assert ours[:148] == captured.body[:148]


def test_old_failing_login_used_another_key():
    log = (CAPTURES.parent / "debug16012026_1.log").read_text(errors="replace")
    packet = bytes.fromhex(re.search(r"Login#1.*hex=([0-9a-f]+)", log)[1][:192])
    encrypted = packet[8 + artemis.HEADER.size :][:64]
    with pytest.raises(ValueError):
        artemis.decrypt_json(encrypted)


def test_acks_match_the_app():
    captured = [
        datagram
        for direction, datagram in read_capture("traffic_port_get_pictures_thumpnail.log")
        if direction == "TX" and datagram[1] == pppp.MSG_DRW_ACK
    ]
    assert len(captured) > 50
    for datagram in captured:
        channel, indexes = pppp.parse_drw_ack(pppp.parse_message(datagram)[1])
        assert pppp.build_drw_ack(channel, indexes) == datagram


def test_captured_thumbnail_data_is_plain_jpeg():
    tails = [
        pppp.parse_drw(pppp.parse_message(datagram)[1])
        for direction, datagram in read_capture("traffic_port_get_pictures_thumpnail.log")
        if direction == "RX" and datagram[1] == pppp.MSG_DRW
    ]
    tails = [data for channel, _, data in tails if channel == artemis.CHANNEL_THUMBNAIL]
    assert tails and all(data.endswith(b"\xff\xd9") for data in tails)


def test_wake_answer():
    log = (CAPTURES / "ble_udp_1.log").read_text(errors="replace")
    chunks = re.findall(r"UUID: 00000003-.*\n\s+Data: ([0-9A-F ]+)", log)
    data = bytes.fromhex("".join(chunks))
    assert parse_wake_answer(data[:20]) is None
    assert parse_wake_answer(data)["ssid"] == "KJK_E0FF"


def test_rx_channel_reorders_across_index_wrap():
    channel = pppp._RxChannel()
    channel.next_index = 0xFFFF
    channel.add(0, b"b")
    channel.add(0xFFFF, b"a")
    channel.add(0xFFFF, b"a")
    channel.add(1, b"c")
    assert channel.stream == b"abc"


def test_frame_parser_handles_noise_and_split_frames():
    stream = b"ACK" + artemis.build_frame(3, 1, b"one") + artemis.build_frame(3, 2, b"two")
    parser = artemis.FrameParser()
    frames = [frame for byte in stream for frame in parser.feed(bytes([byte]))]
    assert [(frame.seq, frame.body) for frame in frames] == [(1, b"one"), (2, b"two")]
