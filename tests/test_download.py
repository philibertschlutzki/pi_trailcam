"""End-to-end downloads against the simulator in fake_camera.py."""

import time

import pytest

import download_photos
from fake_camera import FakeCamera, jpeg
from trailcam import camera as camera_module
from trailcam.camera import Camera, CameraError
from trailcam.pppp import PPPPSession


@pytest.fixture
def start(monkeypatch):
    cameras = []

    def start(photos, **options):
        camera = FakeCamera(photos, **options)
        camera.start()
        cameras.append(camera)
        monkeypatch.setattr(
            download_photos,
            "PPPPSession",
            lambda host: PPPPSession(host, camera.search_port, direct_ports=()),
        )
        return camera

    yield start
    for camera in cameras:
        camera.stop()


def run(tmp_path, *options):
    return download_photos.main(["--host", "127.0.0.1", "-o", str(tmp_path), *options])


def saved(folder):
    return {int(path.name[4:8]): path.read_bytes() for path in folder.glob("*.jpg")}


def test_downloads_all_pages_and_skips_existing(start, tmp_path):
    photos = {number: jpeg(3000 + number, number) for number in range(1, 101)}
    camera = start(photos)
    assert run(tmp_path) == 0
    assert saved(tmp_path) == photos
    assert (tmp_path / "100_0001_20251223-221218.jpg").exists()

    camera.commands.clear()
    assert run(tmp_path) == 0
    assert 1285 not in [command["cmdId"] for command in camera.commands]


def test_large_photos_survive_packet_loss(start, tmp_path):
    photos = {1: jpeg(1_500_000, 1), 2: jpeg(700_001, 2)}
    start(photos, loss=0.05)
    assert run(tmp_path) == 0
    assert saved(tmp_path) == photos


def test_reconnects_when_the_camera_closes(start, tmp_path):
    photos = {number: jpeg(20_000, number) for number in range(1, 5)}
    camera = start(photos, close_after=2)
    assert run(tmp_path) == 0
    assert saved(tmp_path) == photos
    assert camera.connections == 2


def test_damaged_photo_is_fetched_again(start, tmp_path):
    photos = {1: jpeg(5000, 1)}
    start(photos, corrupt=[1])
    assert run(tmp_path) == 0
    assert saved(tmp_path) == photos


def test_thumbnails(start, tmp_path):
    start({number: b"" for number in range(1, 61)})
    assert run(tmp_path, "--thumbnails", "--limit", "50") == 0
    assert set(saved(tmp_path / "thumbnails")) == set(range(11, 61))


def test_connection_stays_alive_while_idle(start):
    camera = start({}, alive_timeout=1.0)
    session = PPPPSession("127.0.0.1", camera.search_port, direct_ports=())
    session.connect()
    client = Camera(session)
    client.login()
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        client._pump()
    assert client.list_media() == []
    assert camera.connections == 1
    assert 525 in [command["cmdId"] for command in camera.commands]
    session.close()
    time.sleep(0.1)
    assert camera.closed_by_client


def test_wrong_password(start):
    camera = start({})
    session = PPPPSession("127.0.0.1", camera.search_port, direct_ports=())
    session.connect()
    with pytest.raises(CameraError, match="failed"):
        Camera(session).login(password="wrong")
    session.close()


@pytest.mark.parametrize("synchronized", [True, False])
def test_clock_is_only_sent_when_trustworthy(start, monkeypatch, synchronized):
    monkeypatch.setattr(camera_module, "clock_is_synchronized", lambda: synchronized)
    camera = start({})
    session = PPPPSession("127.0.0.1", camera.search_port, direct_ports=())
    session.connect()
    Camera(session).login()
    session.close()
    commands = [command["cmdId"] for command in camera.commands]
    assert commands[:2] == [0, 525]
    assert ("utcTime" in camera.commands[0]) is synchronized
