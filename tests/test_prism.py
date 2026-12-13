"""PRISM wrapper split + stage-1 drop (ticket 10, offline-decoded)."""
import os
import pathlib
import struct

import pytest

from schuberth_dfu.container import ContainerError, parse_prism_update_image
from schuberth_dfu.prism import (CAMERA_DROP_NAME, VOLUME_MARKER,
                                 find_prism_volumes, stage1_drop,
                                 write_archive)

SAMPLE = (pathlib.Path(__file__).resolve().parent.parent
          / "firmware" / "prism-1.0.0.0.img")


def build_wrapper(version=b"v9.9.9.9", pid=0x3020, bt_len=600, cam_len=900):
    hdr = bytearray(0x64)
    hdr[0:0x1C] = version.ljust(0x1C, b"\x00")
    struct.pack_into("<II", hdr, 0x1C, pid, 2)
    struct.pack_into("<II", hdr, 0x2C, 0x64, bt_len)
    struct.pack_into("<II", hdr, 0x4C, 0x64 + bt_len, cam_len)
    bt = bytearray(bt_len)
    bt[0:8] = b"CSR-dfu2"
    struct.pack_into("<H", bt, 8, 3)
    struct.pack_into("<I", bt, 0x0A, bt_len - 0x10)
    bt[0x10:0x10 + 10] = b"PRISM#3020"
    for i in range(0x10 + 10, bt_len):
        bt[i] = 0x20
    cam = bytes((i * 7) & 0xFF for i in range(cam_len))
    return bytes(hdr) + bytes(bt) + cam


def test_prism_update_image_sample():
    if not SAMPLE.exists():
        pytest.skip("gitignored sample firmware/prism-1.0.0.0.img absent")
    data = SAMPLE.read_bytes()
    p = parse_prism_update_image(data)
    assert (p.version, p.pid, p.count) == ("v0.0.0.0", 0x3020, 2)
    assert p.bt_name == "PRISM#3020"
    assert p.bt_size == 0x131EA0
    assert (p.bt_off, p.comp0_size) == (0x64, 0x131EB0)
    # the two components tile the file exactly
    assert p.main_offset + p.main_size == len(data)
    # the vendor drop files are raw wrapper slices (binary-proven:
    # NSData initWithBytes:length: over [off, off+size))
    slices = p.split(data)
    assert slices["__prism_dfu_bluetooth__.img"] == data[0x64:0x64 + 0x131EB0]
    assert slices["__prism_dfu_bluetooth__.img"].startswith(b"CSR-dfu2")
    assert slices["__prism_firmware__.bin"] == data[p.main_offset:]
    assert len(slices["__prism_firmware__.bin"]) == p.main_size == 0xC8C000


def test_prism_reader_rejects_other_images():
    with pytest.raises(Exception):
        parse_prism_update_image(b"\x00" * 0x200)


def test_split_synthetic_wrapper():
    data = build_wrapper()
    p = parse_prism_update_image(data)
    slices = p.split(data)
    assert slices["__prism_dfu_bluetooth__.img"] == data[0x64:0x64 + 600]
    assert slices["__prism_firmware__.bin"] == data[0x64 + 600:]


def test_split_detects_corruption():
    data = bytearray(build_wrapper())
    p = parse_prism_update_image(bytes(data))
    data[0x64:0x6C] = b"NOTDFU2!"        # BT slice corrupted after parse
    with pytest.raises(ContainerError, match="CSR-dfu2"):
        p.split(bytes(data))


def test_write_archive(tmp_path):
    data = build_wrapper()
    paths = write_archive(data, str(tmp_path / "arch"))
    assert os.path.isfile(paths["__prism_dfu_bluetooth__.img"])
    drop = paths["__prism_firmware__.bin"]
    with open(drop, "rb") as fh:
        assert fh.read() == data[0x64 + 600:]


def _volume(tmp_path, marker=True):
    vol = tmp_path / "PRISM"
    vol.mkdir()
    if marker:
        (vol / VOLUME_MARKER).write_bytes(b"x")
    return vol


def test_stage1_drop_writes_vendor_name(tmp_path):
    data = build_wrapper()
    vol = _volume(tmp_path)
    path = stage1_drop(data, str(vol), log=lambda s: None)
    assert path == str(vol / CAMERA_DROP_NAME)
    with open(path, "rb") as fh:
        assert fh.read() == data[0x64 + 600:]


def test_stage1_refuses_unmarked_volume(tmp_path):
    data = build_wrapper()
    with pytest.raises(ContainerError, match=VOLUME_MARKER):
        stage1_drop(data, str(_volume(tmp_path, marker=False)))


def test_find_prism_volumes(tmp_path):
    vol = _volume(tmp_path)
    mounts = tmp_path / "mounts"
    other = tmp_path / "other"
    other.mkdir()
    mounts.write_text(
        f"/dev/sdb1 {vol} vfat rw 0 0\n"
        f"/dev/sdc1 {other} vfat rw 0 0\n"
        "/dev/sda2 / ext4 rw 0 0\n")
    assert find_prism_volumes(str(mounts)) == [str(vol)]
