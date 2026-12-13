import os

from schuberth_dfu.container import parse_sena_container
from schuberth_dfu.sc2flow import (CMD_NOP, CMD_VERSION, CMD_WRITE, MESH_CHUNK_LEN,
                                   MeshLink, parse_container_version,
                                   update_sc2)
from schuberth_dfu.sim import FakeSc2, build_container


def link_for(dev):
    return MeshLink(dev, busy_delay=0, busy_retries=10)


def test_bulk_and_mesh_command_sequence():
    dev = FakeSc2()
    link = link_for(dev)
    link.bulk(CMD_VERSION)
    link.mesh(CMD_NOP)
    assert dev.cmds == [("B", CMD_VERSION), ("C", CMD_NOP)]


def test_busy_reply_is_retried():
    dev = FakeSc2(busy_once=True)
    link = link_for(dev)
    link.mesh(0x05)  # first read busy, second OK
    assert dev.cmds == [("C", 0x05)]  # retried reads, not re-writes


def test_write_chunking_61_bytes():
    # transport-C primitives (sub_100109161): kept as RE-documented layer;
    # no shipping flow uses them after the 0x3170 dispatch correction.
    blob = os.urandom(200)
    dev = FakeSc2()
    link = link_for(dev)
    for off in range(0, len(blob), MESH_CHUNK_LEN):
        link.write_chunk(blob[off:off + MESH_CHUNK_LEN])
    assert dev.chunks == blob
    assert dev.cmds.count(("C", CMD_WRITE)) == 4  # ceil(200/61)


def test_parse_container_version():
    assert parse_container_version("v1.5-build0") == (1, 5, 0, 0)
    assert parse_container_version("v2.5.3-build0") == (2, 5, 3, 0)


def test_update_sc2_is_the_sc2v2_staging_flow(monkeypatch):
    # 0x3170 dispatches into the staging branch 0x10005d2b0 (the gate at
    # 0x10004bb7f only diverts 0x3060/0x55xx), i.e. the flow live-verified
    # on 0x3217. The old mesh-loop commands (0x0F/0x12 + transport C) and
    # session cmds must never appear.
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sim import FakeSc2V2
    blob = os.urandom(1300)
    data = build_container(version=b"v1.5-build0", device_id=0x3170,
                           blobs=[blob], names=[b"SC2.img"], types=[0])
    c = parse_sena_container(data)
    same = FakeSc2V2(version=(1, 5, 0, 0), target=(1, 5, 0, 0))
    assert update_sc2(same, c, data) is False
    assert same.cmds == [0x01]
    dev = FakeSc2V2(version=(1, 4, 0, 0), target=(1, 5, 0, 0))
    assert update_sc2(dev, c, data) is True
    assert dev.applied == [blob]
    assert dev.version == (1, 5, 0, 0)
    for cmd in (0x0F, 0x12, 0x20, 0x21, 0x22, 0x0E):
        assert cmd not in dev.cmds


def sc2v2_container():
    main_blob, vp_blob, sub_blob = os.urandom(2500), os.urandom(120), os.urandom(60)
    data = build_container(
        version=b"v2.4-build0", device_id=0x3217,
        blobs=[main_blob, vp_blob, sub_blob],
        names=[b"SC2.img", b"vp.bin", b"Submesh_v0.4b4.bin"],
        types=[0, 1, 3])
    return data, parse_sena_container(data), (main_blob, vp_blob, sub_blob)


def _chunks_of(blob):
    return (len(blob) + 1018) // 1019


def test_sc2v2_full_update_streams_all_images(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, blobs = sc2v2_container()
    main = FakeSc2V2(version=(2, 3, 2, 1))
    assert update_sc2v2(main, container, data) is True
    assert main.applied == list(blobs)      # every image via B, in order
    assert main.reboots == 1
    assert main.version == (2, 4, 0, 0)     # self-reboot applied it
    # vendor-exact per-image pattern: 05(flag) 06xN 07, then one 08 at the end,
    # then the post-reboot version re-read
    expected = []
    for blob in blobs:
        expected += [0x05] + [0x06] * _chunks_of(blob) + [0x07]
    assert main.cmds == [0x01] + expected + [0x08, 0x01]


def test_sc2v2_survives_device_silence(monkeypatch):
    # Live 0x3217 goes silent for tens of seconds around flash ops; the
    # packaged 2026-12-13 hardware run wrongly treated a 3 s silence as a
    # dead link and aborted (vendor c1b blocks with no timeout at all).
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, blobs = sc2v2_container()
    main = FakeSc2V2(version=(2, 3, 2, 1))
    main.silence = 60                      # first 60 reads answer nothing
    assert update_sc2v2(main, container, data) is True
    assert main.applied == list(blobs)
    assert main.reboots == 1


def test_sc2v2_no_session_cmds_or_last_chunk(monkeypatch):
    # 0x20/0x21/0x22 + 0x0E are PRISM-family cmds; the old model wrongly
    # sent them on 0x3217 (2026-10-19 detour, see findings.md) — never again.
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, _ = sc2v2_container()
    main = FakeSc2V2(version=(2, 3, 2, 1))
    update_sc2v2(main, container, data)
    for cmd in (0x20, 0x21, 0x22, 0x0E, 0x0A, 0x0F, 0x12):
        assert cmd not in main.cmds


def test_sc2v2_skips_when_current(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, _ = sc2v2_container()
    main = FakeSc2V2(version=(2, 4, 0, 0))
    assert update_sc2v2(main, container, data) is False
    assert main.cmds == [0x01]              # version query only
    assert main.applied == []


def test_sc2v2_force_reupdates_current(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, blobs = sc2v2_container()
    main = FakeSc2V2(version=(2, 4, 0, 0), target=(2, 4, 0, 0))
    assert update_sc2v2(main, container, data, force=True) is True
    assert main.applied == list(blobs)


def test_sc2v2_chunk_refusal_aborts_before_commit(monkeypatch):
    import pytest
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import Sc2Error, update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, _ = sc2v2_container()
    main = FakeSc2V2(version=(2, 3, 2, 1), refuse_at=1024)
    with pytest.raises(Sc2Error, match=r"cmd 0x0?6 result=2"):
        update_sc2v2(main, container, data)
    assert main.applied == []               # nothing committed
    assert main.reboots == 0                # never rebooted
    assert 0x07 not in main.cmds            # no commit attempt at all


def test_sc2v2_busy_ack_is_retried(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, blobs = sc2v2_container()
    main = FakeSc2V2(version=(2, 3, 2, 1), busy_first_chunk=True)
    assert update_sc2v2(main, container, data) is True
    assert main.applied == list(blobs)


def test_sc2v2_stale_pushed_reply_is_skipped(monkeypatch):
    # live 0x3217 EP1 lags one push behind; bulk(echo=True) must not
    # mistake a stale reply for the current command's ack
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import MeshLink, Sc2Error
    from schuberth_dfu.sim import FakeSc2V2
    dev = FakeSc2V2()
    link = MeshLink(dev, busy_delay=0, busy_retries=10)
    dev.write_bulk(0x07)                    # queue an unrelated pending reply
    rep = link.bulk(0x01, echo=True)        # must skip the 0x07 reply, find 0x01
    assert rep[1] == 0x01


def test_sc2v2_reopens_handle_after_reboot(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    from schuberth_dfu.sc2flow import update_sc2v2
    from schuberth_dfu.sim import FakeSc2V2
    data, container, blobs = sc2v2_container()
    first = FakeSc2V2(version=(2, 3, 2, 1))
    second = FakeSc2V2(version=(2, 4, 0, 0))   # post-reboot device
    assert update_sc2v2(first, container, data,
                        reopen=lambda: second) is True
    assert first.applied == list(blobs)
    assert second.cmds == [0x01]               # version re-read on new handle


def test_parse_submesh_image_version():
    from schuberth_dfu.sc2flow import parse_submesh_image_version
    assert parse_submesh_image_version("Submesh_v0.4b4.bin") == (0, 4, 0, 0, 4)
    assert parse_submesh_image_version("vp.bin") is None


def test_airo_ready_retries_flaky_interface():
    from schuberth_dfu.airodfu import AirohaError, Link
    from schuberth_dfu.sc2flow import airo_ready
    from schuberth_dfu.sim import FakeAiroha

    class Flaky(Link):
        def __init__(self, h, fails):
            super().__init__(h, poll_interval=0, timeout=0.01)
            self.left = fails
        def version(self):
            if self.left:
                self.left -= 1
                raise AirohaError("silent")
            return super().version()

    link = Flaky(FakeAiroha(version=(0, 4, 0, 0, 4)), fails=3)
    assert airo_ready(link, retries=5, delay=0) == (0, 4, 0, 0, 4)
