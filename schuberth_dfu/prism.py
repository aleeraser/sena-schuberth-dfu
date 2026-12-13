"""PRISM update, stage 1: split the wrapper and drop files on the volume.

Fully decoded from the vendor macOS binary (see findings.md, ticket 10):

  1. `<wrapper>.img` (pid 0x3020) is split into two RAW slices —
     `__prism_dfu_bluetooth__.img` and `__prism_firmware__.bin` —
     written to the app's `SCHUBERTHBluetoothDeviceManagerArchive/`
     directory (threadMethodUpdate 0x100058f03-0x100059142).
  2. `-updatePrismFirmware` (0x100017a80) moves
     `Archive/__prism_firmware__.bin` to `<volume>sac10_100.bin`,
     where the volume is the mounted MSC filesystem that has
     `prism.bin` at its root (getPrismDiskPathWithDevice: 0x100111945).
  3. The camera auto-flashes from that file, powers off; the user
     replugs. Stage 2 (Bluetooth component over USB) is NOT implemented:
     the vendor parses the BT slice with its ficr loader (0x10010f6ab:
     16-B header + name + payload + trailing CRC32) and stages it in the
     CSR loop, but the command order for a live PRISM is unconfirmed —
     needs hardware. We therefore write both slices to an archive dir
     (like the vendor) and stage only the camera drop file ourselves.
"""
import os
from typing import Callable, Dict, List, Optional

from .container import ContainerError, parse_prism_update_image

VOLUME_MARKER = "prism.bin"
CAMERA_DROP_NAME = "sac10_100.bin"
BT_DROP_NAME = "__prism_dfu_bluetooth__.img"
CAMERA_BIN_NAME = "__prism_firmware__.bin"


def find_prism_volumes(mounts_file: str = "/proc/mounts") -> List[str]:
    """Mounted filesystems whose root contains the vendor marker file."""
    vols = []
    try:
        with open(mounts_file) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3 or parts[1] == "/":
                    continue
                mnt = parts[1].replace("\\040", " ")
                try:
                    if os.path.isfile(os.path.join(mnt, VOLUME_MARKER)):
                        vols.append(mnt)
                except OSError:
                    continue
    except OSError:
        pass
    return vols


def write_archive(data: bytes, archive_dir: str,
                  log: Optional[Callable[[str], None]] = None) -> Dict[str, str]:
    """Split wrapper -> the vendor's two Archive files (raw slices)."""
    log = log or (lambda s: None)
    wrapper = parse_prism_update_image(data)
    os.makedirs(archive_dir, exist_ok=True)
    paths = {}
    for name, blob in wrapper.split(data).items():
        path = os.path.join(archive_dir, name)
        with open(path, "wb") as fh:
            fh.write(blob)
            fh.flush()
            os.fsync(fh.fileno())
        log(f"wrote {path} ({len(blob)} bytes)")
        paths[name] = path
    return paths


def stage1_drop(data: bytes, volume: str,
                log: Optional[Callable[[str], None]] = None) -> str:
    """Write the camera firmware drop file to a PRISM MSC volume.

    Mirrors -updatePrismFirmware: the vendor MOVES the file; we COPY
    (the archive stays for stage 2). `volume` must be a writable mount
    whose root has `prism.bin` (vendor's volume identification).
    Returns the drop path. The device auto-flashes, powers off; the
    user must replug — that and stage 2 are hardware-gated.
    """
    log = log or (lambda s: None)
    wrapper = parse_prism_update_image(data)
    if not os.path.isfile(os.path.join(volume, VOLUME_MARKER)):
        raise ContainerError(
            f"{volume!r} has no {VOLUME_MARKER!r} at its root — not a "
            "PRISM firmware volume (refusing to write)")
    slices = wrapper.split(data)
    path = os.path.join(volume, CAMERA_DROP_NAME)
    with open(path, "wb") as fh:
        fh.write(slices[CAMERA_BIN_NAME])
        fh.flush()
        os.fsync(fh.fileno())
    log(f"dropped {path} ({wrapper.main_size} bytes) — "
        "the PRISM now flashes, powers off; replug to finish")
    return path
