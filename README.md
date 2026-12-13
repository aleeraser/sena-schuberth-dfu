# schuberth-dfu

Linux firmware updater for SCHUBERTH (and SENA) motorcycle headsets, built
from reverse-engineering the vendor's Windows/macOS "Bluetooth Device
Manager" apps. Protocol evidence and analysis: `docs/analysis/findings.md`.

**Unofficial project.** Not affiliated with, endorsed by, or sponsored by
SCHUBERTH/HJC or SENA Technologies. All trademarks belong to their owners;
vendor firmware is not distributed here (installers are gitignored, with
their SHA-256s recorded in findings.md).

**Status: SC2V2 supported (hardware-verified); other families
implemented from the vendor binary, awaiting their hardware.** A real
SC2V2 (092b:3217 + 092b:3220) was updated **2.3.2.1 → 2.4.0.0** with
the vendor-exact flow (2026-10-19, see findings.md "SC2V2 vendor flow —
LIVE VERIFIED"), then **2.4.0.0 → 2.5.0.0** through this tool's own
`update` command (2026-12-13). The SC2V2 update runs over raw USB because the vendor's
HID report descriptors are malformed and the Linux kernel HID stack
cannot drive them. Detection, manifest lookup, firmware download +
container MD5 verification, a device-ID safety guard (an image built for
a different model is refused before the device is touched), the CLI and
the web UI are tested. SC1, QCC/UCOM and Airoha flows are static-model +
sim-tested; the classic SC2 (0x3170) provably shares the verified
0x3217 staging path (dispatch gate 0x10004bb7f). PRISM is fully decoded
as a disk-copy update and its **stage 1 (wrapper split + MSC drop-file)
is implemented** (`schuberth-dfu prism`); the stage-2 Bluetooth
component stays unwired until hardware is available. Tagged `v0.1.0`.

## Install (dev)

```
make venv    # python3 -m venv ~/.venvs/schuberth + pip install -e .[dev]
```

(or any venv you like: `python3 -m venv .venv && . .venv/bin/activate &&
pip install -e .[dev]`). The Makefile's other targets — `make test`,
`selftest`, `ui`, `demo` (UI without hardware), `detect`, `regression`,
`udev` — all use `~/.venvs/schuberth`.

For device access: `pip install hidapi pyusb`, plus the udev rule:

```
make udev    # sudo install udev/99-schuberth-dfu.rules + reload
# make sure your user is in the plugdev group
```

The SC2V2/SC1 raw-USB path additionally needs permission on the USB
device nodes (it detaches `hid-generic`): install the udev rule below
(one-time, then no root is needed), or run `version`/`update` with
`sudo`/`pkexec`.

## Usage

```
schuberth-dfu detect                 # list connected supported headsets
schuberth-dfu check SC2              # latest firmware for product SC2
schuberth-dfu check SC2 --all-revisions
schuberth-dfu download SC2 -o sc2.img  # download + verify all MD5s
schuberth-dfu version                # live versions (SC2V2, read-only)
schuberth-dfu update --image sc2.img --yes   # flash connected device
                                     # (same version -> SKIP; --force re-flashes)
schuberth-dfu ui                     # local web UI (device list + update)
schuberth-dfu selftest               # update flows against simulated devices
schuberth-dfu prism --image prism.img  # PRISM stage 1: split wrapper and
                                     # drop the camera image on its MSC
                                     # volume (--split-only, --volume, --yes)
```

## Graphical interface

`schuberth-dfu ui` serves a local web app (default
`http://127.0.0.1:8737/`, opens your browser) mirroring the vendor app's
flow for consistency: **Device recognition** (live USB scan) →
**Firmware-Check** (server manifest vs device version) → **precaution
steps** → **update with live progress log**. The UI reuses the same
package flows and refuses concurrent flashes; the final confirm dialog
is the `--yes` equivalent. Its look is rebuilt with neutral inline
assets — the vendor's proprietary icons are deliberately not shipped.

![Device recognition and Firmware-Check](docs/assets/ui-device-recognition.png)
*Demo state via `python3 tools/ui_demo.py` (simulated SC2V2 — no
hardware touched).*

Product names are the internal catalog keys (see
`docs/analysis/pid-catalog.csv`), e.g. `SC2`, `SC2V2`, `ST1`, `PRISM`.

## Supported devices (plan)

| Product | PID | Family | Status |
|---|---|---|---|
| SC2 | 0x3170 | CSR | alias of the hw-verified 0x3217 staging flow (dispatch-proven statically; no unit tested yet) |
| SC2V2 | 0x3217 | CSR | **updated a live device 2.3.2.1 → 2.4.0.0 → 2.5.0.0** (vendor-exact flow; 2.5.0.0 through `schuberth-dfu update`) |
| SC1A / SC10U / SC1S | 0x5622 / 0x5623 / 0x5624 | SC1 | static vendor model implemented + sim-tested; live hw test pending |
| SC1M | 0x6400 | SC1 | same generic flow (device_id from its v1.1 container); hw test pending |
| ST1/S1/M1 EVO/C30/… | various | Airoha | command+block loop implemented (untested on hw) |
| UCOM3/3HD/6R/7R | 0x3340/0x3341/0x3430/0x3420 | QCC | static vendor model + APPUHDR5 grammar; hw test pending |
| PRISM | 0x3020 | disk-copy | fully decoded; **stage 1 implemented** (`schuberth-dfu prism`: raw split + drop to MSC volume); stage-2 BT component pending hw |

## Tests

```
pytest
# against real firmware images you downloaded:
SCHUBERTH_TEST_IMGS=/path/st1.img:/path/sc2.img pytest
```

## Safety

Flashing firmware can brick a headset. This project is unofficial; only
proceed on your own risk. Never unplug power during an update. As a
first line of defense the tool refuses any image whose container
`device_id` does not match the connected device's PID (verified pairing:
SC2-v1.5→0x3170, SC2V2-v2.4→0x3217, SC1A→0x5622, SC1M→0x6400,
UCOM3→0x3340).

## License

GPL-3.0-or-later. Deliberately copyleft: anyone (including the headset
vendors) may use and extend this work, but must keep distributed
derivatives open under the same license. Vendor firmware, installers and
their contents are not part of this work and not covered by this license.
