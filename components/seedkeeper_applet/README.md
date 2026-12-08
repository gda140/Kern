# seedkeeper_applet

The Seedkeeper Java Card applet, built into the P4-Pico firmware. Kern
installs it on a blank J3H145 or J3R180 card from the Smartcard page, with
no computer and no SD card.

| | |
| --- | --- |
| File | `SeedKeeper-v0.2-0.1.cap`, unchanged |
| Source | https://github.com/Toporin/Seedkeeper-Applet, release `v0.2-0.1` (commit `2e59f0653c5dd39f6793ee5c41ee7344ffdeb48f`) |
| SHA-256 | `28dbae3c7c130a6f7d0e6d05f41386ffd93976fd290eaa5d8db708b9903dabcd` |
| License | AGPL-3.0, see `LICENSE` |

The release asset and the file in the upstream tree at that commit have the
same hash. `CMakeLists.txt` stops the build if the file here does not.

## License

Kern's own code is MIT. This file is not: it is the Satochip Seedkeeper
applet, under the GNU Affero General Public License v3.0 (`LICENSE`, copied
from the upstream repository). Kern does not link it. It is a separate
program that Kern copies, unmodified, onto a smartcard, where it runs. Its
complete source is the upstream repository at the commit above. Anyone who
distributes a firmware image containing this file distributes the applet
too, and must pass on this license and that source.

## Updating

1. Download the new release `.cap` and check it against the upstream tree.
2. Replace the file, then update the file name, the hash and the version in
   `CMakeLists.txt`, `include/seedkeeper_applet.h`, `seedkeeper_applet.c`
   (the `_binary_..._start` symbol and `SEEDKEEPER_APPLET_SHA256`) and this
   README.
3. Run `main/core/test`'s `test_gp` against it (the `run` target does).
4. Install it on a blank card and check that setup, save and load work.
