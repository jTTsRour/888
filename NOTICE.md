# Source and license notices

This is a source-built launcher and modified build of **ovr-skinchanger** by pastow:

- Repository: https://github.com/pastow/ovr-skinchanger
- Base commit: `3f131e9e6e75bc8a04e48ee3a5f81ef2f75c811b`
- License: GNU General Public License, version 3. See `LICENSE` and `upstream/LICENSE`.

Local changes add an MSVC/CMake build, pinned protocol preparation, an explicit Windows loader and Russian launcher, read-only compatibility checks, initialization signals, transactional hook activation, bounded string-table decompression, and tests. Debugging dumps are disabled. A diagnostic no-op frame-stage hook is not installed.

The current `ParticlePropertyCreate` signature is derived from the GPL-3.0 VoltChanger fork by VoltCoreLabs, with the source blob recorded in `reports/compatibility-evidence.json`: https://github.com/VoltCoreLabs/VoltChanger . No Plus, vision-tracking, minimap or other unrelated gameplay features from that fork are included. The pose-parameter lookup signature was narrowed using read-only disassembly of the installed client; the evidence is included in that report.

MinHook by Tsuda Kageyu is distributed under its BSD-style license, retained in `upstream/src/Resource/Minhook/LICENSE.txt`.

Protocol Buffers 21.12 by Google is used under its BSD license. Its license and complete source archive are included in the source package. The wire schemas come from Valve game data as tracked at https://github.com/SteamDatabase/Protobufs ; their pinned revision and checksums are recorded in `vendor/protos`.

The packaged launcher uses Python, Tcl/Tk and PyInstaller; their applicable notices are included with the runtime. PyInstaller's bootloader exception permits distributing the packaged application under GPL-3.0.

Dota 2, its cosmetic models, textures and other game resources belong to Valve Corporation. No game assets or purchased inventory are included. This project is not affiliated with or endorsed by Valve.
