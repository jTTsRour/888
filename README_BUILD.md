# Building the cosmetic module

The vendored source is `pastow/ovr-skinchanger` under GPL-3.0. Its pinned commit
and archive checksum are recorded in `SOURCE_PROVENANCE.json`. This build includes
only that upstream's cosmetic code; it does not include VoltChanger's Plus,
tracking, or overlay features.

The unused diagnostic `FrameStageNotifyHook` is not installed. Its detour only
called the original function and returned; removing that dependency avoids
requiring an obsolete signature for a hook that applies no cosmetic behavior.

Requirements: Windows x64, CMake 3.24+, an MSVC-compatible C/C++ compiler (MSVC or
clang-cl), Windows SDK libraries, and the Dota protobuf files in `vendor/protos`.
MinGW is deliberately rejected: the module passes protobuf `ParseContext` and
`EpsCopyOutputStream` objects directly to game functions, so matching the game's
MSVC release ABI matters. A successful compilation does not establish that the
game's protobuf version or hardcoded structure offsets still match.

From an x64 Visual Studio developer command prompt:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4
```

Alternatively select `-G "Visual Studio 17 2022" -A x64`, then build with
`cmake --build build --config Release --parallel 4`. The result is
`build/package/ovr_skins.dll`.

CMake fetches protobuf 21.12 from its official repository using a pinned SHA-256.
To use an already downloaded source tree, pass
`-DFETCHCONTENT_SOURCE_DIR_PROTOBUF=C:/path/to/protobuf-21.12`. Set
`-DOVR_PROTO_DIR=C:/path/to/game-protos` to supply game schemas elsewhere. Only
the schemas referenced by the code and their transitive imports are generated.
Google descriptor schemas come from protobuf itself.

Debug Panorama and network dumps are disabled by default. Developers may enable
them with `-DOVR_ENABLE_DEBUG_DUMPS=ON`; they are written beside the DLL, alongside
the normal `ovr_skins.cfg` and `ovr_skins.log` files.

The module must remain loaded until the game exits. It has active callbacks,
MinHook trampolines, and Steam GC vtable hooks; live `FreeLibrary` unloading is
not supported. Check the compatibility report before loading it, then verify in
a local game with VAC disabled before considering online use. The `READY` log
line means initialization completed, not that online compatibility or protection
from an account ban has been established.
