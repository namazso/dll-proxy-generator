# DLL Proxy Generator

Generates codeless forwarding proxy DLLs for arbitrary Windows DLLs.

Each generated proxy forwards every export (named, aliased, and ordinal-only, preserving ordinal bases and EAT holes) of the reference DLL, and optionally imports an extra symbol from another DLL so the Windows loader maps and initializes that DLL when the proxy is loaded.

By default, exports are forwarded through `\\.\GLOBALROOT\SystemRoot\System32\<filename>`, which resolves to the real system DLL and cannot loop back to a proxy sitting in the application directory. For x86 (`-m x86`) or non-system DLLs, pass `-p/--proxy-target` as needed (note that on 64-bit Windows, WoW64 redirects `System32` to `SysWOW64` automatically for 32-bit processes).

## Supported targets (`-m/--machine`)

- `x64` (`amd64`, `x86_64`, `arm64ec`) — PE32+ DLL (`0x8664`). Linked ARM64EC binaries use `IMAGE_FILE_MACHINE_AMD64` and share the x64 process machine and loader view on Windows on ARM.
- `x86` (`i386`, `win32`) — PE32 DLL (`0x014C`).
- `arm64` (`aarch64`) — PE32+ DLL (`0xAA64`).
- `arm` (`arm32`, `armnt`) — PE32 DLL (`0x01C4`).
- `x64x` (`hybrid`, `universal64`) — Hybrid PE32+ DLL with `AMD64` default headers and an `IMAGE_DYNAMIC_RELOCATION_ARM64X` DVRT that patches the headers to `ARM64` when loaded into a native ARM64 process on Windows on ARM. Because x64 Windows ignores the ARM64X DVRT entry, a single `x64x` proxy loads on native x64 Windows, ARM64 Windows (x64 and ARM64EC processes), and ARM64 Windows (native ARM64 processes).
- `arm64x` — Standard ARM64X hybrid PE32+ DLL with `ARM64` default headers and an `IMAGE_DYNAMIC_RELOCATION_ARM64X` DVRT that patches the headers to `AMD64` for x64 and ARM64EC processes on Windows on ARM.
- Numeric COFF machine IDs (decimal like `34404` or `43620`, or hex like `0x8664`) are also accepted.

### Hybrid splitting notes

Windows's conditional fixup loader (`ntoskrnl!MiCreateChpeFixupInformation` / `MiApplyConditionalFixups`) matches only on `EPROCESS.Machine`, which supports switching between `AMD64` (`0x8664`) and `ARM64` (`0xAA64`):

- **ARM64 vs x64/ARM64EC can be split**: each view can have its own extra import DLL/symbol, its own export forward target, and even its own export table (either from two separate reference DLLs via `--x64-dll` / `--arm64-dll`, or extracted automatically from both views of a single ARM64X/X64X reference DLL).
- **x64 vs ARM64EC cannot be split**: both x64 and ARM64EC processes run with `EPROCESS.Machine == 0x8664` and see the same PE view. On ARM64 Windows, both x64 and ARM64EC processes can load either x64 or ARM64EC backing DLLs.

## Usage

```
dll-proxy-generator.exe [OPTIONS] <DLL>
```

Single-architecture x64 proxy (e.g. sideloading `mymod.dll` via `version.dll`):

```
dll-proxy-generator.exe -d mymod.dll -i MyDummyExport C:\Windows\System32\version.dll
```

Single-architecture x86 proxy:

```
dll-proxy-generator.exe -m x86 -d mymod_x86.dll -i MyDummyExport C:\Windows\SysWOW64\version.dll
```

Universal 64-bit hybrid proxy (`x64x`) with split sideloaded DLLs for x64/ARM64EC vs native ARM64, reading both export tables from an ARM64X reference DLL (or separate `--arm64-dll`):

```
dll-proxy-generator.exe -m x64x \
  -d mod_x64.dll -i DummyExport \
  --arm64-import-dll mod_arm64.dll \
  C:\Windows\System32\version.dll
```

Standard `arm64x` pure forwarder (no extra import) splitting two backing DLLs:

```
dll-proxy-generator.exe -m arm64x \
  --arm64-dll foo_arm64.dll --arm64-proxy-target foo_arm64 \
  --x64-dll foo_x64.dll --x64-proxy-target foo_x64 \
  -o foo.dll foo_arm64.dll
```

### Options

```
-d, --import-dll <IMPORT_DLL>                Extra DLL to import
-i, --import <IMPORT>                        Import name or ordinal (e.g. DummyExport or #1)
-p, --proxy-target <PROXY_TARGET>            Forward target; defaults to System32\<input filename>
-o, --output <OUTPUT>                        Output file; defaults to input filename in CWD
-m, --machine <MACHINE>                      Target architecture or hybrid mode [default: x64]
    --x64-dll <X64_DLL>                      Override reference DLL for x64/ARM64EC view
    --x64-proxy-target <X64_PROXY_TARGET>    Override forward target for x64/ARM64EC view
    --x64-import-dll <X64_IMPORT_DLL>        Override extra import DLL for x64/ARM64EC view
    --x64-import <X64_IMPORT>                Override extra import symbol for x64/ARM64EC view
    --arm64-dll <ARM64_DLL>                  Override reference DLL for native ARM64 view
    --arm64-proxy-target <ARM64_PROXY_TARGET> Override forward target for native ARM64 view
    --arm64-import-dll <ARM64_IMPORT_DLL>    Override extra import DLL for native ARM64 view
    --arm64-import <ARM64_IMPORT>            Override extra import symbol for native ARM64 view
-h, --help                                   Print help
-V, --version                                Print version
```

## Building & Testing

```
cargo build --release
cargo test
```

## Credits

Thanks to [@mrexodia](https://github.com/mrexodia) for the [target dll trick](https://github.com/mrexodia/perfect-dll-proxy/)
