# OpenAM-VirusA

Hardware-emulated **Virus A Keyboard (OS 2.80)** synthesizer plugin and standalone app (**VST3 / AU / CLAP / LV2 / Standalone**) written in clean-room C++17 and JUCE 8.

![OpenAM-VirusA Keyboard](docs/screenshots/preview.png)

> *Unofficial independent hardware-emulated software recreation of the Virus A (OS 2.80).*

## What It Emulates

- **Siemens `SAB 80C535-N` @ 12 MHz** — full 256-byte IRAM stack, `IRCON`, Timer 2 auto-reload, 8-channel ADC mux (all 31 digital pots + analog post-DAC `MASTER VOLUME`), 4×8 switch matrix (27 switches), 7×8 LED matrix (50 steady yellow LEDs), 4-bit `HD44780`/`LM16255` 2×16 LCD (including custom CGRAM glyphs), 31,250 baud MIDI UART, and 128 KB battery-backed SRAM across 4×32 KB banks.
- **Motorola `DSP56303` @ 66 MHz** — 4K P / 2K X / 2K Y internal RAM plus unified 128K×24 external SRAM (`$020000..$03FFFF`), self-modifying P-RAM cache invalidation, Sine/companding ROMs, `HI08` host interface, 6-channel `ESSI0` TX (`OUT 1/2/3`) + 2-channel RX (`EXT IN`) at native **46,875 Hz** (`12 MHz / 256`), and Triple Timer 10-bit PWM driving live brightness on the **LFO 1 (`TCPR1`)** and **LFO 2 (`TCPR0`)** Rate LEDs.
- **Genuine OS 2.80 (`v280g`) Firmware (Bring Your Own ROM)** — executes a user-supplied 512 KB flash image (`CRC32=087cd808`, `SHA1=fe3310a165c208473822455c75ee5b2a6de34bc8`; `.zip`, `.mid` pair, or `.bin`) with zero synthesis shortcuts: **24 voices** via dual stacked Virus A hardware boards (2×12 voices, enabled by default with automatic idle sleep on the expansion board), 16-part multitimbral, **4×128 Single slots** (fresh boot seeds RAM Bank A with **Alan M: All-Stars** and RAM Bank B with **Alan M: Phatty + TI**, booting onto `A000 BA Air4Lfe`, while ROM Banks C/D keep the unmodified factory OS 2.80 Singles and `C127 - START -` init patch), **128 Multi presets** (remapped from RAM A/B to ROM C/D on fresh boot so factory Multis keep their original Singles), and the **built-in Demo Song** (`DEMO` or `CTRL` + `EDIT` → `STORE`). No firmware ROM files are distributed with this repository or its releases; see [`roms/README.md`](roms/README.md).
- **256 Bundled Alan M Presets (228 Unique)** — two read-only banks featured at the top of the Patch Browser (and pre-seeded into RAM Banks A and B on fresh boot; saved NVRAM/sessions still override them): **Alan M: All-Stars** (128: 30 Virus TI `va_clean`, 56 SH-01A, 42 JP-08) and **Alan M: Phatty + TI** (128: 100 Phatty Rev1, 28 Virus TI `va_clean`, overlapping Bank A's TI slots so Bank B stands alone). Selecting any preset from these read-only banks loads its raw 267-byte OS 2.80 Single Dump directly into the live edit buffer without modifying RAM A/B. See [`presets/README.md`](presets/README.md) for SHA-256 checksums and details.
- **Panoramic Virus A Keyboard UI (`1840 × 824`)** — 1997 Virus A control surface (charcoal folded steel, crimson zones, 32 fluted knobs, 27 switches including light-grey `STORE`, 52 yellow dome LEDs with 3-tier optical bloom, recessed green-yellow `LM16255` LCD, and integrated **ANALOG UNISON** ensemble module with ZDF Body Anchor and Vintage Drift) combined with oiled mahogany end cheeks, horizontal Virus kb mahogany rail, recessed ribbed Fatar `PITCH`/`MOD` wheels, and a 49-key (`C2–C6`) playable keybed over crimson felt.
- **Deep OS 2.80 Editor & Silicon Inspector** — collapsible drawers for menu-only OS 2.80 Page A/B/C parameters (`LFO 3`, Arpeggiator, Analog Boost, Vocoder, Delay Color, Ring Mod, Noise Color, Control Smooth, Bender Range, 16-Part Multi Mixer) and live dual-chip telemetry.
- **Commercial Suite Features** — Patch Browser (search, categories, favorites, user banks, 267-byte `.syx` import/export preserving `Page A #0` and reserved bytes verbatim, `.zip` bank export for the active hardware or selected user bank), A/B compare, Undo/Redo, Right-click/Alt-click parameter menu (`Lock Param` / `CC Assignment` / `Value`), MIDI Learn, Safety Limiter, Post-FX rack, and full NVRAM state persistence.

## Screenshots

| Active Performance (`lit.png`) | Deep OS 2.80 Editor (`deep_edit.png`) |
| --- | --- |
| ![Active performance state](docs/screenshots/lit.png) | ![Deep OS 2.80 Editor drawer](docs/screenshots/deep_edit.png) |

![Silicon Hardware Inspector](docs/screenshots/silicon.png)

## Plugin Identifiers

- **Formats:** Windows (`VST3`, `CLAP`, `Standalone`), macOS 11.0+ Universal `arm64;x86_64` (`VST3`, `AU`, `CLAP`, `Standalone`, `.pkg`), Linux (`VST3`, `LV2`, `CLAP`, `Standalone`)
- **AU Type / Subtype / Manufacturer:** `aumu VirA Amrc`
- **CLAP / Bundle ID:** `com.alanmarcero.openamvirusa`

## Building from Source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel 4
ctest --test-dir build -C Release --output-on-failure
```

On **Windows**, pass `-T ClangCL` when configuring (matching CI and [`build.ps1`](build.ps1)) so Visual Studio builds with ClangCL and the computed-goto DSP interpreter instead of MSVC `cl.exe`:

```powershell
cmake -S . -B build -T ClangCL -DCMAKE_BUILD_TYPE=Release
```

You can also run `./build.ps1` to configure, build, test, and package the Windows `.zip` archive in one step (pass `-Toolset ""` to fall back to MSVC `cl.exe`).

Optional CMake flags:
- `-DOPENAMVIRUSA_JUCE_DIR=<path>` — use a local JUCE 8.0.9 checkout instead of `FetchContent`.
- `-DOPENAM_CLAP_DIR=<path>` — use a local `clap-juce-extensions` checkout.
- `-DOPENAM_BUILD_CLAP=ON|OFF` — build the CLAP plugin format via `clap-juce-extensions` (default `ON`).
- `-DOPENAM_VIRUSA_EMBED_ROM_PATH=<path>` — embed a custom 512 KB Virus A ROM image.
- `-DOPENAM_VIRUSA_DEBRAND=ON` — render `OPENAM` / `VIRUS A` faceplate silkscreen marks (default `ON`).
- `-DOPENAMVIRUSA_BUILD_PLUGIN=ON|OFF` — build the JUCE VST3 / AU / CLAP / LV2 / Standalone plugin targets (default `ON`).
- `-DOPENAMVIRUSA_BUILD_TESTS=ON|OFF` — build standalone C++17 ROM, hardware, and UI tests (default `ON`).
- `-DOPENAMVIRUSA_SNAPSHOT=ON|OFF` — build the `OpenAMVirusAShot` headless screenshot and UI verification tool (default `ON`).
- `-DOPENAM_ASIO_SDK_DIR=<path>` — optional Steinberg ASIO SDK root directory on Windows (defaults to WASAPI Low-Latency & Exclusive + DirectSound; also honors `ASIO_SDK_DIR`).
- `-DOPENAM_ENABLE_JACK=ON|OFF` — enable the Linux JACK audio driver when `libjack` is available (default `ON`).

## Firmware ROM & Licensing

- All original source code in this repository is licensed under **AGPL-3.0** (see [`LICENSE`](LICENSE) and [`THIRD_PARTY.md`](THIRD_PARTY.md)).
- Bundled static fonts in [`fonts/`](fonts/) are licensed under the **SIL Open Font License 1.1** (`OFL-*.txt`).
- Bundled patch banks in [`presets/`](presets/) are authored by Alan Marcero (see [`presets/README.md`](presets/README.md)).
- No Virus A firmware ROM files are included in this repository or its releases. Supply your own Virus A OS 2.80 `.zip` / `.mid` / `.bin` ROM via `ROM`, drag-and-drop, or the auto-discovered `ROMs` folder (see [`roms/README.md`](roms/README.md)).

## License

Distributed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE) and [THIRD_PARTY.md](THIRD_PARTY.md).
