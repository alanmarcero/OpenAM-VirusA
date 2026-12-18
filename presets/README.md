# Bundled Patch Banks

This directory contains two Access Virus A OS 2.80 Single preset banks (`256` total slots, `228` unique patches) authored by Alan Marcero and embedded directly into OpenAM-VirusA (`OpenAMVirusAPresets`) alongside the factory OS 2.80 ROM Banks C/D.

## Banks

| Display Name | File | Slots | Size | Header Bank | SHA-256 | Composition |
| --- | --- | ---: | ---: | --- | --- | --- |
| **Alan M: All-Stars** | `Alan_M_VirusA_Bank_A_AllStars.syx` | 128 (`0..127`) | 34,176 B | `1` (RAM A) | `74940559755c71f922572b720ed033809520551c565ec95452b458bb071d8830` | 30 Virus TI (`va_clean`) + 56 SH-01A (non-chord) + 42 JP-08 |
| **Alan M: Moog + TI** | `Alan_M_VirusA_Bank_B_Moog_TI.syx` | 128 (`0..127`) | 34,176 B | `2` (RAM B) | `d42d59f0cce7209f4c6b44d290bf6bae37314012cea1dae9fdd8f7b4c9191ccf` | 100 Moog Phatty Rev1 + 28 Virus TI (`va_clean`) |

- **Format:** 128 concatenated 267-byte Access Virus A OS 2.80 Single Dump SysEx frames (`F0 00 20 33 01 10 10 <bank> <prog> <256 bytes> <checksum> F7`, `A[0] = 2`, valid 7-bit payload and checksum, `B[112..121]` ASCII names, `B[123]` category bytes).
- **Bank A / Bank B Overlap:** All 28 Virus TI (`va_clean`) patches in `Alan_M_VirusA_Bank_B_Moog_TI.syx` intentionally overlap slots `000..029` of `Alan_M_VirusA_Bank_A_AllStars.syx` so Bank B stands on its own as a standalone bank dump (`256` total slots, `228` unique patches).
- **In-Plugin Behavior:** On fresh boot (when no saved session/NVRAM exists), **Alan M: All-Stars** seeds RAM Bank A (booting onto `A000 BA Air4Lfe`) and **Alan M: Moog + TI** seeds RAM Bank B, while factory Multi part bank bytes are remapped from RAM A/B to the unmodified ROM Banks C/D (including `C127 - START -`). Both banks also remain available as read-only `[F]` banks at the top of the Patch Browser (preserved across bank rescans); selecting a patch from those `[F]` banks sends its raw 267-byte Single Dump to the live edit buffer (`bank = 0`, `prog = 0x40`) so all raw OS 2.80 bytes (including `A[29]` and `B[60]`) remain intact without mutating RAM Banks A/B or ROM Banks C/D. The raw `.syx` files can also be imported or transmitted to hardware directly (`bank = 1` targets RAM A, `bank = 2` targets RAM B).

## Authorship & Licensing

All patches in this `presets/` directory are authored by **Alan Marcero** (`© 2026 Alan Marcero`). They are completely separate from the unmodified Access Virus A OS 2.80 firmware and factory preset banks in [`../roms/`](../roms/README.md) (`© 2001 by ACCESS MUSIC GMBH`, excluded from the repository's MPL-2.0 license).

OpenAM-VirusA and these banks are not made, endorsed, or supported by Access Music / Kemper GmbH, Moog Music, or Roland Corporation.
