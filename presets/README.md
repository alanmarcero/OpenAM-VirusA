# Bundled Patch Banks

This directory contains two Virus A OS 2.80 Single preset banks (`256` total slots, `228` unique patches) authored by Alan Marcero and embedded directly into OpenAM-VirusA (`OpenAMVirusAPresets`) alongside the factory OS 2.80 ROM Banks C/D.

## Banks

| Display Name | File | Slots | Size | Header Bank | SHA-256 | Composition |
| --- | --- | ---: | ---: | --- | --- | --- |
| **Alan M: All-Stars** | `Alan_M_VirusA_Bank_A_AllStars.syx` | 128 (`0..127`) | 34,176 B | `1` (RAM A) | `90128bb5421dabeda4a476c9039d788a84a6044367c450389f0cd6de81f13b70` | 30 Virus TI (`va_clean`) + 56 SH-01A (non-chord) + 42 JP-08 |
| **Alan M: Phatty + TI** | `Alan_M_VirusA_Bank_B_Phatty_TI.syx` | 128 (`0..127`) | 34,176 B | `2` (RAM B) | `c4d113205b69ed6f92f09c561d369f39863e809ed2f1fd94a742770649b81481` | 100 Phatty Rev1 + 28 Virus TI (`va_clean`) |

- **Format:** 128 concatenated 267-byte Virus A OS 2.80 Single Dump SysEx frames (`F0 00 20 33 01 10 10 <bank> <prog> <256 bytes> <checksum> F7`, `A[0] = 2`, valid 7-bit payload and checksum, `B[112..121]` ASCII names, `B[123]` category bytes).
- **Bank A / Bank B Overlap:** All 28 Virus TI (`va_clean`) patches in `Alan_M_VirusA_Bank_B_Phatty_TI.syx` intentionally overlap slots `000..029` of `Alan_M_VirusA_Bank_A_AllStars.syx` so Bank B stands on its own as a standalone bank dump (`256` total slots, `228` unique patches).
- **In-Plugin Behavior:** On fresh boot (when no saved session/NVRAM exists), **Alan M: All-Stars** seeds RAM Bank A (booting onto `A000 BA Air4Lfe`) and **Alan M: Phatty + TI** seeds RAM Bank B, while factory Multi part bank bytes are remapped from RAM A/B to the unmodified ROM Banks C/D (including `C127 - START -`). Both banks also remain available as read-only `[F]` banks at the top of the Patch Browser (preserved across bank rescans); selecting a patch from those `[F]` banks sends its raw 267-byte Single Dump to the live edit buffer (`bank = 0`, `prog = 0x40`) so all raw OS 2.80 bytes (including `A[29]` and `B[60]`) remain intact without mutating RAM Banks A/B or ROM Banks C/D. The raw `.syx` files can also be imported or transmitted to hardware directly (`bank = 1` targets RAM A, `bank = 2` targets RAM B).

## Authorship & Licensing

All patches in this `presets/` directory are authored by **Alan Marcero** (`© 2026 Alan Marcero`). They are completely separate from the unmodified Virus A OS 2.80 firmware and factory preset banks in [`../roms/`](../roms/README.md) (excluded from the repository's MPL-2.0 license).

OpenAM-VirusA and these banks are independent works and are not affiliated with or endorsed by any hardware manufacturer.
