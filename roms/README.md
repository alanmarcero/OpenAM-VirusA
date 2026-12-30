# Virus A OS 2.80 Firmware ROM Setup

This repository does **not** distribute Virus A firmware ROM files. Supply your own legally obtained Virus A OS 2.80 firmware image.

## Accepted Formats

- Official OS 2.80 archive (`Virus_A_Series_OS280-EN.zip`)
- Standard MIDI File update pair (`First_A_28.mid` + `second_A_28.mid`)
- Raw decoded 512 KB (`524,288`-byte) flash image (`.bin` / `.rom`)

Verified official OS 2.80 (`v280g`) flash image checksums:
- Size: `524,288` bytes
- CRC32: `087cd808`
- SHA-1: `fe3310a165c208473822455c75ee5b2a6de34bc8`
- Version tag: `[08-20-2001-16:58:54][v280g]`

## Loading the ROM

1. Click **`ROM`** in the top bar (or **`Load ROM...`** in Settings) and select your `.zip`, `.mid`, or `.bin` file, or drag and drop it onto the plugin window.
2. Or place the ROM files in one of the auto-discovered folders:
   - `~/Documents/Alan Marcero/OpenAM-VirusA/ROMs/`
   - `~/Documents/OpenAM-VirusA/ROMs/`
   - This local `roms/` folder when building and testing from source (git-ignored).

OpenAM-VirusA is an unofficial independent hardware-emulated software recreation.
