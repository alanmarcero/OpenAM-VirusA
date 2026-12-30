# OpenAM-VirusA changes

## 1.0.11
- Add top-level MIDI Learn and MIDI Unlearn items to every parameter right-click menu, an in-editor MIDI Learn status and confirmation banner (Esc or click to cancel), and friendly parameter names in the footer bar while learning.
- Prioritize Esc to cancel active MIDI Learn before closing overlays or triggering panic, bypass Bank Select when CC 0 or CC 32 is consumed by MIDI Learn/mapping, and ignore Channel Mode Messages (CC 120-127) during MIDI Learn.

## 1.0.10
- Removed firmware ROM files from the repository and release builds (bring your own Virus A OS 2.80 `.zip`, `.mid` pair, or 512 KB `.bin` ROM via `ROM`, drag-and-drop, or the `ROMs` folder).
- Expanded LCD partial repaint and paint-clip margins to cover the full LCD backlight ambient spill.
- Fixed top-bar stereo peak meter decay so slow release tails always settle cleanly to zero.

## 1.0.9
- Accelerated `DSP56303` and `80C535` real-time DAW throughput on Windows (`preserve_most` cold helpers on x64/ARM64, in-object memory arrays, `OMR.DE` sine/companding ROM overlay, fast linear dual-parallel AGU, direct `80C535` fast-memory reads/writes, SSE2 polyphase resampler, `DualBoardPool` dual-board worker, dirty-driven parameter sync, skipped disabled aux-bus resampling, and lock-free `getProgramName`).

## 1.0.8
- Added a 20 px bottom footer bar across all editor views (Hero, Deep Edit, and Silicon Inspector) showing the plugin version (`v1.0.8`) in the bottom-right corner clear of the 18x18 resize grip, piano keys, wood cheeks, and drawer controls.

## 1.0.7
- Raised polyphony to 24 voices by stacking two Virus A hardware boards (2x12 voices, enabled by default) with per-channel least-busy / round-robin Note On routing, exact `(channel, note)` Note Off ownership, Mono/Hold/Arp primary-board routing, full state/parameter/SysEx/MIDI mirroring, and automatic idle sleep on the secondary board for ~zero idle CPU overhead.
- Excluded `python`, `python3*`, and `pythonw` helper processes from `LastSessionState` auto-persistence.
- Hardened Windows CI to assert non-empty `Contents/x86_64-win/*.vst3` before `pluginval` and packaging, and enabled MSVC `/Zc:lambda` compatibility.

## 1.0.6
- Synchronized 16-part Multi Mix strip volume and pan controls with live emulated RAM so first drags never jump, added Multi strip context menus, and linked `F1+F2` Value menu edits.
- Fixed HD44780 mirrored CGRAM character decoding and LCD contrast styling, added hold-to-repeat on `<` and `>`, and completed section-qualified panel, wheel, meter, and Single/Multi `.syx` tooltips.
- Direct value entry parses formatted parameter text (with `+0` bipolar presets), async dialogs use `SafePointer`, and resetting to default clears active MIDI CC overrides.

## 1.0.5
- Set JUCEApplicationBase::createInstance in OpenAMVirusAShot before GUI initialization for headless X11 menu verification.

## 1.0.4
- Osc 1 and Osc 2 Wave Select show Sin, Tri and 3 to 64 in the host, the knob tooltip, the Deep drawer and the Value menu, as the OS 2.80 display does. They showed 0 to 63, so every wave after Tri read one lower than the display.
- The < and > patch button tooltips no longer promise hold to repeat. Each click steps one patch.
- Osc Init Phase and Analog Boost Intensity show Off at 0, as the OS 2.80 display does. They showed 0.
- Arp Pattern shows 1 to 32, as the OS 2.80 display does. It showed 0 to 31.

## 1.0.3
- Fast host automation reaches the firmware intact, at most as fast as a MIDI cable carries it. A change every 16 samples overflowed the OS 2.80 MIDI input, left wrong values on the board and played the next note 5.5 dB quieter until the program was loaded again.
- The Deep drawer mixer strips set the level and pan of their own part. They sent CC 7 and CC 10 on the MIDI channel with the part's number, which a part on another channel ignores.
- Host parameter text for the panel knobs and the Deep and Control parameters shows the OS 2.80 LCD values, such as 120 BPM or Cutoff, and typed values parse back. Hosts showed the raw byte (Clock Tempo 57 for 120 BPM).
- LFO 1 and LFO 2 assign destinations above RingMod, the last OS 2.80 destination, go to the board as RingMod (the LCD showed "illegal"). The host range stays 0 to 122.
- The SysEx import message counts only the patches stored to RAM. A file with a ROM C dump and a RAM A dump reported 2 patches with one stored.
- The SoftClip safety limiter passes audio below 0.70 x the ceiling unchanged.
- Switch parameters restore as fully on or off when a session loads.
- The ANALOG unison menu has a Lock / CC / Value item for the model, body and vintage parameters.
- The plugin reports a 956 s tail, which covers the longest release through the Virus delay at its maximum and the Post-FX echoes (it reported 4 s), so offline bounces keep the whole tail.
- Standalone crash recovery reads the settings file the app writes.
- Four bundled presets have new names: All-Stars 011 and Phatty + TI 109 are LD Accent, Phatty + TI 028 is BA Mini Rs, and Phatty + TI 000 is BA AlwMini.
- The Settings Guide lists the file types that drag and drop imports and only the controls this editor has.
- The README lit and silicon images show the patch's own LEDs and LCD.
