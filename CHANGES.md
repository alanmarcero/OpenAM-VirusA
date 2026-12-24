# OpenAM-VirusA changes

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
