/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include <cstdint>

namespace virusa::hw {

// Hardware ADC pot indices (mux[1:0] << 3 | adcCh[2:0]), verified against OS 2.80 (v280g).
// Note: MASTER VOLUME is an analog stereo output gain stage post-DAC; ADC slot 0 is unused.
enum PotId : int {
    kPotUnused0        = 0,
    kPotLfo2Rate       = 1,
    kPotOsc2Pw         = 2,
    kPotOscBalance     = 3,
    kPotCutoff1        = 4,
    kPotResonance      = 5,
    kPotFltDecay       = 6,
    kPotAmpDecay       = 7,
    kPotDefinable1     = 8,
    kPotOsc1Pw         = 9,
    kPotOsc2Detune     = 10,
    kPotOscVolume      = 11,
    kPotFltAttack      = 12,
    kPotFltKeyFollow   = 13,
    kPotFltSustainTime = 14,
    kPotAmpSustainTime = 15,
    kPotDefinable2     = 16,
    kPotOsc1Shape      = 17,
    kPotOsc2Semitone   = 18,
    kPotSubOsc         = 19,
    kPotCutoff2        = 20,
    kPotFltEnvAmount   = 21,
    kPotFltSustain     = 22,
    kPotAmpSustain     = 23,
    kPotLfo1Rate       = 24,
    kPotOsc2Shape      = 25,
    kPotOsc2FmAmount   = 26,
    kPotValue          = 27,
    kPotAmpAttack      = 28,
    kPotFltBalance     = 29,
    kPotFltRelease     = 30,
    kPotAmpRelease     = 31,
};

// Hardware 4x8 tactile switch matrix indices (row * 8 + bit), verified against OS 2.80 (v280g).
// All 27 Virus A switches reside in rows 0..3, bits 0..6 (plus unused slots 7, 14, 15, 23, 31).
enum SwitchId : int {
    kSwLfo1KeyFollow = 0,
    kSwMulti         = 1,
    kSwLfo1EnvMode   = 2,
    kSwLfo2KeyTrig   = 3,
    kSwCtrl          = 4,
    kSwEdit          = 5,
    kSwLfo2EnvMode   = 6,

    kSwFiltEnvMod    = 8,
    kSwSaturation    = 9,
    kSwFilt1Select   = 10,
    kSwSingle        = 11,
    kSwFilt2Select   = 12,
    kSwSync          = 13,

    kSwTransposeDown = 16,
    kSwTransposeUp   = 17,
    kSwLfo2Amount    = 18,
    kSwLfo2Shape     = 19,
    kSwLfo1Amount    = 20,
    kSwLfo1Shape     = 21,
    kSwStore         = 22,

    kSwValueDown     = 24,
    kSwParamPrev     = 25,
    kSwParamNext     = 26,
    kSwValueUp       = 27,
    kSwFilt1Mode     = 28,
    kSwFilt2Mode     = 29,
    kSwFiltRouting   = 30,
};

// Helper: bit offset into VirusABoard::Telemetry::ledBits (7 columns x 8 bits).
constexpr int ledBit(int col, int bit) { return col * 8 + bit; }

// All 50 matrix yellow LED bit positions, verified against OS 2.80 (v280g).
// The remaining 2 yellow LEDs (LFO 1 Rate, LFO 2 Rate) are continuous 10-bit DSP PWM outputs
// (TCPR1 -> lfo1LedPwm, TCPR0 -> lfo2LedPwm).
namespace LedBit {
    // 13 switch-cap / toggle LEDs
    constexpr int kLfo1KeyFollow = ledBit(0, 0);
    constexpr int kMulti         = ledBit(0, 1);
    constexpr int kLfo1EnvMode   = ledBit(0, 2);
    constexpr int kLfo2KeyTrig   = ledBit(0, 3);
    constexpr int kCtrl          = ledBit(0, 4);
    constexpr int kEdit          = ledBit(0, 5);
    constexpr int kLfo2EnvMode   = ledBit(0, 6);
    constexpr int kFiltEnvMod    = ledBit(1, 0);
    constexpr int kSaturation    = ledBit(1, 1);
    constexpr int kFilt1Select   = ledBit(1, 2);
    constexpr int kSingle        = ledBit(1, 3);
    constexpr int kFilt2Select   = ledBit(1, 4);
    constexpr int kSync          = ledBit(1, 5);

    // 5 Transpose LEDs (-2, -1, 0, +1, +2)
    constexpr int kTransposeM2   = ledBit(2, 0);
    constexpr int kTransposeM1   = ledBit(2, 7);
    constexpr int kTranspose0    = ledBit(3, 0);
    constexpr int kTransposeP1   = ledBit(3, 7);
    constexpr int kTransposeP2   = ledBit(2, 3);

    // 5 LFO 1 Shape LEDs (Tri, Saw, Square, S&H, S&G)
    constexpr int kLfo1Tri       = ledBit(5, 5);
    constexpr int kLfo1Saw       = ledBit(5, 7);
    constexpr int kLfo1Square    = ledBit(4, 7);
    constexpr int kLfo1SH        = ledBit(4, 5);
    constexpr int kLfo1SG        = ledBit(4, 0);

    // 5 LFO 1 Amount target LEDs (Osc 1, Osc 2, PW 1+2, Reso 1+2, Filt Gain)
    constexpr int kLfo1AmtOsc1   = ledBit(2, 2);
    constexpr int kLfo1AmtOsc2   = ledBit(4, 2);
    constexpr int kLfo1AmtPw12   = ledBit(4, 1);
    constexpr int kLfo1AmtReso   = ledBit(4, 4);
    constexpr int kLfo1AmtFltGn  = ledBit(5, 6);

    // 5 LFO 2 Shape LEDs (Tri, Saw, Square, S&H, S&G)
    constexpr int kLfo2Tri       = ledBit(4, 6);
    constexpr int kLfo2Saw       = ledBit(4, 3);
    constexpr int kLfo2Square    = ledBit(3, 1);
    constexpr int kLfo2SH        = ledBit(2, 5);
    constexpr int kLfo2SG        = ledBit(3, 5);

    // 5 LFO 2 Amount target LEDs (Shape 1+2, FM Amt, Filter 1, Filter 2, Pan)
    constexpr int kLfo2AmtShape  = ledBit(2, 1);
    constexpr int kLfo2AmtFm     = ledBit(3, 6);
    constexpr int kLfo2AmtFilt1  = ledBit(2, 6);
    constexpr int kLfo2AmtFilt2  = ledBit(3, 4);
    constexpr int kLfo2AmtPan    = ledBit(2, 4);

    // 4 Filter 1 Mode LEDs (LP, HP, BP, BS)
    constexpr int kFilt1Lp       = ledBit(5, 1);
    constexpr int kFilt1Hp       = ledBit(6, 1);
    constexpr int kFilt1Bp       = ledBit(3, 3);
    constexpr int kFilt1Bs       = ledBit(6, 3);

    // 4 Filter 2 Mode LEDs (LP, HP, BP, BS)
    constexpr int kFilt2Lp       = ledBit(5, 0);
    constexpr int kFilt2Hp       = ledBit(3, 2);
    constexpr int kFilt2Bp       = ledBit(5, 3);
    constexpr int kFilt2Bs       = ledBit(6, 0);

    // 4 Filter Routing LEDs (SER 4, SER 6, PAR 4, SPLIT)
    constexpr int kRouteSer4     = ledBit(5, 2);
    constexpr int kRouteSer6     = ledBit(6, 2);
    constexpr int kRoutePar4     = ledBit(5, 4);
    constexpr int kRouteSplit    = ledBit(6, 4);
} // namespace LedBit

inline bool isLedLit(uint64_t ledBits, int bitIdx) {
    if (bitIdx < 0 || bitIdx >= 56)
        return false;
    return ((ledBits >> bitIdx) & 1ULL) != 0;
}

} // namespace virusa::hw
