/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "hw/VirusAHwMap.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace virusa::params {

enum class SysExPage : uint8_t {
    PageA = 0x70, // Single bytes 0..127
    PageB = 0x71, // Single bytes 128..255
    PageC = 0x72, // Multi / Global parameters
    None  = 0x00, // Host/analog-only parameter
};

enum class ScaleStyle : uint8_t {
    Unipolar0to12,
    BipolarMinus6to6,
    ShapeWaveSawPulse,
    SustainFallInfRise,
    Balance1to2,
    Semitone48,
    KeyfollowPct,
    Percent0to100,
    Discrete,
};

struct KnobDef {
    const char* id;
    const char* name;
    const char* group;
    const char* panelLabel;
    int         hwPot;      // -1 for analog Master Volume
    SysExPage   page;
    uint8_t     paramIdx;   // 0..127 on page (255 = indirect/none)
    uint8_t     defaultVal; // 0..127 (for analog Master Volume: 0..127 mapped to 0..1)
    ScaleStyle  scale;
    bool        bipolar;
};

// All 32 front-panel knobs on the 1997 Virus A.
// Note: Master Volume is analog post-DAC; Value and Definable 1/2 are context-sensitive ADC pots.
inline constexpr std::array<KnobDef, 32> kPanelKnobs = {{
    // Left charcoal column (3)
    { "master_volume", "Master Volume",     "Master",    "VOLUME",         -1,                      SysExPage::None,  255, 112, ScaleStyle::Unipolar0to12,      false },
    { "definable_1",   "Definable 1",       "Master",    "DEFINABLE 1",    hw::kPotDefinable1,      SysExPage::None,  255,  64, ScaleStyle::Unipolar0to12,      false },
    { "definable_2",   "Definable 2",       "Master",    "DEFINABLE 2",    hw::kPotDefinable2,      SysExPage::None,  255,  64, ScaleStyle::Unipolar0to12,      false },

    // LFO 1 & LFO 2 (2)
    { "lfo1_rate",     "LFO 1 Rate",        "LFO 1",     "RATE",           hw::kPotLfo1Rate,        SysExPage::PageA,  67,  58, ScaleStyle::Unipolar0to12,      false },
    { "lfo2_rate",     "LFO 2 Rate",        "LFO 2",     "RATE",           hw::kPotLfo2Rate,        SysExPage::PageA,  79,  43, ScaleStyle::Unipolar0to12,      false },

    // OSC 1 (2)
    { "osc1_shape",    "Osc 1 Shape",       "OSC 1",     "SHAPE",          hw::kPotOsc1Shape,       SysExPage::PageA,  17, 127, ScaleStyle::ShapeWaveSawPulse,  true  },
    { "osc1_pw",       "Osc 1 Wave Sel/PW", "OSC 1",     "WAVE SEL / PW",  hw::kPotOsc1Pw,          SysExPage::PageA,  18,  64, ScaleStyle::Unipolar0to12,      false },

    // OSC 2 (5)
    { "osc2_shape",    "Osc 2 Shape",       "OSC 2",     "SHAPE",          hw::kPotOsc2Shape,       SysExPage::PageA,  22, 127, ScaleStyle::ShapeWaveSawPulse,  true  },
    { "osc2_semitone", "Osc 2 Semitone",    "OSC 2",     "SEMITONE",       hw::kPotOsc2Semitone,    SysExPage::PageA,  25,  64, ScaleStyle::Semitone48,         true  },
    { "osc2_detune",   "Osc 2 Detune",      "OSC 2",     "DETUNE",         hw::kPotOsc2Detune,      SysExPage::PageA,  26,  10, ScaleStyle::Unipolar0to12,      false },
    { "osc2_pw",       "Osc 2 Wave Sel/PW", "OSC 2",     "WAVE SEL / PW",  hw::kPotOsc2Pw,          SysExPage::PageA,  23,  64, ScaleStyle::Unipolar0to12,      false },
    { "osc2_fm_amt",   "Osc 2 FM Amount",   "OSC 2",     "FM AMOUNT",      hw::kPotOsc2FmAmount,    SysExPage::PageA,  27,   0, ScaleStyle::Unipolar0to12,      false },

    // MIXER (3)
    { "osc_balance",   "Osc Balance",       "Mixer",     "OSC BAL",        hw::kPotOscBalance,      SysExPage::PageA,  33,  66, ScaleStyle::Balance1to2,        true  },
    { "sub_osc",       "Sub Oscillator",    "Mixer",     "SUB OSC",        hw::kPotSubOsc,          SysExPage::PageA,  34,  75, ScaleStyle::Unipolar0to12,      false },
    { "osc_volume",    "Osc Volume",        "Mixer",     "OSC VOL",        hw::kPotOscVolume,       SysExPage::PageA,  36,  64, ScaleStyle::BipolarMinus6to6,   true  },

    // Center charcoal (1)
    { "value_dial",    "Value",             "Edit",      "VALUE",          hw::kPotValue,           SysExPage::None,  255,  64, ScaleStyle::Unipolar0to12,      false },

    // FILTERS (11)
    { "flt_cutoff1",   "Cutoff",            "Filters",   "CUTOFF",         hw::kPotCutoff1,         SysExPage::PageA,  40,  69, ScaleStyle::Unipolar0to12,      false },
    { "flt_resonance", "Resonance",         "Filters",   "RESONANCE",      hw::kPotResonance,       SysExPage::PageA,  42,   0, ScaleStyle::Unipolar0to12,      false },
    { "flt_env_amt",   "Filter Env Amount", "Filters",   "ENV AMOUNT",     hw::kPotFltEnvAmount,    SysExPage::PageA,  44,   0, ScaleStyle::Unipolar0to12,      false },
    { "flt_keyfollow", "Filter Keyfollow",  "Filters",   "KEYFOLLOW",      hw::kPotFltKeyFollow,    SysExPage::PageA,  46,  64, ScaleStyle::KeyfollowPct,       true  },
    { "flt_balance",   "Filter Balance",    "Filters",   "FILTER BALANCE", hw::kPotFltBalance,      SysExPage::PageA,  48,  64, ScaleStyle::Balance1to2,        true  },
    { "flt_cutoff2",   "Cutoff 2",          "Filters",   "CUTOFF 2",       hw::kPotCutoff2,         SysExPage::PageA,  41, 127, ScaleStyle::BipolarMinus6to6,   true  },
    { "flt_attack",    "Filter Attack",     "Filters",   "ATTACK",         hw::kPotFltAttack,       SysExPage::PageA,  54,   0, ScaleStyle::Unipolar0to12,      false },
    { "flt_decay",     "Filter Decay",      "Filters",   "DECAY",          hw::kPotFltDecay,        SysExPage::PageA,  55,  32, ScaleStyle::Unipolar0to12,      false },
    { "flt_sustain",   "Filter Sustain",    "Filters",   "SUSTAIN",        hw::kPotFltSustain,      SysExPage::PageA,  56,   0, ScaleStyle::Unipolar0to12,      false },
    { "flt_sus_time",  "Filter Sus Time",   "Filters",   "TIME",           hw::kPotFltSustainTime,  SysExPage::PageA,  57,  64, ScaleStyle::SustainFallInfRise, true  },
    { "flt_release",   "Filter Release",    "Filters",   "RELEASE",        hw::kPotFltRelease,      SysExPage::PageA,  58, 127, ScaleStyle::Unipolar0to12,      false },

    // AMPLIFIER (5)
    { "amp_attack",    "Amp Attack",        "Amplifier", "ATTACK",         hw::kPotAmpAttack,       SysExPage::PageA,  59,  70, ScaleStyle::Unipolar0to12,      false },
    { "amp_decay",     "Amp Decay",         "Amplifier", "DECAY",          hw::kPotAmpDecay,        SysExPage::PageA,  60,  64, ScaleStyle::Unipolar0to12,      false },
    { "amp_sustain",   "Amp Sustain",       "Amplifier", "SUSTAIN",        hw::kPotAmpSustain,      SysExPage::PageA,  61, 127, ScaleStyle::Unipolar0to12,      false },
    { "amp_sus_time",  "Amp Sus Time",      "Amplifier", "TIME",           hw::kPotAmpSustainTime,  SysExPage::PageA,  62,  64, ScaleStyle::SustainFallInfRise, true  },
    { "amp_release",   "Amp Release",       "Amplifier", "RELEASE",        hw::kPotAmpRelease,      SysExPage::PageA,  63,  62, ScaleStyle::Unipolar0to12,      false },
}};

// Deep OS 2.80 menu-only parameters (verified against Addendum OS28_INT.pdf pp. 20-33).
struct DeepParamDef {
    const char* id;
    const char* name;
    const char* section;
    SysExPage   page;
    uint8_t     paramIdx;
    uint8_t     minVal;
    uint8_t     maxVal;
    uint8_t     defaultVal;
    bool        bipolar;
};

inline constexpr std::array<DeepParamDef, 55> kDeepParams = {{
    // Oscillators & Mixer Extras
    { "osc1_wave_sel",   "Osc 1 Wave Select",   "Osc & Mix",  SysExPage::PageA, 19, 0, 63,  0, false },
    { "osc1_semitone",   "Osc 1 Semitone",      "Osc & Mix",  SysExPage::PageA, 20, 0, 127, 64, true  },
    { "osc1_keyfollow",  "Osc 1 Keyfollow",     "Osc & Mix",  SysExPage::PageA, 21, 0, 127, 96, true  },
    { "osc2_wave_sel",   "Osc 2 Wave Select",   "Osc & Mix",  SysExPage::PageA, 24, 0, 63,  0, false },
    { "sub_shape",       "Sub Osc Shape",       "Osc & Mix",  SysExPage::PageA, 35, 0, 1,   0, false },
    { "noise_volume",    "Noise Volume",        "Osc & Mix",  SysExPage::PageA, 37, 0, 127, 0, false },
    { "ringmod_volume",  "Ringmod Volume",      "Osc & Mix",  SysExPage::PageA, 38, 0, 127, 0, false },
    { "noise_color",     "Noise Color",         "Osc & Mix",  SysExPage::PageA, 39, 0, 127, 64, true },
    { "osc_init_phase",  "Osc Init Phase",      "Osc & Mix",  SysExPage::PageB, 35, 0, 127, 0, false },
    { "punch_intensity", "Punch Intensity",     "Osc & Mix",  SysExPage::PageB, 36, 0, 127, 0, false },
    { "portamento",      "Portamento Time",     "Osc & Mix",  SysExPage::PageA, 5,  0, 127, 0, false },

    // Filters & Saturation Extras
    { "saturation_curve","Saturation Curve",    "Filters+",   SysExPage::PageA, 49, 0, 6,   0, false },
    { "flt_res2",        "Resonance 2",         "Filters+",   SysExPage::PageA, 43, 0, 127, 0, false },
    { "flt_env_amt2",    "Filter 2 Env Amt",    "Filters+",   SysExPage::PageA, 45, 0, 127, 0, false },
    { "flt_keyfollow2",  "Filter 2 Keyfollow",  "Filters+",   SysExPage::PageA, 47, 0, 127, 64, true },
    { "flt1_env_pol",    "Filter 1 Env Pol",    "Filters+",   SysExPage::PageB, 30, 0, 1,   1, false },
    { "flt2_env_pol",    "Filter 2 Env Pol",    "Filters+",   SysExPage::PageB, 31, 0, 1,   1, false },
    { "flt_cutoff_link", "Cutoff 2 Link",       "Filters+",   SysExPage::PageB, 32, 0, 1,   1, false },
    { "flt_kt_base",     "Keytrack Base",       "Filters+",   SysExPage::PageB, 33, 0, 127, 36, false },

    // LFO 1/2/3 & Clock
    { "lfo1_mode",       "LFO 1 Poly/Mono",     "LFO & Mod",  SysExPage::PageA, 70, 0, 1,   0, false },
    { "lfo1_contour",    "LFO 1 Contour",       "LFO & Mod",  SysExPage::PageA, 71, 0, 127, 64, true },
    { "lfo2_mode",       "LFO 2 Poly/Mono",     "LFO & Mod",  SysExPage::PageA, 82, 0, 1,   0, false },
    { "lfo2_contour",    "LFO 2 Contour",       "LFO & Mod",  SysExPage::PageA, 83, 0, 127, 64, true },
    { "lfo3_rate",       "LFO 3 Rate",          "LFO & Mod",  SysExPage::PageB, 7,  0, 127, 64, false },
    { "lfo3_shape",      "LFO 3 Shape",         "LFO & Mod",  SysExPage::PageB, 8,  0, 5,   0, false },
    { "lfo3_mode",       "LFO 3 Mode",          "LFO & Mod",  SysExPage::PageB, 9,  0, 1,   0, false },
    { "lfo3_keyfollow",  "LFO 3 Keyfollow",     "LFO & Mod",  SysExPage::PageB, 10, 0, 127, 0, false },
    { "lfo3_dest",       "LFO 3 Destination",   "LFO & Mod",  SysExPage::PageB, 11, 0, 6,   0, false },
    { "lfo3_amount",     "LFO 3 Amount",        "LFO & Mod",  SysExPage::PageB, 12, 0, 127, 0, false },
    { "lfo3_fadein",     "LFO 3 Fade-In",       "LFO & Mod",  SysExPage::PageB, 13, 0, 127, 0, false },
    { "lfo3_clock",      "LFO 3 Clock Sync",    "LFO & Mod",  SysExPage::PageB, 21, 0, 19,  0, false },
    { "lfo1_assign_dest","LFO 1 Assign Dest",   "LFO & Mod",  SysExPage::PageB, 79, 0, 122, 0, false },
    { "lfo1_assign_amt", "LFO 1 Assign Amt",    "LFO & Mod",  SysExPage::PageB, 80, 0, 127, 64, true },
    { "lfo2_assign_dest","LFO 2 Assign Dest",   "LFO & Mod",  SysExPage::PageB, 81, 0, 122, 0, false },
    { "lfo2_assign_amt", "LFO 2 Assign Amt",    "LFO & Mod",  SysExPage::PageB, 82, 0, 127, 64, true },

    // Arpeggiator & Clock
    { "arp_mode",        "Arp Mode",            "Arp & Clk",  SysExPage::PageB, 1,  0, 6,   0, false },
    { "arp_pattern",     "Arp Pattern",         "Arp & Clk",  SysExPage::PageB, 2,  0, 31,  0, false },
    { "arp_octaves",     "Arp Octaves",         "Arp & Clk",  SysExPage::PageB, 3,  0, 3,   0, false },
    { "arp_hold",        "Arp Hold",            "Arp & Clk",  SysExPage::PageB, 4,  0, 1,   0, false },
    { "arp_note_len",    "Arp Note Length",     "Arp & Clk",  SysExPage::PageB, 5,  0, 127, 64, true },
    { "arp_swing",       "Arp Swing",           "Arp & Clk",  SysExPage::PageB, 6,  0, 127, 0, false },
    { "clock_tempo",     "Clock Tempo",         "Arp & Clk",  SysExPage::PageB, 16, 0, 127, 57, false },
    { "arp_clock",       "Arp Clock Sync",      "Arp & Clk",  SysExPage::PageB, 17, 0, 17,  6, false },
    { "lfo1_clock",      "LFO 1 Clock Sync",    "Arp & Clk",  SysExPage::PageB, 18, 0, 19,  0, false },
    { "lfo2_clock",      "LFO 2 Clock Sync",    "Arp & Clk",  SysExPage::PageB, 19, 0, 19,  0, false },
    { "delay_clock",     "Delay Clock Sync",    "Arp & Clk",  SysExPage::PageB, 20, 0, 16,  0, false },

    // FX, Vocoder & Character
    { "chorus_mix",      "Chorus Mix",          "FX & Voc",   SysExPage::PageA, 105, 0, 127, 67, false },
    { "chorus_rate",     "Chorus Rate",         "FX & Voc",   SysExPage::PageA, 106, 0, 127, 44, false },
    { "chorus_depth",    "Chorus Depth",        "FX & Voc",   SysExPage::PageA, 107, 0, 127, 85, false },
    { "chorus_feedback", "Chorus Feedback",     "FX & Voc",   SysExPage::PageA, 109, 0, 127, 64, true  },
    { "delay_mix",       "Delay Send",          "FX & Voc",   SysExPage::PageA, 113, 0, 127, 60, false },
    { "delay_time",      "Delay Time",          "FX & Voc",   SysExPage::PageA, 114, 0, 127, 64, false },
    { "delay_feedback",  "Delay Feedback",      "FX & Voc",   SysExPage::PageA, 115, 0, 127, 34, false },
    { "delay_color",     "Delay Color",         "FX & Voc",   SysExPage::PageA, 119, 0, 127, 64, true  },
    { "analog_boost_int","Analog Boost",        "FX & Voc",   SysExPage::PageB, 97,  0, 127, 0, false  },
}};

// OS 2.80 names LFO assign destinations 0..90 (RingMod). Higher values show "illegal".
inline constexpr int kLastAssignDest = 90;

// Additional Control, Common & Vocoder OS 2.80 parameters.
inline constexpr std::array<DeepParamDef, 14> kControlParams = {{
    { "analog_boost_tune","Analog Boost Tune",  "Control",    SysExPage::PageB, 98,  0, 127, 0, false  },
    { "vocoder_mode",     "Vocoder Mode",       "Control",    SysExPage::PageB, 39,  0, 12,  0, false  },
    { "input_mode",       "Input Mode",         "Control",    SysExPage::PageA, 101, 0, 3,   0, false  },
    { "key_mode",         "Key Mode",           "Control",    SysExPage::PageA, 94,  0, 5,   0, false  },
    { "ctrl_smooth",      "Control Smooth",     "Control",    SysExPage::PageB, 25,  0, 3,   0, false  },
    { "bender_up",        "Bender Range Up",    "Control",    SysExPage::PageB, 26,  0, 127, 66, true  },
    { "bender_down",      "Bender Range Down",  "Control",    SysExPage::PageB, 27,  0, 127, 62, true  },
    { "bender_scale",     "Bender Scale",       "Control",    SysExPage::PageB, 28,  0, 1,   0, false  },
    { "patch_volume",     "Patch Volume",       "Control",    SysExPage::PageA, 91,  0, 127, 95, false },
    { "panorama",         "Panorama",           "Control",    SysExPage::PageA, 10,  0, 127, 64, true  },
    { "vel_filt1_env",    "Vel -> Flt1 Env",    "Control",    SysExPage::PageB, 54,  0, 127, 64, true  },
    { "vel_volume",       "Vel -> Volume",      "Control",    SysExPage::PageB, 60,  0, 127, 100, true },
    { "global_led_mode",  "Global LED Mode",    "Control",    SysExPage::PageC, 125, 0, 9,   2, false  },
    { "part_output_sel",  "Part Output Select", "Control",    SysExPage::PageC, 41,  0, 14,  1, false  },
}};

inline constexpr const char* kCategoryNames[17] = {
    "Off", "Lead", "Bass", "Pad", "Decay", "Pluck", "Acid", "Classic",
    "Arpeggiator", "EFX", "Drums", "Percussion", "Input", "Vocoder",
    "Favourites 1", "Favourites 2", "Favourites 3"
};

inline constexpr const char* kSaturationNames[7] = {
    "Off", "Light", "Soft", "Middle", "Hard", "Digital", "Shaper"
};

inline constexpr const char* kArpModeNames[7] = {
    "Off", "Up", "Down", "Up&Down", "AsPlayed", "Random", "Chord"
};

inline constexpr const char* kKeyModeNames[6] = {
    "Poly", "Mono 1", "Mono 2", "Mono 3", "Mono 4", "Hold"
};

inline constexpr const char* kVocoderModeNames[13] = {
    "Off", "Osc", "OscHold", "Noise", "In L", "In L+R", "In R",
    "Aux1 L", "Aux1 L+R", "Aux1 R", "Aux2 L", "Aux2 L+R", "Aux2 R"
};

inline const char* categoryName(uint8_t idx) noexcept {
    if (idx < 17)
        return kCategoryNames[idx];
    return "Off";
}

// Build an 11-byte Virus A OS 2.80 parameter-change SysEx message.
inline std::array<uint8_t, 11> makeParamSysex(SysExPage page, uint8_t part,
                                              uint8_t paramIdx, uint8_t value,
                                              uint8_t deviceId = 0x10) noexcept {
    return {
        0xF0, 0x00, 0x20, 0x33, 0x01,
        static_cast<uint8_t>(deviceId & 0x7Fu),
        static_cast<uint8_t>(page),
        static_cast<uint8_t>(part & 0x7Fu),
        static_cast<uint8_t>(paramIdx & 0x7Fu),
        static_cast<uint8_t>(value & 0x7Fu),
        0xF7
    };
}

// True for an 11-byte Virus A parameter-change SysEx message (Page A/B/C: 0x70..0x72).
inline bool isVirusParamChangeSysex(const uint8_t* data, size_t size) noexcept {
    if (data == nullptr || size != 11u)
        return false;
    if (data[0] != 0xF0u || data[1] != 0x00u || data[2] != 0x20u ||
        data[3] != 0x33u || data[4] != 0x01u || data[10] != 0xF7u)
        return false;
    return data[6] == static_cast<uint8_t>(SysExPage::PageA) ||
           data[6] == static_cast<uint8_t>(SysExPage::PageB) ||
           data[6] == static_cast<uint8_t>(SysExPage::PageC);
}

namespace detail {

inline bool writeDumpSysex(uint8_t cmdByte, uint8_t bankByte, uint8_t progByte,
                           const uint8_t data256[256], uint8_t out267[267],
                           uint8_t deviceId = 0x10) noexcept {
    if (data256 == nullptr || out267 == nullptr)
        return false;
    out267[0] = 0xF0;
    out267[1] = 0x00;
    out267[2] = 0x20;
    out267[3] = 0x33;
    out267[4] = 0x01;
    out267[5] = static_cast<uint8_t>(deviceId & 0x7Fu);
    out267[6] = static_cast<uint8_t>(cmdByte & 0x7Fu);
    out267[7] = static_cast<uint8_t>(bankByte & 0x7Fu);
    out267[8] = static_cast<uint8_t>(progByte & 0x7Fu);
    uint32_t sum = static_cast<uint32_t>(out267[5]) + out267[6] + out267[7] + out267[8];
    for (int i = 0; i < 256; ++i) {
        const uint8_t b = static_cast<uint8_t>(data256[i] & 0x7Fu);
        out267[static_cast<size_t>(9 + i)] = b;
        sum += b;
    }
    out267[265] = static_cast<uint8_t>(sum & 0x7Fu);
    out267[266] = 0xF7;
    return true;
}

inline std::vector<uint8_t> makeDumpSysex(uint8_t cmdByte, uint8_t bankByte, uint8_t progByte,
                                          const uint8_t data256[256], uint8_t deviceId = 0x10) {
    if (data256 == nullptr)
        return {};
    std::vector<uint8_t> out(267, 0);
    (void)writeDumpSysex(cmdByte, bankByte, progByte, data256, out.data(), deviceId);
    return out;
}

} // namespace detail

// Write a 267-byte Virus A Single Dump SysEx frame into a caller buffer (zero heap alloc).
inline bool writeSingleDumpSysex(uint8_t bankByte, uint8_t progByte,
                                 const uint8_t patch256[256], uint8_t out267[267],
                                 uint8_t deviceId = 0x10) noexcept {
    return detail::writeDumpSysex(0x10u, bankByte, progByte, patch256, out267, deviceId);
}

// Build a 267-byte Virus A Single Dump SysEx frame, preserving Page A #0
// (Sound Version Number) and all reserved bytes verbatim.
inline std::vector<uint8_t> makeSingleDumpSysex(uint8_t bankByte, uint8_t progByte,
                                                const uint8_t patch256[256],
                                                uint8_t deviceId = 0x10) {
    return detail::makeDumpSysex(0x10u, bankByte, progByte, patch256, deviceId);
}

// Build a 267-byte Virus A Multi Dump SysEx frame (command 0x11; bank 0x00=edit, 0x01=Multi bank).
inline std::vector<uint8_t> makeMultiDumpSysex(uint8_t bankByte, uint8_t progByte,
                                               const uint8_t multi256[256],
                                               uint8_t deviceId = 0x10) {
    return detail::makeDumpSysex(0x11u, bankByte, progByte, multi256, deviceId);
}

// Parse a 267-byte Virus A Single Dump SysEx message (returns true if valid).
inline bool parseSingleDumpSysex(const uint8_t* data, size_t len,
                                 uint8_t& outBank, uint8_t& outProg,
                                 uint8_t outPatch256[256]) noexcept {
    if (data == nullptr || outPatch256 == nullptr || len != 267)
        return false;
    if (data[0] != 0xF0 || data[1] != 0x00 || data[2] != 0x20 || data[3] != 0x33 ||
        data[4] != 0x01 || data[6] != 0x10 || data[266] != 0xF7)
        return false;
    if ((data[265] & 0x80u) != 0)
        return false;
    uint32_t sum = 0;
    for (size_t i = 5; i < 265; ++i) {
        if ((data[i] & 0x80u) != 0)
            return false;
        sum += data[i];
    }
    if ((sum & 0x7Fu) != data[265])
        return false;
    outBank = data[7];
    outProg = data[8];
    for (int i = 0; i < 256; ++i)
        outPatch256[i] = data[static_cast<size_t>(9 + i)];
    return true;
}

} // namespace virusa::params
