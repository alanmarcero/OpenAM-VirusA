/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "VirusAParams.h"

#include <juce_audio_basics/juce_audio_basics.h>

#include <algorithm>
#include <cstring>

namespace virusa::params {

// OS 2.80 LFO assign destinations. The LCD shows an arrow where these names have '>'.
inline constexpr const char* kAssignDestNames[kLastAssignDest + 1] = {
    "Off", "PatchVol", "ChannelVol", "Panorama", "Transpose", "Portamento", "Osc1Shape", "Osc1PlsWdh",
    "Osc1WavSel", "Osc1Pitch", "Osc1Keyflw", "Osc2Shape", "Osc2PlsWdh", "Osc2WavSel", "Osc2Pitch",
    "Osc2Detune", "Osc2FmAmt", "Osc2EnvAmt", "FmEnvAmt", "Osc2Keyflw", "OscBalance", "SubOscVol",
    "OscMainVol", "NoiseVol", "Cutoff", "Cutoff2", "Filt1Reso", "Filt2Reso", "Flt1EnvAmt", "Flt2EnvAmt",
    "Flt1Keyflw", "Flt2Keyflw", "FltBalance", "FltAttack", "FltDecay", "FltSustain", "FltSusTime",
    "FltRelease", "AmpAttack", "AmpDecay", "AmpSustain", "AmpSusTime", "AmpRelease", "Lfo1Rate", "Lfo1Symmet",
    "Lfo1>Osc1", "Lfo1>Osc2", "Lfo1>PlsWd", "Lfo1>Reso", "Lfo1>FltGn", "Lfo2Rate", "Lfo2Symmet", "Lfo2>Shape",
    "Lfo2>Fm", "Lfo2>Cut1", "Lfo2>Cut2", "Lfo2>Pan", "Lfo3Rate", "Lfo3OscAmt", "UniDetune", "UniSpread",
    "UniLfoPhs", "ChorusMix", "ChorusRate", "ChorusDpth", "ChorusDly", "ChorusFeed", "EffectSend",
    "DelayTime", "DelayFeed", "DelayRate", "DelayDepth", "Osc1ShpVel", "Osc2ShpVel", "PlsWhdVel", "FmAmtVel",
    "Flt1EnvVel", "Flt2EnvVel", "Reso1Vel", "Reso2Vel", "AmpVel", "PanVel", "Ass1Amt1", "Ass2Amt1",
    "Ass2Amt2", "Ass3Amt1", "Ass3Amt2", "Ass3Amt3", "OscInitPhs", "PunchInt", "RingMod"
};

template <size_t N>
bool lookupName(const char* const (&names)[N], int val, juce::String& out) {
    if (val < 0 || static_cast<size_t>(val) >= N)
        return false;
    out = names[static_cast<size_t>(val)];
    return true;
}

// The value text that the OS 2.80 LCD shows, for host parameters and the Deep drawer.
inline juce::String formatParamValue(const DeepParamDef& d, int val) {
    juce::String name;
    if (std::strcmp(d.id, "saturation_curve") == 0 && lookupName(kSaturationNames, val, name))
        return name;
    if (std::strcmp(d.id, "arp_mode") == 0 && lookupName(kArpModeNames, val, name))
        return name;
    if (std::strcmp(d.id, "key_mode") == 0 && lookupName(kKeyModeNames, val, name))
        return name;
    if (std::strcmp(d.id, "vocoder_mode") == 0 && lookupName(kVocoderModeNames, val, name))
        return name;
    if (std::strstr(d.id, "assign_dest") != nullptr)
        return kAssignDestNames[std::clamp(val, 0, kLastAssignDest)];
    if (std::strcmp(d.id, "clock_tempo") == 0)
        return juce::String(val + 63) + " BPM";
    if (std::strcmp(d.id, "arp_swing") == 0)
        return juce::String(50.0 + val * 25.0 / 127.0, 1) + "%";
    // OS 2.80 counts octaves and arp patterns from 1.
    if (std::strcmp(d.id, "arp_octaves") == 0 || std::strcmp(d.id, "arp_pattern") == 0)
        return juce::String(val + 1);
    // The OS 2.80 LCD shows Sin, Tri, then 3..64.
    if (std::strstr(d.id, "wave_sel") != nullptr)
        return val == 0 ? "Sin" : (val == 1 ? "Tri" : juce::String(val + 1));
    // At 0, OS 2.80 turns the phase reset and the boost off.
    if (val == 0 && (std::strcmp(d.id, "osc_init_phase") == 0 || std::strcmp(d.id, "analog_boost_int") == 0))
        return "Off";
    // The OS 2.80 note table runs C-2..G8, so middle C (60) is C3.
    if (std::strcmp(d.id, "flt_kt_base") == 0)
        return juce::MidiMessage::getMidiNoteName(val, true, true, 3);
    if (std::strcmp(d.id, "global_led_mode") == 0) {
        static constexpr const char* kLed[10] = {
            "Lfo", "ExtIn", "Auto", "Output1", "Output2", "Output3", "Aux1", "Aux2", "Steal", "---"
        };
        if (lookupName(kLed, val, name))
            return name;
    }
    if (std::strcmp(d.id, "input_mode") == 0) {
        static constexpr const char* kInput[4] = { "Off", "Dynamic", "Static", "ToEffects" };
        if (lookupName(kInput, val, name))
            return name;
    }
    if (std::strcmp(d.id, "ctrl_smooth") == 0) {
        static constexpr const char* kSmooth[4] = { "Off", "On", "Auto", "Note" };
        if (lookupName(kSmooth, val, name))
            return name;
    }
    if (std::strcmp(d.id, "part_output_sel") == 0) {
        static constexpr const char* kOut[15] = {
            "Out1 L", "Out1 L+R", "Out1 R", "Out2 L", "Out2 L+R", "Out2 R",
            "Out3 L", "Out3 L+R", "Out3 R", "Aux1 L", "Aux1 L+R", "Aux1 R",
            "Aux2 L", "Aux2 L+R", "Aux2 R"
        };
        if (lookupName(kOut, val, name))
            return name;
    }
    if (std::strcmp(d.id, "sub_shape") == 0) {
        static constexpr const char* kSub[2] = { "Square", "Triangle" };
        if (lookupName(kSub, val, name))
            return name;
    }
    if (std::strcmp(d.id, "flt1_env_pol") == 0 || std::strcmp(d.id, "flt2_env_pol") == 0) {
        static constexpr const char* kPol[2] = { "Neg", "Pos" };
        if (lookupName(kPol, val, name))
            return name;
    }
    if (std::strcmp(d.id, "bender_scale") == 0) {
        static constexpr const char* kScale[2] = { "Lin", "Exp" };
        if (lookupName(kScale, val, name))
            return name;
    }
    if (std::strcmp(d.id, "lfo1_mode") == 0 || std::strcmp(d.id, "lfo2_mode") == 0 ||
        std::strcmp(d.id, "lfo3_mode") == 0) {
        static constexpr const char* kMode[2] = { "Poly", "Mono" };
        if (lookupName(kMode, val, name))
            return name;
    }
    if (std::strcmp(d.id, "lfo3_shape") == 0) {
        static constexpr const char* kShp[6] = { "Sine", "Tri", "Saw", "Square", "S&H", "S&G" };
        if (lookupName(kShp, val, name))
            return name;
    }
    if (std::strcmp(d.id, "lfo3_dest") == 0) {
        static constexpr const char* kDst[7] = { "Osc1", "Osc1+2", "Osc2", "Pw1", "Pw1+2", "Pw2", "SyncPhase" };
        if (lookupName(kDst, val, name))
            return name;
    }
    if (std::strstr(d.id, "_clock") != nullptr) {
        static constexpr const char* kClk[20] = {
            "Off", "1/64", "1/32", "1/16", "1/8", "1/4", "1/2", "3/64",
            "3/32", "3/16", "3/8", "1/24", "1/12", "1/6", "1/3", "2/3", "3/4",
            "1/1", "2/1", "4/1"
        };
        if (lookupName(kClk, val, name))
            return name;
    }
    if (d.bipolar)
        return juce::String((val - 64 >= 0 ? "+" : "")) + juce::String(val - 64);
    if (d.maxVal == 1)
        return (val != 0) ? "ON" : "OFF";
    return juce::String(val);
}

} // namespace virusa::params
