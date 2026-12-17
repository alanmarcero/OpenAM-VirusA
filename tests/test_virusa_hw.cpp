/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/VirusABoard.h"
#include "hw/VirusAHwMap.h"
#include "hw/VirusARomLoader.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int gFailures = 0;

void check(bool cond, const std::string& msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++gFailures;
        return;
    }
    std::cout << "[PASS] " << msg << "\n";
}

// Measure fundamental pitch of a clean monophonic sawtooth using interpolated upward zero crossings.
double measureZeroCrossHz(const std::vector<float>& buf, double sr) {
    const int s0 = static_cast<int>(sr * 0.08);
    const int s1 = static_cast<int>(sr * 0.34);
    std::vector<double> crossings;
    for (int i = std::max(1, s0); i < s1 && i < static_cast<int>(buf.size()); ++i) {
        if (buf[static_cast<size_t>(i - 1)] <= 0.0f && buf[static_cast<size_t>(i)] > 0.0f) {
            const double prev = buf[static_cast<size_t>(i - 1)];
            const double cur = buf[static_cast<size_t>(i)];
            crossings.push_back(static_cast<double>(i - 1) - prev / (cur - prev));
        }
    }
    if (crossings.size() < 12)
        return 0.0;
    const double avgPeriod = (crossings.back() - crossings.front()) / static_cast<double>(crossings.size() - 1);
    return (avgPeriod > 0.0) ? (sr / avgPeriod) : 0.0;
}

double renderA127NoteHz(const virusa::VirusARomImage& rom, double sampleRate) {
    virusa::VirusABoard b;
    b.loadRom(rom);
    b.boot(8000);
    const uint8_t pc127[5] = { 0xB0, 0x20, 0x00, 0xC0, 127 };
    b.pushMidiMessage(pc127, 5);
    b.runMs(160);
    b.setHostSampleRate(sampleRate);
    const uint8_t on[3] = { 0x90, 69, 100 };
    b.pushMidiMessage(on, 3);
    const int total = static_cast<int>(sampleRate * 0.38);
    std::vector<float> bufL(static_cast<size_t>(total), 0.0f);
    std::vector<float> bufR(static_cast<size_t>(total), 0.0f);
    b.renderHostBlock(bufL.data(), bufR.data(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, total);
    return measureZeroCrossHz(bufL, sampleRate);
}

void testCpuDspPrimitives() {
    virusa::Sab80c535 cpu;
    static const uint8_t prog[] = {
        0x75, 0x81, 0x7F, // MOV SP, #0x7F
        0x12, 0x00, 0x08, // LCALL 0x0008 -> pushes 0x0006 to iram[0x80..0x81]
        0x80, 0xFE,       // SJMP $
        0x74, 0x42,       // MOV A, #0x42
        0x22              // RET
    };
    cpu.setCodeBus([](uint16_t a) { return (a < sizeof(prog)) ? prog[a] : 0x00; });
    for (int i = 0; i < 6; ++i)
        cpu.step();
    check(cpu.ACC == 0x42 && cpu.PC == 0x0006 && cpu.SP == 0x7F,
          "SAB 80C535 256-byte IRAM stack (SP=0x7F -> 0x80/0x81) works without 0x7F masking");

    virusa::Dsp56303 dsp;
    dsp.writeX(0x027B00u, 0x123456u);
    check(dsp.readP(0x027B00u) == 0x123456u && dsp.readY(0x027B00u) == 0x123456u,
          "DSP56303 external SRAM ($020000..$03FFFF) is unified across P/X/Y buses");
    dsp.omr |= 0x04u;
    const int32_t sin90 = static_cast<int32_t>(dsp.readY(0x0140u) << 8) >> 8;
    check(sin90 > 8388000, "DSP56303 Sine ROM Y:$0140 returns +1.0 when OMR.DE=1");
}

void testRealRomHardware(const std::string& romPath, bool runAll512) {
    virusa::VirusARomImage rom;
    check(virusa::VirusARomLoader::loadFromFile(romPath, rom) && rom.valid,
          "Loaded Virus A OS 2.80 ROM for hardware verification");
    if (!rom.valid)
        return;

    virusa::VirusABoard board;
    board.loadRom(rom);
    const bool booted = board.boot(8000);
    const auto tel = board.captureTelemetry();
    std::cout << "[INFO] Booted=" << booted << " LCD[0]='" << tel.lcdLine0
              << "' dspInsns=" << tel.dspInsns << " unknownOps=" << tel.unknownOps << "\n";

    check(booted, "Board booted cleanly");
    check(tel.unknownOps == 0, "Zero unknown DSP56303 opcodes executed");
    check(std::string(tel.lcdLine0).find("Overture") != std::string::npos,
          "LCD booted directly onto A000 Overture K");
    check(std::memcmp(board.nvram.data() + 0x10000 + 240, "Overture K", 10) == 0,
          "SRAM Bank A initialized with 'Overture K'");
    check(std::memcmp(board.nvram.data() + 0x18000 + 240, "Low       ", 10) == 0,
          "SRAM Bank B initialized with 'Low       ' (no bank aliasing)");
    check(std::memcmp(board.nvram.data() + 0x08000 + 4, "Sequenzer ", 10) == 0,
          "SRAM Multi initialized with 'Sequenzer '");

    // Audio playback and continuous 10-bit DSP PWM breathing on LFO 1 Rate LED (TCPR1)
    board.setHostSampleRate(48000.0);
    const uint8_t noteOn[3] = { 0x90, 69, 100 };
    board.pushMidiMessage(noteOn, 3);
    std::vector<float> o1L(12000, 0.0f), o1R(12000, 0.0f);
    std::vector<float> o2L(12000, 0.0f), o2R(12000, 0.0f);
    std::vector<float> o3L(12000, 0.0f), o3R(12000, 0.0f);
    float minPwm0 = 2.0f, maxPwm0 = -1.0f;
    float minPwm1 = 2.0f, maxPwm1 = -1.0f;
    for (int off = 0; off < 12000; off += 256) {
        const int n = std::min(256, 12000 - off);
        board.renderHostBlock(o1L.data() + off, o1R.data() + off,
                              o2L.data() + off, o2R.data() + off,
                              o3L.data() + off, o3R.data() + off,
                              nullptr, nullptr, n);
        const auto t = board.captureTelemetry();
        minPwm0 = std::min(minPwm0, t.lfo1LedPwm); maxPwm0 = std::max(maxPwm0, t.lfo1LedPwm);
        minPwm1 = std::min(minPwm1, t.lfo2LedPwm); maxPwm1 = std::max(maxPwm1, t.lfo2LedPwm);
    }
    float peak = 0.0f;
    bool finite = true;
    for (size_t i = 0; i < o1L.size(); ++i) {
        if (!std::isfinite(o1L[i]) || !std::isfinite(o1R[i])) finite = false;
        peak = std::max(peak, std::max(std::abs(o1L[i]), std::abs(o1R[i])));
    }
    check(finite && peak > 0.02f && peak <= 2.0f, "MIDI Note-On produces non-silent bounded audio");
    check((maxPwm0 - minPwm0) > 0.01f || (maxPwm1 - minPwm1) > 0.01f,
          "DSP56303 TCPR1/TCPR0 LFO Rate PWM updates dynamically");

    // Verify Program Change round-trip stability after Note-On/Note-Off
    const uint8_t noteOff[3] = { 0x80, 69, 0 };
    board.pushMidiMessage(noteOff, 3);
    board.runMs(150);
    const uint8_t pc1[5] = { 0xB0, 0x20, 0x00, 0xC0, 1 };
    board.pushMidiMessage(pc1, 5);
    board.runMs(180);
    check(std::string(board.captureTelemetry().lcdLine0).find("First") != std::string::npos,
          "Program Change A1 loads 'First K' cleanly after Note-On/Off");

    const uint8_t pc127[5] = { 0xB0, 0x20, 0x00, 0xC0, 127 };
    board.pushMidiMessage(pc127, 5);
    board.runMs(180);
    check(std::string(board.captureTelemetry().lcdLine0).find("START") != std::string::npos,
          "Program Change A127 loads '- START -' cleanly");

    // Resampler pitch accuracy across 44.1 / 48 / 96 kHz relative to native 46,875 Hz (same voice slot)
    const double nativeHz = renderA127NoteHz(rom, virusa::VirusABoard::kNativeSampleRate);
    std::cout << "[INFO] A127 voice-0 native @ 46875 Hz: " << nativeHz << " Hz\n";
    for (double sr : { 44100.0, 48000.0, 96000.0 }) {
        const double hz = renderA127NoteHz(rom, sr);
        const double driftCents = (hz > 10.0 && nativeHz > 10.0) ? (1200.0 * std::log2(hz / nativeHz)) : 9999.0;
        std::cout << "[INFO] A127 voice-0 @ " << int(sr) << " Hz: " << hz
                  << " Hz (drift vs native: " << driftCents << " cents)\n";
        check(std::abs(driftCents) < 0.5, "Resampler pitch drift < 0.5 cents at " + std::to_string(int(sr)) + " Hz");
    }

    // Demo Song trigger (CTRL + EDIT -> DEMO ?, then STORE -> >>> DEMOSONG <<<)
    {
        virusa::VirusABoard demo;
        demo.loadRom(rom);
        demo.boot(8000);
        demo.setHostSampleRate(48000.0);
        demo.setSwitch(virusa::hw::kSwCtrl, true);
        demo.setSwitch(virusa::hw::kSwEdit, true);
        demo.runMs(80);
        demo.setSwitch(virusa::hw::kSwCtrl, false);
        demo.setSwitch(virusa::hw::kSwEdit, false);
        demo.runMs(80);
        demo.setSwitch(virusa::hw::kSwStore, true);
        demo.runMs(80);
        demo.setSwitch(virusa::hw::kSwStore, false);
        demo.runMs(80);
        std::vector<float> dL(48000, 0.0f), dR(48000, 0.0f);
        demo.renderHostBlock(dL.data(), dR.data(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 48000);
        float dPeak = 0.0f;
        for (size_t i = 0; i < dL.size(); ++i)
            dPeak = std::max(dPeak, std::max(std::abs(dL[i]), std::abs(dR[i])));
        const auto dt = demo.captureTelemetry();
        check(std::string(dt.lcdLine0).find("DEMO") != std::string::npos && dPeak > 0.01f,
              "Built-in ROM Demo Song starts via CTRL+EDIT -> STORE and produces audio");
    }

    // Optional full 512-preset sweep (Banks A..D) checking finite bounded audio on every Single preset
    if (runAll512) {
        virusa::VirusABoard sweep;
        sweep.loadRom(rom);
        sweep.boot(8000);
        sweep.setHostSampleRate(48000.0);
        int badCount = 0;
        float maxPeak = 0.0f;
        std::vector<float> sL(1024), sR(1024);
        for (uint8_t bank = 0; bank < 4; ++bank) {
            for (uint8_t prog = 0; prog < 128; ++prog) {
                const uint8_t msg[5] = { 0xB0, 0x20, bank, 0xC0, prog };
                sweep.pushMidiMessage(msg, 5);
                sweep.runMs(25);
                const uint8_t on[3] = { 0x90, 60, 100 };
                sweep.pushMidiMessage(on, 3);
                sweep.renderHostBlock(sL.data(), sR.data(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 1024);
                const uint8_t off[3] = { 0x80, 60, 0 };
                sweep.pushMidiMessage(off, 3);
                for (int i = 0; i < 1024; ++i) {
                    const float l = sL[static_cast<size_t>(i)];
                    const float r = sR[static_cast<size_t>(i)];
                    if (!std::isfinite(l) || !std::isfinite(r) || std::abs(l) > 4.0f || std::abs(r) > 4.0f) {
                        ++badCount;
                        break;
                    }
                    maxPeak = std::max(maxPeak, std::max(std::abs(l), std::abs(r)));
                }
            }
        }
        std::cout << "[INFO] 512-preset sweep complete: bad=" << badCount << " maxPeak=" << maxPeak << "\n";
        check(badCount == 0, "All 512 Single presets (Banks A-D) render with 0 NaNs/Infs and bounded peaks");
    }
}

} // namespace

int main(int argc, char** argv) {
    std::cout << "=== OpenAM-VirusA Hardware Bring-Up Tests ===\n";
    testCpuDspPrimitives();

    std::string romPath;
    bool runAll512 = false;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--all-512") { runAll512 = true; continue; }
        romPath = arg;
    }
    if (romPath.empty())
        romPath = virusa::VirusARomLoader::findDefaultRomPath();
    if (romPath.empty()) {
        std::cout << "[SKIP] No Virus A OS 2.80 ROM path supplied or found.\n";
        return gFailures;
    }

    testRealRomHardware(romPath, runAll512);
    if (gFailures == 0) {
        std::cout << "=== HW Tests: ALL PASSED ===\n";
        return 0;
    }
    std::cerr << "=== HW Tests: FAILED (" << gFailures << " failure(s)) ===\n";
    return 1;
}
