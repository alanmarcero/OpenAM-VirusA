/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/VirusABoard.h"
#include "hw/VirusAHwMap.h"
#include "hw/VirusARomLoader.h"
#include "VirusAParams.h"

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

    // Regression: SAB 80C535 JBC RI -> MOV A, SBUF in turboMidi must not clobber SBUF_rx
    {
        virusa::Sab80c535 u;
        static const uint8_t uprog[] = {
            0x78, 0x30,             // 00: MOV R0, #0x30 (init before enabling UART IRQ)
            0x75, 0x98, 0x50,       // 02: MOV SCON, #0x50 (REN=1)
            0x75, 0xA8, 0x90,       // 05: MOV IEN0, #0x90 (EA|ES)
            0x80, 0xFE,             // 08: SJMP $
            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, // 0A..22
            // 0x0023 UART ISR: burn 12 cycles (5x PUSH) then JBC RI before MOV A, SBUF
            0xC0, 0xD0, 0xC0, 0xE0, 0xC0, 0x82, 0xC0, 0x83, 0xC0, 0xF0, // 23..2C
            0x10, 0x98, 0x0B,       // 2D: JBC RI, +0x0B -> 0x3B
            0xD0, 0xF0, 0xD0, 0x83, 0xD0, 0x82, 0xD0, 0xE0, 0xD0, 0xD0, 0x32, // 30..3A RETI
            0xE5, 0x99,             // 3B: MOV A, SBUF
            0xF6,                   // 3D: MOV @R0, A
            0x08,                   // 3E: INC R0
            0x80, 0xEF              // 3F: SJMP 0x30
        };
        u.setCodeBus([](uint16_t a) { return (a < sizeof(uprog)) ? uprog[a] : 0x00; });
        u.setTurboMidi(true);
        u.queueUartRx(0x90);
        u.queueUartRx(0x3C);
        u.queueUartRx(0x7F);
        for (int i = 0; i < 400; ++i) u.step();
        check(u.iram[0x30] == 0x90 && u.iram[0x31] == 0x3C && u.iram[0x32] == 0x7F,
              "SAB 80C535 turboMidi preserves unread SBUF_rx across JBC RI -> MOV A, SBUF");
    }

    // Regression: DSP56303 REG_A2 sign-extension, L:ea->A10 preserves A2, SR_S1 limiting, step() after runInstructions()
    {
        virusa::Dsp56303 d;
        d.hi08.booting = false;
        d.writeP(1, 0x000000u); // NOP (initializes compileHandler on first runInstructions)
        d.pc = 1;
        d.runInstructions(1);
        d.a = -1LL << 48; // A2 = 0xFF
        d.x0 = 0;
        d.writeP(2, 0x200000u | (0x0Au << 13) | (0x04u << 8)); // MOVE A2, X0
        d.pc = 2;
        d.step();
        const uint32_t a2Read = d.x0;
        d.x0 = 0;
        d.pc = 2;
        d.runInstructions(1);
        check(a2Read == 0xFFFFFFu && d.x0 == 0xFFFFFFu,
              "DSP56303 REG_A2 sign-extends 8-bit extension to 24 bits in step() and runInstructions()");

        // L:$10 -> A10 (0x409000) preserves A2 = 0xFF instead of sign-extending A1
        d.a = -1LL << 48;
        d.writeX(0x10, 0x123456u);
        d.writeY(0x10, 0x789ABCu);
        d.writeP(4, 0x409000u);
        d.pc = 4;
        d.runInstructions(1);
        const bool a10Ok = (((d.a >> 48) & 0xFF) == 0xFF) &&
                           (((d.a >> 24) & 0xFFFFFF) == 0x123456) &&
                           ((d.a & 0xFFFFFF) == 0x789ABC);
        check(a10Ok, "DSP56303 MOVE L:$10, A10 preserves A2 extension byte");

        // SR_S1 scaling (+0x40000000000000 must saturate positive to 0x7FFFFF, not wrap negative)
        d.sr |= virusa::Dsp56303::SR_S1;
        d.a = 0x0040000000000000LL;
        d.writeP(3, 0x200000u | (0x0Eu << 13) | (0x04u << 8)); // MOVE A, X0
        d.pc = 3;
        d.runInstructions(1);
        check(d.x0 == 0x7FFFFFu && (d.sr & virusa::Dsp56303::SR_L) != 0,
              "DSP56303 SR_S1 scale-up saturates +0x40000000000000 to +0x7FFFFF without sign flip");

        // RND and MACR 56-bit overflow must set V and sticky L
        d.sr = 0x0300u;
        d.a = 0x007FFFFFFFFFFFFELL;
        d.writeP(5, 0x200011u); // RND A
        d.pc = 5;
        d.step();
        const bool rndStepOk = (d.a == -0x0080000000000000LL) &&
                               ((d.sr & (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L)) ==
                                (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L));
        d.sr = 0x0300u;
        d.a = 0x007FFFFFFFFFFFFELL;
        d.x0 = 0x7FFFFFu;
        d.writeP(6, 0x200083u); // MACR +X0, X0, A
        d.pc = 6;
        d.runInstructions(1);
        const bool macrRunOk = ((d.sr & (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L)) ==
                                (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L));
        check(rndStepOk && macrRunOk, "DSP56303 RND and MACR set V|L on 56-bit overflow");

        // Wave 2C regressions: NN/NR, CMPM -2^55, ADC src=-1 C=1, DIV neg divisor, S0/S1 RND
        bool nnNrOk = true;
        d.writeP(7, 0x0E4050u); // JNN $50
        d.writeP(8, 0x0EC050u); // JNR $50
        for (int mask = 0; mask < 8; ++mask) {
            const uint32_t ccr = ((mask & 1) ? virusa::Dsp56303::SR_Z : 0u)
                               | ((mask & 2) ? virusa::Dsp56303::SR_U : 0u)
                               | ((mask & 4) ? virusa::Dsp56303::SR_E : 0u);
            const bool nr = (mask & 1) || (!(mask & 2) && !(mask & 4));
            d.sr = 0x0300u | ccr; d.pc = 7; d.runInstructions(1); if ((d.pc == 0x50u) != !nr) nnNrOk = false;
            d.sr = 0x0300u | ccr; d.pc = 8; d.runInstructions(1); if ((d.pc == 0x50u) != nr) nnNrOk = false;
        }
        check(nnNrOk, "DSP56303 NN/NR condition codes match DSP56300FM");
        d.writeP(9, 0x200007u); d.a = -0x0080000000000000LL; d.b = 0; d.sr = 0x0300u; d.pc = 9; d.step();
        check((d.sr & (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L)) == (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L), "DSP56303 CMPM -2^55 sets V|L");
        d.writeP(10, 0x200021u); d.a = 0x1000000LL; d.x1 = 0xFFFFFFu; d.x0 = 0xFFFFFFu; d.sr = 0x0301u; d.pc = 10; d.step();
        check((d.sr & virusa::Dsp56303::SR_C) != 0u, "DSP56303 ADC sets carry when X=-1, C=1");
        d.writeP(11, 0x018040u); d.a = 0x00100000000000LL; d.x0 = 0xA00000u; d.sr = 0x0300u; d.pc = 11; d.step();
        check((d.sr & virusa::Dsp56303::SR_C) == 0u, "DSP56303 DIV clears C when result bit 55 is set");
        d.a = 0x00000001000000LL; d.sr = 0x0300u | virusa::Dsp56303::SR_S0; d.pc = 5; d.step();
        const bool rndS0 = (d.a == 0);
        d.a = 0x00000000500000LL; d.sr = 0x0300u | virusa::Dsp56303::SR_S1; d.pc = 5; d.step();
        check(rndS0 && d.a == 0x00000000800000LL, "DSP56303 RND respects SR_S0/SR_S1");

        // EXTRACT sign-extends beyond bit 55 when offset + width > 56
        d.writeP(0x134, 0x0C1801u); // EXTRACT #CO, A, B
        d.writeP(0x135, (42u << 12) | 52u);
        d.a = (static_cast<int64_t>(0xFFD3462A3BFAC261ULL) << 8) >> 8;
        d.b = 0; d.sr = 0x0300u; d.pc = 0x134; d.step();
        check(d.b == -3LL, "DSP56303 EXTRACT sign-extends across bit 55 when offset+width > 56");

        // Regression: runInstructions() parallel moves to A0/A1/A2/B0/B1/B2 match step() (isAccReg, not just REG_A/B)
        {
            const uint32_t ops[] = {
                0x2C1280u, // MPY +X0,X0,A  #$12,A1  (ParPm2Imm)
                0x208C10u, // ADD B,A       X0,A1    (ParPm2Reg)
                0x50A080u, // MPY +X0,X0,A  X:$20,A0 (FastPm4Mpy)
                0x54A010u, // ADD B,A       X:$20,A1 (ParPm4Single)
                0x409000u, // MOVE          L:$10,A10 (ParLMove read)
                0x441000u, // MOVE          A,L:$10   (ParLMove write)
            };
            bool parOk = true;
            d.writeP(0x142, 0x000000u);
            for (uint32_t op : ops) {
                d.writeP(0x140, op);
                d.writeP(0x141, 0x000000u);
                auto init = [&]() {
                    d.a = 0x00112233445566LL; d.b = 0x00010203040506LL;
                    d.x0 = 0x400000u; d.y0 = 0x200000u; d.sr = 0x0300u;
                    d.writeX(0x20, 0xABCDEFu); d.writeX(0x10, 0x123456u); d.writeY(0x10, 0x789ABCu);
                    d.pc = 0x140;
                };
                init(); d.step();
                const int64_t sa = d.a, sb = d.b;
                const uint32_t ssr = d.sr, sx = d.readX(0x10), sy = d.readY(0x10);
                init(); d.runInstructions(1);
                if (d.a != sa || d.b != sb || d.sr != ssr || d.readX(0x10) != sx || d.readY(0x10) != sy)
                    parOk = false;
            }
            check(parOk, "DSP56303 runInstructions() matches step() for parallel moves into A0/A1 and L-moves");

            // Wave 3B regressions: MOVE A, L:$10 48-bit saturation; E/U under SR_S0/SR_S1
            d.writeP(0x144, 0x481000u); // MOVE A, L:$10
            d.writeP(0x145, 0x000000u);
            d.a = 0x0123456789ABCDELL; d.sr = 0x0300u; d.pc = 0x144; d.runInstructions(1);
            const bool lPos = (d.readX(0x10) == 0x7FFFFFu && d.readY(0x10) == 0xFFFFFFu && (d.sr & virusa::Dsp56303::SR_L) != 0u);
            d.a = -0x0123456789ABCDELL; d.sr = 0x0300u; d.pc = 0x144; d.step();
            const bool lNeg = (d.readX(0x10) == 0x800000u && d.readY(0x10) == 0x000000u && (d.sr & virusa::Dsp56303::SR_L) != 0u);
            check(lPos && lNeg, "DSP56303 MOVE A, L:$10 performs 48-bit saturation on overflow");
            d.writeP(0x146, 0x200003u); d.writeP(0x147, 0x000000u);
            d.a = 1LL << 46; d.sr = 0x0300u | virusa::Dsp56303::SR_S0; d.pc = 0x146; d.runInstructions(1);
            const bool euS0 = (d.sr & (virusa::Dsp56303::SR_E | virusa::Dsp56303::SR_U)) == virusa::Dsp56303::SR_U;
            d.a = 1LL << 46; d.sr = 0x0300u | virusa::Dsp56303::SR_S1; d.pc = 0x146; d.step();
            const bool euS1 = (d.sr & (virusa::Dsp56303::SR_E | virusa::Dsp56303::SR_U)) == virusa::Dsp56303::SR_E;
            check(euS0 && euS1, "DSP56303 E/U flags shift with SR_S0/SR_S1 scaling modes");

            // Wave 4A regression: ADDL/SUBL intermediate left-shift overflow sets V|L
            d.writeP(0x148, 0x200012u); d.writeP(0x149, 0x000000u); // ADDL B, A
            d.writeP(0x14A, 0x200016u); d.writeP(0x14B, 0x000000u); // SUBL B, A
            d.a = 0x0040000000000000LL; d.b = 0; d.sr = 0x0300u; d.pc = 0x148; d.step();
            const bool addlStep = (d.a == -0x0080000000000000LL) &&
                ((d.sr & (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L)) == (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L));
            d.a = 0x0040000000000000LL; d.b = 0; d.sr = 0x0300u; d.pc = 0x148; d.runInstructions(1);
            const bool addlRun = (d.a == -0x0080000000000000LL) &&
                ((d.sr & (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L)) == (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L));
            d.a = -0x0040000000000001LL; d.b = 0; d.sr = 0x0300u; d.pc = 0x14A; d.runInstructions(1);
            const bool sublRun = ((d.sr & (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L)) == (virusa::Dsp56303::SR_V | virusa::Dsp56303::SR_L));
            check(addlStep && addlRun && sublRun, "DSP56303 ADDL/SUBL set V|L on intermediate left-shift overflow");
        }

        // Sab80c535 ORL/ANL C, bit must always fetch operand byte (no short-circuit)
        uint8_t scRom[8] = { 0x72, 0x00, 0x82, 0x00, 0xA0, 0x00, 0xB0, 0x00 };
        virusa::Sab80c535 sc;
        sc.setCodeBus([&](uint16_t addr) { return scRom[addr & 7]; });
        sc.reset(); sc.PC = 0; sc.PSW = 0x80; sc.step(); const bool pc1 = (sc.PC == 2);
        sc.PSW = 0x00; sc.step(); const bool pc2 = (sc.PC == 4);
        sc.PSW = 0x80; sc.step(); const bool pc3 = (sc.PC == 6);
        sc.PSW = 0x00; sc.step(); const bool pc4 = (sc.PC == 8);
        check(pc1 && pc2 && pc3 && pc4, "Sab80c535 ORL/ANL C, bit always consumes operand byte");

        // Unloaded-ROM renderHostBlock zero-fills outputs and tolerates null/non-positive
        virusa::VirusABoard empty;
        float z[4] = { 1.0f, -2.0f, 3.0f, -4.0f };
        empty.renderHostBlock(z, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0);
        empty.renderHostBlock(z, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, -5);
        empty.renderHostBlock(z, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 4);
        check(z[0] == 0.0f && z[1] == 0.0f && z[2] == 0.0f && z[3] == 0.0f,
              "VirusABoard::renderHostBlock zero-fills without ROM and guards non-positive counts");
    }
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

    // Regression: turboMidi=true delivers Note-On, PC 127, and 267-byte Single Dump SysEx cleanly
    {
        virusa::VirusABoard tb;
        tb.loadRom(rom);
        tb.boot(8000);
        tb.setTurboMidi(true);
        tb.setHostSampleRate(44100.0);
        const uint8_t on[3] = { 0x90, 60, 127 };
        tb.pushMidiMessage(on, 3);
        std::vector<float> tL(22050, 0.0f), tR(22050, 0.0f);
        tb.renderHostBlock(tL.data(), tR.data(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 22050);
        float tPk = 0.0f;
        for (float v : tL) tPk = std::max(tPk, std::abs(v));
        const uint8_t pc127t[2] = { 0xC0, 127 };
        tb.pushMidiMessage(pc127t, 2);
        tb.runMs(180);
        const bool loadedStart = std::string(tb.captureTelemetry().lcdLine0).find("START") != std::string::npos;
        uint8_t patch[256]{};
        std::memcpy(patch, tb.sysRam.data(), 256);
        std::memcpy(patch + 240, "TurboTest ", 10);
        const auto syx = virusa::params::makeSingleDumpSysex(0x00, 0x40, patch);
        tb.pushMidiMessage(syx.data(), syx.size());
        tb.runMs(80);
        const bool syxOk = std::string(tb.captureTelemetry().lcdLine0).find("TurboTest") != std::string::npos;
        check(tPk > 0.02f && loadedStart && syxOk,
              "turboMidi=true receives Note-On, Program Change A127, and 267-byte Single Dump SysEx");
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
