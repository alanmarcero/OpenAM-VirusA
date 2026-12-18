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
        d.a = static_cast<int64_t>(0xFFFF000000000000ULL); // A2 = 0xFF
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
        d.a = static_cast<int64_t>(0xFFFF000000000000ULL);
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
        d.a = static_cast<int64_t>(0xFFD3462A3BFAC261ULL << 8) >> 8;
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

        // Regression: DSP56303 64-bit timerHalfTick wraps across 2^32 without losing/exploding ticks
        {
            virusa::Dsp56303 td;
            td.hi08.booting = false;
            td.timers[0].tcsr = 0x000001u;
            td.timers[0].tcr = 10u;
            td.timers[0].tcpr = 1000u;
            td.timerHalfTick = 0xFFFFFFFEULL;
            for (uint32_t a = 0x150u; a < 0x158u; ++a) td.writeP(a, 0x000000u);
            td.pc = 0x150u;
            td.runInstructions(4);
            const bool wrapEven = (td.timerHalfTick == 0x100000002ULL && td.timers[0].tcr == 12u);
            td.timerHalfTick = 0xFFFFFFFFULL;
            td.pc = 0x150u;
            td.runInstructions(1);
            const bool wrapOdd = (td.timerHalfTick == 0x100000000ULL && td.timers[0].tcr == 13u);
            check(wrapEven && wrapOdd, "DSP56303 timerHalfTick crosses 2^32 cleanly without wrap");
        }

        // Regression: DSP56303 modStep preserves Rn on indexed MOVE X:(R0+1), X0 for M=0 and M=0x008003
        {
            virusa::Dsp56303 md;
            md.hi08.booting = false;
            md.writeP(0x160u, 0x0200D4u); // MOVE X:(R0+1), X0
            md.writeP(0x161u, 0x000000u);
            md.writeX(0x0011u, 0x13579Bu);
            md.r[0] = 0x000011u;
            md.m[0] = 0x000000u; // reverse-carry: 0x0011 + 1 -> 0x0010
            md.writeX(0x0010u, 0x2468ACu);
            md.x0 = 0;
            md.pc = 0x160u;
            md.runInstructions(1);
            const bool revOk = (md.x0 == 0x2468ACu && md.r[0] == 0x000011u);

            md.r[0] = 0x000013u;
            md.m[0] = 0x008003u; // multi wrap-around mod 4 (Table 4-2): (0x13 + 1) -> 0x10
            md.x0 = 0;
            md.pc = 0x160u;
            md.runInstructions(1);
            const bool wrapOk = (md.x0 == 0x2468ACu && md.r[0] == 0x000013u);
            check(revOk && wrapOk, "DSP56303 modStep preserves Rn for reverse-carry and multi-wrap indexed MOVE");
        }

        // DSP56300FM Table 4-2: 24-bit M storage, 16-bit M16 decode in both step() and runInstructions()
        {
            struct AguCase {
                uint32_t mod;
                uint32_t startR;
                int32_t  delta;
                uint32_t expectedR;
            };
            static constexpr AguCase kCases[] = {
                { 0x00FFFFu, 0x00FFFFu, 1,      0x010000u },
                { 0x00FFFFu, 0xFFFFFFu, 1,      0x000000u },
                { 0xFFFFFFu, 0x00FFFFu, 1,      0x010000u },
                { 0x120000u, 0xAB0004u, 4,      0xAB0002u },
                { 0x007FFFu, 0x017FFFu, 1,      0x010000u },
                { 0x007FFFu, 0x010005u, 0x8000, 0x018005u },
                { 0x008007u, 0x020016u, 11,     0x020011u },
                { 0x008007u, 0x020011u, -3,     0x020016u },
                { 0xFF8007u, 0x020010u, 8,      0x020010u },
                { 0x800007u, 0x020010u, 8,      0x020018u },
                { 0x008000u, 0x020010u, 1,      0x020011u },
                { 0x008005u, 0x020015u, 1,      0x020016u },
                { 0x00C007u, 0x020017u, 1,      0x020018u },
                { 0x00FFFEu, 0x02FFFEu, 2,      0x030000u },
            };
            virusa::Dsp56303 ad;
            ad.hi08.booting = false;
            ad.writeP(0x164u, 0x204800u); // MOVE (R0)+N0
            ad.writeP(0x165u, 0x000000u);
            bool aguOk = true;
            for (const auto& tc : kCases) {
                for (int mode = 0; mode < 2; ++mode) {
                    ad.m[0] = tc.mod;
                    ad.r[0] = tc.startR;
                    ad.n[0] = static_cast<uint32_t>(tc.delta) & virusa::Dsp56303::kMask24;
                    ad.pc = 0x164u;
                    if (mode == 0) ad.step();
                    if (mode == 1) ad.runInstructions(1);
                    if (ad.r[0] != tc.expectedR || ad.m[0] != tc.mod)
                        aguOk = false;
                }
            }
            check(aguOk, "DSP56303 AGU Table 4-2 modifier decode and 24-bit M storage match in step() and runInstructions()");
        }

        // DSP56300FM CMPU: 48-bit unsigned compare; sets C/Z/N, clears V, preserves S/L/E/U
        {
            using D = virusa::Dsp56303;
            constexpr uint32_t kKeep = 0x0300u | D::SR_S | D::SR_L | D::SR_E | D::SR_U;
            constexpr uint32_t kInitSr = kKeep | D::SR_C | D::SR_V | D::SR_Z | D::SR_N;
            struct CmpuCase {
                uint32_t op;
                int64_t  aVal;
                int64_t  bVal;
                uint32_t x0Val;
                uint32_t expectFlags;
            };
            static constexpr CmpuCase kCases[] = {
                { 0x0C1FF0u, -0x01000000000000LL + 0x123456789ABCLL, 0x02123456789ABCLL, 0u, D::SR_Z },
                { 0x0C1FF0u,  0x00800000000000LL,                    0LL,                0u, D::SR_N },
                { 0x0C1FF8u,  0LL,                                   0LL,         0x800001u, D::SR_C },
                { 0x0C1FF0u,  0LL,                                   1LL,                0u, D::SR_C | D::SR_N },
            };
            D cd;
            cd.hi08.booting = false;
            cd.writeP(0x166u, 0x000000u);
            cd.writeP(0x167u, 0x000000u);
            bool cmpuOk = true;
            for (const auto& tc : kCases) {
                cd.writeP(0x166u, tc.op);
                for (int mode = 0; mode < 2; ++mode) {
                    cd.a = tc.aVal;
                    cd.b = tc.bVal;
                    cd.x0 = tc.x0Val;
                    cd.sr = kInitSr;
                    cd.pc = 0x166u;
                    if (mode == 0) cd.step();
                    if (mode == 1) cd.runInstructions(1);
                    if (cd.sr != (kKeep | tc.expectFlags) || cd.a != tc.aVal || cd.b != tc.bVal)
                        cmpuOk = false;
                }
            }
            check(cmpuOk, "DSP56303 CMPU performs 48-bit unsigned compare and preserves S/L/E/U");
        }

        // DSP56300FM BCLR/BSET/BCHG/BTST targeting SR: copy prior D[n] -> C before modifying D[n]
        {
            struct BitSrCase {
                uint32_t op;
                uint32_t initSr;
                uint32_t expectSr;
            };
            static constexpr BitSrCase kCases[] = {
                { 0x0AF940u, 0x0301u, 0x0300u }, // BCLR #0, SR
                { 0x0AF960u, 0x0300u, 0x0301u }, // BSET #0, SR
                { 0x0BF940u, 0x0301u, 0x0300u }, // BCHG #0, SR (1 -> 0)
                { 0x0BF940u, 0x0300u, 0x0301u }, // BCHG #0, SR (0 -> 1)
                { 0x0AF942u, 0x0304u, 0x0301u }, // BCLR #2, SR (Z=1 -> C=1, Z=0)
                { 0x0AF962u, 0x0301u, 0x0304u }, // BSET #2, SR (Z=0 -> C=0, Z=1)
                { 0x0BF942u, 0x0304u, 0x0301u }, // BCHG #2, SR (Z=1 -> C=1, Z=0)
                { 0x0BF942u, 0x0301u, 0x0304u }, // BCHG #2, SR (Z=0 -> C=0, Z=1)
                { 0x0BF962u, 0x0304u, 0x0305u }, // BTST #2, SR (Z=1 -> C=1, Z=1)
                { 0x0BF962u, 0x0301u, 0x0300u }, // BTST #2, SR (Z=0 -> C=0, Z=0)
            };
            virusa::Dsp56303 bd;
            bd.hi08.booting = false;
            bd.writeP(0x168u, 0x000000u);
            bd.writeP(0x169u, 0x000000u);
            bool bitSrOk = true;
            for (const auto& tc : kCases) {
                bd.writeP(0x168u, tc.op);
                for (int mode = 0; mode < 2; ++mode) {
                    bd.sr = tc.initSr;
                    bd.pc = 0x168u;
                    if (mode == 0) bd.step();
                    if (mode == 1) bd.runInstructions(1);
                    if (bd.sr != tc.expectSr)
                        bitSrOk = false;
                }
            }
            check(bitSrOk, "DSP56303 BCLR/BSET/BCHG/BTST on SR copy prior bit to C before updating SR");
        }

        // SAB 80C535 Timer 2: T2PS prescaler (fosc/12 vs fosc/24) and T2I modes (0..3)
        {
            virusa::Sab80c535 t2;
            uint8_t extP1 = 0xFFu;
            uint8_t t2Prog[4] = { 0x00u, 0x00u, 0x00u, 0x00u };
            t2.setCodeBus([&](uint16_t addr) { return (addr < sizeof(t2Prog)) ? t2Prog[addr] : 0x00u; });
            t2.setPort1Callbacks([&]() { return extP1; }, {});
            auto stepNops = [&](int count) {
                for (int i = 0; i < count; ++i)
                    t2.step();
            };

            // Stopped (T2I=0, with T2PS=0 and T2PS=1)
            t2.reset(); t2.T2CON = 0x00u; stepNops(4);
            t2.T2CON = 0x80u; stepNops(4);
            const bool t2StopOk = (t2.TL2 == 0u && t2.TH2 == 0u);

            // Timer mode (T2I=1): T2PS=0 (fosc/12) and T2PS=1 (fosc/24 with remainder carry)
            t2.reset(); t2.T2CON = 0x01u; stepNops(5);
            const bool t2Div12Ok = (t2.TL2 == 5u && t2.TH2 == 0u);
            t2.reset(); t2.T2CON = 0x81u; stepNops(5);
            const uint8_t after5 = t2.TL2;
            stepNops(1);
            const uint8_t after6 = t2.TL2;
            stepNops(1); // leave t2PrescaleRem_ == 1 before reset()
            t2.reset(); t2.T2CON = 0x81u; stepNops(1);
            const bool t2Div24Ok = (after5 == 2u && after6 == 3u && t2.TL2 == 0u);

            // Event counter (T2I=2): P1.7/T2 1->0 falling edge only, bypassing T2PS, no phantom edge on entry
            t2.reset();
            extP1 = 0x7Fu;
            t2Prog[0] = 0x75u; t2Prog[1] = 0xC8u; t2Prog[2] = 0x02u; // MOV T2CON, #0x02 while P1.7 already low
            t2.step();
            const uint8_t cNoPhantom = t2.TL2;
            t2Prog[0] = 0x00u; t2Prog[1] = 0x00u; t2Prog[2] = 0x00u;
            extP1 = 0xFFu; stepNops(1);
            extP1 = 0x7Fu; stepNops(1);
            const uint8_t cEdge1 = t2.TL2;
            stepNops(2);
            const uint8_t cHeldLow = t2.TL2;
            t2.T2CON = 0x82u; // T2PS=1 must not divide external counter edges
            extP1 = 0xFFu; stepNops(1);
            extP1 = 0x7Fu; stepNops(1);
            const uint8_t cEdge2 = t2.TL2;
            t2.reset(); // restores t2PrevPinHigh_ = true
            extP1 = 0x7Fu; t2.T2CON = 0x02u; stepNops(1);
            const bool t2CntOk = (cNoPhantom == 0u && cEdge1 == 1u && cHeldLow == 1u && cEdge2 == 2u && t2.TL2 == 1u);

            // Gated timer (T2I=3): runs while P1.7 high, pauses while low, preserves T2PS remainder
            t2.reset(); t2.T2CON = 0x03u;
            extP1 = 0x7Fu; stepNops(3);
            const uint8_t gLow0 = t2.TL2;
            extP1 = 0xFFu; stepNops(3);
            const uint8_t gHigh3 = t2.TL2;
            extP1 = 0x7Fu; stepNops(2);
            const uint8_t gLow3 = t2.TL2;
            t2.reset(); t2.T2CON = 0x83u;
            extP1 = 0xFFu; stepNops(1); // odd cycle -> rem=1, TL2=0
            extP1 = 0x7Fu; stepNops(3); // paused -> rem stays 1
            extP1 = 0xFFu; stepNops(1); // rem=1 + 1 -> TL2=1
            const bool t2GateOk = (gLow0 == 0u && gHigh3 == 3u && gLow3 == 3u && t2.TL2 == 1u);

            check(t2StopOk && t2Div12Ok && t2Div24Ok && t2CntOk && t2GateOk,
                  "SAB 80C535 Timer 2 implements T2PS (fosc/12, fosc/24) and T2I modes 0..3");
        }

        // Regression: dispatchInterruptVector runs w1 when w0 is a non-taken 1-word JScc
        {
            virusa::Dsp56303 id;
            id.hi08.booting = false;
            id.writeP(0x0060u, 0x0F8050u); // JSCS $50 (not taken when C=0)
            id.writeP(0x0061u, 0x242A00u); // MOVE #$2A, X0 (fast interrupt second word)
            id.writeP(0x0170u, 0x000000u); // main NOP
            id.pc = 0x0170u;
            id.sr = 0x000000u; // IPL mask 0, C=0
            id.iprp = 0x000001u; // HI08 prio 1
            id.hi08.hcr = 0x04u; // HCIE
            id.hi08.cvr = 0x80u | 0x30u; // vector 0x60
            id.hi08.hcPending = true;
            id.x0 = 0;
            id.runInstructions(1);
            check(id.x0 == 0x2A0000u && id.sp == 0 && id.pc == 0x0171u,
                  "DSP56303 dispatchInterruptVector executes w1 after non-taken 1-word JScc");
        }

        // Unloaded-ROM renderHostBlock zero-fills outputs and tolerates null/non-positive
        virusa::VirusABoard empty;
        float z[4] = { 1.0f, -2.0f, 3.0f, -4.0f };
        empty.renderHostBlock(z, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 0);
        empty.renderHostBlock(z, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, -5);
        empty.renderHostBlock(z, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, 4);
        check(z[0] == 0.0f && z[1] == 0.0f && z[2] == 0.0f && z[3] == 0.0f,
              "VirusABoard::renderHostBlock zero-fills without ROM and guards non-positive counts");

        // VIRUSA-04: DSP56303 ESSI0 SSISR.TDE clears only after all CRB[16:14]-enabled TX regs are written.
        {
            virusa::Dsp56303 ed;
            constexpr uint32_t kCrbAll3 = (7u << 14) | (1u << 18); // TE0|TE1|TE2|TIE
            constexpr uint32_t kCrbTe0  = (1u << 16) | (1u << 18); // TE0|TIE
            ed.writeX(0xFFFFB6u, kCrbAll3);
            ed.clockEssi0Slot(true, 0);
            const bool tdeRaised = (ed.readX(0xFFFFB7u) & (1u << 6)) != 0u && ed.essi0.txIrqPending;
            ed.writeX(0xFFFFBCu, 0x111111u); // TX0
            const bool afterTx0 = (ed.readX(0xFFFFB7u) & (1u << 6)) != 0u && ed.essi0.txIrqPending;
            ed.writeX(0xFFFFBBu, 0x222222u); // TX1
            const bool afterTx1 = (ed.readX(0xFFFFB7u) & (1u << 6)) != 0u && ed.essi0.txIrqPending;
            ed.writeX(0xFFFFBAu, 0x333333u); // TX2
            const bool afterTx2 = (ed.readX(0xFFFFB7u) & (1u << 6)) == 0u && !ed.essi0.txIrqPending;

            // Out-of-order writes and mask reset across consecutive slots.
            ed.clockEssi0Slot(false, 0);
            ed.writeX(0xFFFFBAu, 0x444444u); // TX2
            ed.writeX(0xFFFFBCu, 0x555555u); // TX0
            const bool waitTx1 = (ed.readX(0xFFFFB7u) & (1u << 6)) != 0u;
            ed.writeX(0xFFFFBBu, 0x666666u); // TX1
            const bool clearedOoo = (ed.readX(0xFFFFB7u) & (1u << 6)) == 0u;

            // Only TE0 enabled: writing TX0 alone clears TDE.
            ed.writeX(0xFFFFB6u, kCrbTe0);
            ed.clockEssi0Slot(true, 0);
            const bool te0Raised = (ed.readX(0xFFFFB7u) & (1u << 6)) != 0u;
            ed.writeX(0xFFFFBCu, 0x777777u);
            const bool te0Cleared = (ed.readX(0xFFFFB7u) & (1u << 6)) == 0u && !ed.essi0.txIrqPending;

            check(tdeRaised && afterTx0 && afterTx1 && afterTx2 && waitTx1 && clearedOoo && te0Raised && te0Cleared,
                  "DSP56303 ESSI0 clears SSISR.TDE only after all CRB[16:14]-enabled TX registers are written");
        }

        // VIRUSA-02: Kaiser-windowed polyphase FIR resampler flatness, image rejection, and EXT IN anti-aliasing.
        {
            constexpr double kPi = 3.14159265358979323846;
            constexpr double kNative = virusa::VirusABoard::kNativeSampleRate;
            constexpr double kBeta = 8.0;
            constexpr double kMaxPass = 0.4535 * kNative;
            constexpr int kN = 4096;

            auto foldHz = [](double f, double fs) {
                double r = std::fmod(std::abs(f), fs);
                return (r > 0.5 * fs) ? (fs - r) : r;
            };
            auto measureToneDb = [&](const std::vector<double>& buf, double fs, double freqHz) {
                const double w = 2.0 * kPi * foldHz(freqHz, fs) / fs;
                double re = 0.0, im = 0.0, wsum = 0.0;
                for (int n = 0; n < static_cast<int>(buf.size()); ++n) {
                    const double win = 0.5 - 0.5 * std::cos(2.0 * kPi * double(n) / double(buf.size() - 1));
                    const double v = buf[static_cast<size_t>(n)] * win;
                    wsum += win;
                    re += v * std::cos(w * double(n));
                    im -= v * std::sin(w * double(n));
                }
                const double amp = 2.0 * std::hypot(re, im) / wsum;
                return 20.0 * std::log10(std::max(amp, 1e-12));
            };

            auto runOutFir = [&](double hostSr, double f0, double& fundDb, double& imgDb) {
                const int taps = (hostSr < kNative) ? 96 : 64;
                const double fcHz = (hostSr < kNative)
                                        ? std::clamp(std::min(kMaxPass, 0.5 * hostSr - 0.0277 * kNative), 1000.0, kMaxPass)
                                        : kMaxPass;
                virusa::VirusABoard::PolyphaseFir fir;
                virusa::VirusABoard::FirHistory hist;
                fir.configure(taps, fcHz / kNative, kBeta, -1.0);
                hist.configure(1, taps);
                const double step = kNative / hostSr;
                double phase = 0.0;
                int64_t nIdx = 0;
                std::vector<double> cap(kN, 0.0);
                for (int i = 0; i < kN + 256; ++i) {
                    phase += step;
                    while (phase >= 1.0) {
                        phase -= 1.0;
                        hist.advance();
                        hist.writeNewest(0, static_cast<float>(std::sin(2.0 * kPi * f0 * double(nIdx) / kNative)));
                        ++nIdx;
                    }
                    const double y = fir.eval(hist.readPtr(0), static_cast<float>(phase));
                    if (i >= 256)
                        cap[static_cast<size_t>(i - 256)] = y;
                }
                fundDb = measureToneDb(cap, hostSr, f0);
                imgDb = measureToneDb(cap, hostSr, kNative - f0);
            };

            bool outOk = true;
            for (double sr : { 44100.0, 48000.0, 88200.0, 96000.0 }) {
                for (double f0 : { 1000.0, 10000.0, 15000.0, 18000.0, 20000.0 }) {
                    double fundDb = 0.0, imgDb = 0.0;
                    runOutFir(sr, f0, fundDb, imgDb);
                    const double maxDroop = (f0 <= 18000.0) ? 0.2 : 1.0;
                    if (std::abs(fundDb) > maxDroop)
                        outOk = false;
                    if ((sr == 44100.0 || sr == 48000.0) && (f0 == 10000.0 || f0 == 15000.0) && imgDb > -70.0)
                        outOk = false;
                }
            }
            double foldFund = 0.0, foldImg = 0.0;
            runOutFir(44100.0, 22250.0, foldFund, foldImg);
            outOk = outOk && (foldFund <= -70.0 && foldImg <= -70.0);
            check(outOk, "Polyphase FIR output resampler meets +-0.2 dB@18k, <=1 dB@20k, and <=-70 dBc image/foldback");

            auto runExtDecim = [&](double hostSr, double f0, double& rmsPkDb, double& aliasDb) {
                const int taps = std::clamp(static_cast<int>(std::ceil(32.0 * hostSr / kNative)) * 2, 64, 256);
                virusa::VirusABoard::PolyphaseFir fir;
                virusa::VirusABoard::FirHistory hist;
                fir.configure(taps, kMaxPass / hostSr, kBeta, 1.0);
                hist.configure(1, taps);
                const double step = kNative / hostSr;
                double phase = 0.0;
                std::vector<double> out;
                out.reserve(kN + 300);
                int i = 0;
                while (static_cast<int>(out.size()) < kN + 256) {
                    hist.advance();
                    hist.writeNewest(0, static_cast<float>(std::sin(2.0 * kPi * f0 * double(i) / hostSr)));
                    ++i;
                    phase += step;
                    if (phase >= 1.0) {
                        phase -= 1.0;
                        const float ef = std::clamp(static_cast<float>(phase / step), 0.0f, 1.0f);
                        out.push_back(fir.eval(hist.readPtr(0), ef));
                    }
                }
                std::vector<double> cap(out.begin() + 256, out.begin() + 256 + kN);
                double sq = 0.0;
                for (double v : cap) sq += v * v;
                rmsPkDb = 20.0 * std::log10(std::max(std::sqrt(2.0 * sq / double(cap.size())), 1e-12));
                aliasDb = measureToneDb(cap, kNative, f0);
            };
            double refRms = 0.0, refTone = 0.0, stopRms = 0.0, stopAlias = 0.0;
            runExtDecim(96000.0, 1000.0, refRms, refTone);
            runExtDecim(96000.0, 30000.0, stopRms, stopAlias);
            check(std::abs(refTone) < 0.2 && stopRms <= -65.0 && stopAlias <= -65.0,
                  "Polyphase FIR EXT IN decimator attenuates 30 kHz @ 96 kHz by >= 65 dB");

            virusa::VirusABoard latBoard;
            latBoard.setHostSampleRate(virusa::VirusABoard::kNativeSampleRate);
            const int latNative = latBoard.latencyHostSamples();
            latBoard.setHostSampleRate(44100.0);
            const int lat44 = latBoard.latencyHostSamples();
            latBoard.setHostSampleRate(48000.0);
            const int lat48 = latBoard.latencyHostSamples();
            latBoard.setHostSampleRate(96000.0);
            const int lat96 = latBoard.latencyHostSamples();
            check(latNative == 0 && lat44 == 45 && lat48 == 32 && lat96 == 65,
                  "VirusABoard reports exact polyphase FIR latency (0 native, 45@44.1k, 32@48k, 65@96k)");
        }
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

    virusa::VirusABoard bootedClean;
    bootedClean.copyStateFrom(board);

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
        tb.runMs(120);
        const bool ramOk = std::memcmp(tb.sysRam.data() + 240, "TurboTest", 9) == 0;
        const bool syxOk = ramOk && std::string(tb.captureTelemetry().lcdLine0).find("TurboTest") != std::string::npos;
        check(tPk > 0.02f && loadedStart && syxOk,
              "turboMidi=true receives Note-On, Program Change A127, and 267-byte Single Dump SysEx");

        // Regression: boot() recognizes lowercase edited patch bank indicator (e.g. '  a127TurboTest ')
        const std::string editedLcd = tb.captureTelemetry().lcdLine0;
        const uint32_t framesBefore = tb.dsp.essi0FrameCount;
        const bool bootedLower = tb.boot(250);
        const uint32_t framesUsed = tb.dsp.essi0FrameCount - framesBefore;
        check(editedLcd.size() >= 4 && editedLcd[2] == 'a' && bootedLower && framesUsed < 6000u,
              "VirusABoard::boot() recognizes lowercase edited patch bank tag without timing out");
    }

    // Regression: dry Osc 1 stereo L/R polarity, 0-sample skew, and EXT IN L->L / R->R separation
    {
        virusa::VirusABoard sb;
        sb.copyStateFrom(bootedClean);
        sb.setHostSampleRate(virusa::VirusABoard::kNativeSampleRate);
        sb.setTurboMidi(true);
        auto sendP = [&](virusa::params::SysExPage pg, uint8_t part, uint8_t idx, uint8_t val) {
            const auto s = virusa::params::makeParamSysex(pg, part, idx, val);
            sb.pushMidiMessage(s.data(), s.size());
        };
        const uint8_t pc127s[5] = { 0xB0, 0x20, 0x00, 0xC0, 127 };
        sb.pushMidiMessage(pc127s, 5);
        sb.runMs(180);
        sendP(virusa::params::SysExPage::PageA, 0x40, 33, 0);   // Osc Bal = Osc 1 only
        sendP(virusa::params::SysExPage::PageA, 0x40, 105, 0);  // Chorus Mix = 0
        sendP(virusa::params::SysExPage::PageA, 0x40, 113, 0);  // Delay Mix = 0
        sendP(virusa::params::SysExPage::PageA, 0x40, 10, 64);  // Pan = center
        sendP(virusa::params::SysExPage::PageA, 0x40, 40, 127); // Cutoff open
        sb.runMs(100);
        const uint8_t on[3] = { 0x90, 69, 100 };
        sb.pushMidiMessage(on, 3);
        const int nFrames = 4096;
        std::vector<float> l(static_cast<size_t>(nFrames)), r(static_cast<size_t>(nFrames));
        sb.renderHostBlock(l.data(), r.data(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nFrames);
        int firstL = -1, firstR = -1;
        float maxDiff = 0.0f, maxSum = 0.0f, maxLag1 = 0.0f;
        for (int i = 0; i < nFrames; ++i) {
            const size_t k = static_cast<size_t>(i);
            if (firstL < 0 && std::abs(l[k]) > 1e-4f) firstL = i;
            if (firstR < 0 && std::abs(r[k]) > 1e-4f) firstR = i;
            maxDiff = std::max(maxDiff, std::abs(l[k] - r[k]));
            maxSum = std::max(maxSum, std::abs(l[k] + r[k]));
            if (i + 1 < nFrames)
                maxLag1 = std::max(maxLag1, std::abs(l[k + 1u] - r[k]));
        }
        // OS 2.80's own 24-bit DSP path introduces at most +/-1 LSB (1/8388608) between L and R at pan=64.
        constexpr float kOneLsb = 1.0f / 8388608.0f + 1e-9f;
        check(firstL >= 0 && firstL == firstR && maxDiff <= kOneLsb && maxSum > 0.05f && maxLag1 > 0.01f,
              "Dry Osc 1 has matched L/R polarity, 0-sample skew, and <=1 LSB (24-bit) L/R delta");

        // EXT IN L->L / R->R stereo separation (Static mode, In L+R)
        auto measureExtIn = [&](bool driveLeft, float& pkL, float& pkR) {
            virusa::VirusABoard eb;
            eb.copyStateFrom(bootedClean);
            eb.setHostSampleRate(virusa::VirusABoard::kNativeSampleRate);
            eb.setTurboMidi(true);
            eb.pushMidiMessage(pc127s, 5);
            eb.runMs(180);
            auto sp = [&](uint8_t idx, uint8_t val) {
                const auto s = virusa::params::makeParamSysex(virusa::params::SysExPage::PageA, 0x40, idx, val);
                eb.pushMidiMessage(s.data(), s.size());
            };
            sp(101, 2); sp(102, 1); sp(40, 127); sp(41, 127); sp(48, 64); sp(105, 0); sp(113, 0);
            eb.runMs(100);
            std::vector<float> inL(2048, 0.0f), inR(2048, 0.0f), oL(2048, 0.0f), oR(2048, 0.0f);
            for (int i = 0; i < 2048; ++i) {
                const float s = 0.5f * std::sin(2.0f * 3.14159265f * 1000.0f * float(i) / float(virusa::VirusABoard::kNativeSampleRate));
                if (driveLeft) inL[static_cast<size_t>(i)] = s;
                if (!driveLeft) inR[static_cast<size_t>(i)] = s;
            }
            eb.renderHostBlock(oL.data(), oR.data(), nullptr, nullptr, nullptr, nullptr, inL.data(), inR.data(), 2048);
            pkL = 0.0f; pkR = 0.0f;
            for (size_t i = 512; i < 2048; ++i) {
                pkL = std::max(pkL, std::abs(oL[i]));
                pkR = std::max(pkR, std::abs(oR[i]));
            }
        };
        float ll = 0.0f, lr = 0.0f, rl = 0.0f, rr = 0.0f;
        measureExtIn(true, ll, lr);
        measureExtIn(false, rl, rr);
        check(ll > 0.05f && lr < 1e-4f && rr > 0.05f && rl < 1e-4f,
              "EXT IN Static In L+R preserves strict L->L and R->R channel separation");

        // VIRUSA-02 end-to-end: EXT IN Static Thru attenuates 30 kHz @ 96 kHz by >= 65 dB vs 1 kHz ref.
        auto measureExtInRms96 = [&](double freqHz) {
            virusa::VirusABoard eb;
            eb.copyStateFrom(bootedClean);
            eb.setHostSampleRate(96000.0);
            eb.setTurboMidi(true);
            eb.pushMidiMessage(pc127s, 5);
            eb.runMs(180);
            auto sp = [&](uint8_t idx, uint8_t val) {
                const auto s = virusa::params::makeParamSysex(virusa::params::SysExPage::PageA, 0x40, idx, val);
                eb.pushMidiMessage(s.data(), s.size());
            };
            sp(101, 2); sp(102, 1); sp(40, 127); sp(41, 127); sp(48, 64); sp(105, 0); sp(113, 0);
            eb.runMs(100);
            constexpr int kTotal = 8192;
            std::vector<float> inL(kTotal, 0.0f), inR(kTotal, 0.0f), oL(kTotal, 0.0f), oR(kTotal, 0.0f);
            for (int i = 0; i < kTotal; ++i)
                inL[static_cast<size_t>(i)] = static_cast<float>(std::sin(2.0 * 3.14159265358979323846 * freqHz * double(i) / 96000.0));
            eb.renderHostBlock(oL.data(), oR.data(), nullptr, nullptr, nullptr, nullptr, inL.data(), inR.data(), kTotal);
            double sq = 0.0;
            for (int i = 2048; i < kTotal; ++i)
                sq += double(oL[static_cast<size_t>(i)]) * double(oL[static_cast<size_t>(i)]);
            return std::sqrt(sq / double(kTotal - 2048));
        };
        const double ref1k = measureExtInRms96(1000.0);
        const double stop30k = measureExtInRms96(30000.0);
        const double attenDb = 20.0 * std::log10(std::max(stop30k, 1e-12) / std::max(ref1k, 1e-12));
        std::cout << "[INFO] EXT IN 96 kHz 30 kHz vs 1 kHz thru attenuation: " << attenDb << " dB\n";
        check(ref1k > 0.05 && attenDb <= -65.0,
              "EXT IN Static Thru @ 96 kHz attenuates 30 kHz alias by >= 65 dB");
    }

    // Regression: MCU clock drift over 1.0 s native (46,875 frames = 1,000,000 machine cycles)
    {
        virusa::VirusABoard cb;
        cb.copyStateFrom(bootedClean);
        cb.setHostSampleRate(virusa::VirusABoard::kNativeSampleRate);
        const uint64_t c0 = cb.mcu.totalCycles;
        const int oneSec = 46875;
        std::vector<float> l(static_cast<size_t>(oneSec)), r(static_cast<size_t>(oneSec));
        cb.renderHostBlock(l.data(), r.data(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, oneSec);
        const uint64_t dc = cb.mcu.totalCycles - c0;
        const double driftPct = 100.0 * (double(dc) - 1000000.0) / 1000000.0;
        std::cout << "[INFO] MCU clock 1s native cycles=" << dc << " (drift=" << driftPct << "%)\n";
        check(std::abs(driftPct) < 0.001, "MCU clock drift is < 0.001% (exact 12 MHz / 12 vs 46,875 Hz)");
    }

    // Regression: Multi mode sysRam[0x7F02] & PageC #41 OUT 2 / OUT 3 routing
    {
        auto peakOf = [](const std::vector<float>& v) {
            float m = 0.0f; for (float x : v) m = std::max(m, std::abs(x)); return m;
        };
        auto routeAndMeasure = [&](uint8_t outSel, float& p1, float& p2, float& p3, uint8_t& ramOut) {
            virusa::VirusABoard mb;
            mb.copyStateFrom(bootedClean);
            mb.runMs(150);
            mb.setHostSampleRate(virusa::VirusABoard::kNativeSampleRate);
            mb.setTurboMidi(true);
            const auto toMulti = virusa::params::makeParamSysex(virusa::params::SysExPage::PageC, 0x00, 0x7A, 0x02);
            mb.pushMidiMessage(toMulti.data(), toMulti.size());
            mb.runMs(450);
            if (mb.sysRam[0x7F02u] != 2u ||
                std::string(mb.captureTelemetry().lcdLine0).find("Sequenzer") == std::string::npos) {
                ramOut = 0xFFu;
                return;
            }
            const auto syx = virusa::params::makeParamSysex(virusa::params::SysExPage::PageC, 0x00, 41, outSel);
            mb.pushMidiMessage(syx.data(), syx.size());
            mb.runMs(120);
            ramOut = mb.sysRam[0x12B0u];
            const uint8_t on[3] = { 0x90, 60, 110 };
            mb.pushMidiMessage(on, 3);
            std::vector<float> o1L(12000), o1R(12000), o2L(12000), o2R(12000), o3L(12000), o3R(12000);
            mb.renderHostBlock(o1L.data(), o1R.data(), o2L.data(), o2R.data(), o3L.data(), o3R.data(), nullptr, nullptr, 12000);
            p1 = std::max(peakOf(o1L), peakOf(o1R));
            p2 = std::max(peakOf(o2L), peakOf(o2R));
            p3 = std::max(peakOf(o3L), peakOf(o3R));
        };
        float o2p1 = 0, o2p2 = 0, o2p3 = 0, o3p1 = 0, o3p2 = 0, o3p3 = 0;
        uint8_t r2 = 0, r3 = 0;
        routeAndMeasure(4u, o2p1, o2p2, o2p3, r2); // Out2 L+R
        const bool out2Ok = (r2 == 4u && o2p2 > 0.05f && o2p1 < 1e-4f && o2p3 < 1e-4f);
        routeAndMeasure(7u, o3p1, o3p2, o3p3, r3); // Out3 L+R
        const bool out3Ok = (r3 == 7u && o3p3 > 0.05f && o3p1 < 1e-4f && o3p2 < 1e-4f);
        std::cout << "[INFO] Multi OUT2 (r=" << int(r2) << "): O1=" << o2p1 << " O2=" << o2p2 << " O3=" << o2p3
                  << " | OUT3 (r=" << int(r3) << "): O1=" << o3p1 << " O2=" << o3p2 << " O3=" << o3p3 << "\n";
        check(out2Ok && out3Ok,
              "Multi mode (sysRam[0x7F02]=2) routes Part 1 cleanly to OUT 2 and OUT 3 via PageC #41");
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
