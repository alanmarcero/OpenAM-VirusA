/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/Dsp56303.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace virusa {

namespace {

constexpr uint8_t kJjRegs[4] = {
    Dsp56303::REG_X0, Dsp56303::REG_Y0, Dsp56303::REG_X1, Dsp56303::REG_Y1
};
constexpr uint8_t kMulShiftRegs[4] = {
    Dsp56303::REG_Y1, Dsp56303::REG_X0, Dsp56303::REG_Y0, Dsp56303::REG_X1
};
constexpr uint8_t kQqqMpy[8][2] = {
    { Dsp56303::REG_X0, Dsp56303::REG_X0 },
    { Dsp56303::REG_Y0, Dsp56303::REG_Y0 },
    { Dsp56303::REG_X1, Dsp56303::REG_X0 },
    { Dsp56303::REG_Y1, Dsp56303::REG_Y0 },
    { Dsp56303::REG_X0, Dsp56303::REG_Y1 },
    { Dsp56303::REG_Y0, Dsp56303::REG_X0 },
    { Dsp56303::REG_X1, Dsp56303::REG_Y0 },
    { Dsp56303::REG_Y1, Dsp56303::REG_X1 },
};
constexpr uint8_t kQqqqMpy[16][2] = {
    { Dsp56303::REG_X0, Dsp56303::REG_X0 },
    { Dsp56303::REG_Y0, Dsp56303::REG_Y0 },
    { Dsp56303::REG_X1, Dsp56303::REG_X0 },
    { Dsp56303::REG_Y1, Dsp56303::REG_Y0 },
    { Dsp56303::REG_X0, Dsp56303::REG_Y1 },
    { Dsp56303::REG_Y0, Dsp56303::REG_X0 },
    { Dsp56303::REG_X1, Dsp56303::REG_Y0 },
    { Dsp56303::REG_Y1, Dsp56303::REG_X1 },
    { Dsp56303::REG_X1, Dsp56303::REG_X1 },
    { Dsp56303::REG_Y1, Dsp56303::REG_Y1 },
    { Dsp56303::REG_X0, Dsp56303::REG_X1 },
    { Dsp56303::REG_Y0, Dsp56303::REG_Y1 },
    { Dsp56303::REG_Y1, Dsp56303::REG_X0 },
    { Dsp56303::REG_X0, Dsp56303::REG_Y0 },
    { Dsp56303::REG_Y0, Dsp56303::REG_X1 },
    { Dsp56303::REG_X1, Dsp56303::REG_Y1 },
};
constexpr uint8_t kTccPairs[16][2] = {
    { Dsp56303::REG_B,  Dsp56303::REG_A },
    { Dsp56303::REG_A,  Dsp56303::REG_B },
    { 0, 0 }, { 0, 0 }, { 0, 0 }, { 0, 0 }, { 0, 0 }, { 0, 0 },
    { Dsp56303::REG_X0, Dsp56303::REG_A },
    { Dsp56303::REG_X0, Dsp56303::REG_B },
    { Dsp56303::REG_Y0, Dsp56303::REG_A },
    { Dsp56303::REG_Y0, Dsp56303::REG_B },
    { Dsp56303::REG_X1, Dsp56303::REG_A },
    { Dsp56303::REG_X1, Dsp56303::REG_B },
    { Dsp56303::REG_Y1, Dsp56303::REG_A },
    { Dsp56303::REG_Y1, Dsp56303::REG_B },
};

inline uint8_t decodeSssReg(uint8_t sss) {
    switch (sss & 7u) {
        case 2: return Dsp56303::REG_A1;
        case 3: return Dsp56303::REG_B1;
        case 4: return Dsp56303::REG_X0;
        case 5: return Dsp56303::REG_Y0;
        case 6: return Dsp56303::REG_X1;
        case 7: return Dsp56303::REG_Y1;
        default: return 0;
    }
}

inline int64_t roundAcc56(int64_t acc, uint32_t srFlags) {
    const bool twoComplementRound = (srFlags & 0x00200000u) != 0; // SR_RM
#if defined(__clang__) || defined(__GNUC__)
    if (__builtin_expect((srFlags & 0x00000C00u) != 0u, 0)) {
#else
    if ((srFlags & 0x00000C00u) != 0u) {
#endif
        const int64_t half = (srFlags & 0x00000800u) ? 0x00400000LL : 0x01000000LL; // SR_S1: bit 22, SR_S0: bit 24
        const int64_t mask = (half << 1) - 1;
        int64_t res = acc + half;
        if (!twoComplementRound && (res & mask) == 0) res &= ~(mask + 1);
        return res & ~mask;
    }
    constexpr int64_t kHalf = 0x0000000000800000LL;
    int64_t res = acc + kHalf;
    if (!twoComplementRound && (res & 0x00FFFFFFLL) == 0)
        res &= ~0x01000000LL;
    return res & ~0x00FFFFFFLL;
}

inline bool isAccReg(uint8_t reg, int accIdx) {
    if (accIdx == 0)
        return reg == Dsp56303::REG_A || reg == Dsp56303::REG_A0 ||
               reg == Dsp56303::REG_A1 || reg == Dsp56303::REG_A2;
    return reg == Dsp56303::REG_B || reg == Dsp56303::REG_B0 ||
           reg == Dsp56303::REG_B1 || reg == Dsp56303::REG_B2;
}

inline uint32_t reverseBits16(uint32_t v) noexcept {
    uint32_t out = 0u;
    for (int i = 0; i < 16; ++i)
        out = (out << 1) | ((v >> i) & 1u);
    return out;
}

inline uint32_t applyBitOp(uint32_t base, uint32_t bitMask, uint8_t kind) noexcept {
    if (kind == 0u) return base & ~bitMask;
    if (kind == 1u) return base | bitMask;
    return base ^ bitMask;
}

#if defined(__GNUC__) || defined(__clang__)
inline __attribute__((always_inline)) uint32_t calcModuloAddr(uint32_t cur, uint32_t mVal, int32_t delta) noexcept {
    const uint32_t p2 = 1u << (32 - __builtin_clz(mVal));
#else
inline uint32_t calcModuloAddr(uint32_t cur, uint32_t mVal, int32_t delta) noexcept {
    uint32_t p2 = 1u;
    while (p2 <= mVal) p2 <<= 1;
#endif
    // Motorola DSP56300FM Section 5.4.2: if |N| is a multiple of P2 (2^k >= M+1),
    // modulo arithmetic steps linearly to the next P2-aligned buffer without wrapping.
    const uint32_t uDelta = static_cast<uint32_t>(delta);
    const uint32_t absDelta = (delta < 0) ? (0u - uDelta) : uDelta;
    if (absDelta != 0 && (absDelta & (p2 - 1u)) == 0)
        return (cur + uDelta) & Dsp56303::kMask24;
    const uint32_t base = cur & ~(p2 - 1u);
    const int32_t lo = static_cast<int32_t>(base);
    const int32_t hi = static_cast<int32_t>(base + mVal);
    const int32_t span = static_cast<int32_t>(mVal + 1u);
    int32_t next = static_cast<int32_t>(cur) + delta;
    if (next > hi) next -= span;
    if (next < lo) next += span;
    return static_cast<uint32_t>(next) & Dsp56303::kMask24;
}

inline bool isLongInterruptOp(uint32_t op) {
    // JSR xxx (0x0D0xxx), JScc xxx (0x0Fxxxx), JSR ea (0x0BC080), JScc ea (0x0BC0A0),
    // BSR xxx (0x050800), BScc xxx (0x050000), BSR xxxx (0x0D1080), BScc xxxx (0x0D1000),
    // BSR Rn (0x0D1880), BScc Rn (0x0D1800), JSCLR/JSSET (qq/pp/ea/aa/reg), BSCLR/BSSET.
    if ((op & 0xFFF000u) == 0x0D0000u) return true;
    if ((op & 0xFF0000u) == 0x0F0000u) return true;
    if ((op & 0xFFC0FFu) == 0x0BC080u) return true;
    if ((op & 0xFFC0F0u) == 0x0BC0A0u) return true;
    if ((op & 0xFFFC20u) == 0x050800u) return true;
    if ((op & 0xFF0C20u) == 0x050000u) return true;
    if (op == 0x0D1080u) return true;
    if ((op & 0xFFFFF0u) == 0x0D1000u) return true;
    if ((op & 0xFFF8FFu) == 0x0D1880u) return true;
    if ((op & 0xFFF8F0u) == 0x0D1800u) return true;
    if ((op & 0xFFC080u) == 0x01C080u) return true;
    if ((op & 0xFFC080u) == 0x048080u) return true;
    if ((op & 0xFFC080u) == 0x0B8080u || (op & 0xFFC080u) == 0x0B0080u ||
        ((op & 0xFFC080u) == 0x0B4080u && (op & 0xFFF880u) != 0x0B7080u)) return true;
    if ((op & 0xFFC0C0u) == 0x0BC000u) return true;
    if ((op & 0xFFC000u) == 0x0D8000u || (op & 0xFFC080u) == 0x0DC000u ||
        (op & 0xFFC0C0u) == 0x0DC080u) return true;
    return false;
}

} // namespace

Dsp56303::Dsp56303()
    : extRam(kExtSize, 0),
      pCacheInt(kIntPSize),
      pCacheExt(kExtSize) {
    initDataRoms();
    reset();
}

void Dsp56303::initDataRoms() {
    constexpr double kTwoPi = 6.283185307179586476925286766559;
    for (int i = 0; i < 256; ++i) {
        const double s = std::sin(kTwoPi * double(i) / 256.0);
        const int32_t v = std::clamp(static_cast<int32_t>(std::llround(s * 8388607.0)),
                                     -8388608, 8388607);
        sineRom[static_cast<size_t>(i)] = static_cast<uint32_t>(v) & kMask24;
    }

    // Motorola DSP56300 mu-law (X:$0100..$017F) and A-law (X:$0180..$01FF) expansion ROMs.
    for (int i = 0; i < 128; ++i) {
        const int seg = (i >> 4) & 7;
        const int step = i & 15;
        const int muLin = (((step << 1) + 33) << seg) - 33;
        compandRom[static_cast<size_t>(i)] = static_cast<uint32_t>(muLin << 10) & kMask24;

        const int aLin = (seg == 0) ? ((step << 1) + 1) : (((step << 1) + 33) << (seg - 1));
        compandRom[static_cast<size_t>(128 + i)] = static_cast<uint32_t>(aLin << 11) & kMask24;
    }
}

void Dsp56303::reset() {
    a = 0;
    b = 0;
    x0 = x1 = y0 = y1 = 0;
    r.fill(0);
    n.fill(0);
    m.fill(0xFFFFFFu);
    pc = 0;
    sr = 0x000300u;
    omr = 0x000000u;
    la = 0;
    lc = 0;
    vba = 0;
    ep = 0;
    sz = 0;
    sp = 0;
    stackH.fill(0);
    stackL.fill(0);
    inRep = false;
    savedLc = 0;
    halted = false;

    pInt.fill(0);
    xInt.fill(0);
    yInt.fill(0);
    xLowShadow_.fill(0);
    yLowShadow_.fill(0);
    dataRomMapped_ = false;
    extRam.assign(kExtSize, 0);
    pCacheInt.assign(kIntPSize, DecodedOp{ compileHandler });
    pCacheExt.assign(kExtSize, DecodedOp{ compileHandler });
    extCodePage.fill(0);

    hi08 = Hi08{};
    resetPeripherals();

    totalInsns = 0;
    unknownOpCount = 0;
    lastUnknownPc = 0;
    lastUnknownOp = 0;
    irqServicedCount = 0;
    essi0FrameCount = 0;
}

void Dsp56303::resetPeripherals() {
    essi0 = Essi0{};
    essi1Regs.fill(0);
    for (auto& t : timers) t = TimerUnit{};
    tplr = 0;
    tpcr = 0;
    timerHalfTick = 0;
    timerRegWritten_ = false;
    iprc = 0;
    iprp = 0;
    hi08.hcr = 0;
    hi08.hpcr = 0;
}

uint32_t Dsp56303::readP(uint32_t addr) const {
    addr &= kMask24;
    if (addr < kIntPSize)
        return pInt[addr];
    if (addr >= kExtBase && addr < kExtBase + kExtSize)
        return extRam[addr - kExtBase];
    return 0;
}

void Dsp56303::writeP(uint32_t addr, uint32_t val) {
    addr &= kMask24;
    val &= kMask24;
    if (addr < kIntPSize) {
        pInt[addr] = val;
        pCacheInt[addr].kind = DecKind::Uncompiled;
        pCacheInt[addr].handler = compileHandler;
        if (addr > 0 && pCacheInt[addr - 1u].kind != DecKind::Uncompiled) {
            pCacheInt[addr - 1u].kind = DecKind::Uncompiled;
            pCacheInt[addr - 1u].handler = compileHandler;
        }
        return;
    }
    if (addr >= kExtBase && addr < kExtBase + kExtSize) {
        const uint32_t idx = addr - kExtBase;
        extRam[idx] = val;
        pCacheExt[idx].kind = DecKind::Uncompiled;
        pCacheExt[idx].handler = compileHandler;
        if (idx > 0 && pCacheExt[idx - 1u].kind != DecKind::Uncompiled) {
            pCacheExt[idx - 1u].kind = DecKind::Uncompiled;
            pCacheExt[idx - 1u].handler = compileHandler;
        }
    }
}

VA_COLD_ABI void Dsp56303::syncDataRomOverlay() noexcept {
    const bool want = (omr & 0x04u) != 0u;
    if (want == dataRomMapped_)
        return;
    dataRomMapped_ = want;
    if (want) {
        std::memcpy(xLowShadow_.data(), xInt.data() + 0x0100u, 256u * sizeof(uint32_t));
        std::memcpy(yLowShadow_.data(), yInt.data() + 0x0100u, 256u * sizeof(uint32_t));
        std::memcpy(xInt.data() + 0x0100u, compandRom.data(), 256u * sizeof(uint32_t));
        std::memcpy(yInt.data() + 0x0100u, sineRom.data(), 256u * sizeof(uint32_t));
        return;
    }
    std::memcpy(xInt.data() + 0x0100u, xLowShadow_.data(), 256u * sizeof(uint32_t));
    std::memcpy(yInt.data() + 0x0100u, yLowShadow_.data(), 256u * sizeof(uint32_t));
}

VA_COLD_ABI uint8_t Dsp56303::computeLinearMask() const noexcept {
    uint8_t mask = 0;
    for (uint8_t i = 0; i < 8u; ++i) {
        if ((m[i] & 0xFFFFu) == 0xFFFFu)
            mask |= static_cast<uint8_t>(1u << i);
    }
    return mask;
}

uint32_t Dsp56303::readX(uint32_t addr) {
    if (((omr & 0x04u) != 0u) != dataRomMapped_) syncDataRomOverlay();
    return fastReadX(addr);
}
void Dsp56303::writeX(uint32_t addr, uint32_t val) {
    if (((omr & 0x04u) != 0u) != dataRomMapped_) syncDataRomOverlay();
    fastWriteX(addr, val);
}
uint32_t Dsp56303::readY(uint32_t addr) {
    if (((omr & 0x04u) != 0u) != dataRomMapped_) syncDataRomOverlay();
    return fastReadY(addr);
}
void Dsp56303::writeY(uint32_t addr, uint32_t val) {
    if (((omr & 0x04u) != 0u) != dataRomMapped_) syncDataRomOverlay();
    fastWriteY(addr, val);
}

// -----------------------------------------------------------------------------
// HI08 Host Interface (SAB 80C535 XDATA 0x0400..0x0407 <-> DSP56303 $FFFFC0..$FFFFC7)
// -----------------------------------------------------------------------------
bool Dsp56303::hostHreqActive() const {
    const bool rxReq = ((hi08.icr & 0x01u) != 0) && hi08.htxFull;
    const bool txReq = ((hi08.icr & 0x02u) != 0) && !hi08.hrxFull;
    return rxReq || txReq;
}

uint8_t Dsp56303::hostRead8(uint8_t regOffset) {
    switch (regOffset & 7u) {
        case 0: return hi08.icr;
        case 1: return hi08.cvr;
        case 2: {
            uint8_t isr = 0;
            if (hi08.htxFull) isr |= 0x01u;           // RXDF
            if (!hi08.hrxFull) isr |= 0x06u;          // TXDE + TRDY
            if (hi08.hcr & 0x08u) isr |= 0x08u;       // HF2
            if (hi08.hcr & 0x10u) isr |= 0x10u;       // HF3
            if (hostHreqActive()) isr |= 0x80u;       // HREQ
            return isr;
        }
        case 3: return hi08.ivr;
        case 4: return 0;
        case 5: {
            const bool le = (hi08.icr & 0x20u) != 0; // HLEND (little-endian host mode)
            return static_cast<uint8_t>((hi08.htx >> (le ? 0 : 16)) & 0xFFu);
        }
        case 6: return static_cast<uint8_t>((hi08.htx >> 8) & 0xFFu);
        case 7: {
            const bool le = (hi08.icr & 0x20u) != 0;
            hi08.htxFull = false;
            return static_cast<uint8_t>((hi08.htx >> (le ? 16 : 0)) & 0xFFu);
        }
        default: return 0;
    }
}

void Dsp56303::hostWrite8(uint8_t regOffset, uint8_t val) {
    switch (regOffset & 7u) {
        case 0:
            hi08.icr = val;
            return;
        case 1:
            hi08.cvr = val;
            if ((val & 0x80u) && !hi08.booting)
                hi08.hcPending = true;
            return;
        case 3:
            hi08.ivr = val;
            return;
        case 5: {
            const bool le = (hi08.icr & 0x20u) != 0; // HLEND (little-endian host mode)
            hi08.hrxLatch = le ? ((hi08.hrxLatch & 0xFFFF00u) | uint32_t(val))
                               : ((hi08.hrxLatch & 0x00FFFFu) | (uint32_t(val) << 16));
            return;
        }
        case 6:
            hi08.hrxLatch = (hi08.hrxLatch & 0xFF00FFu) | (uint32_t(val) << 8);
            return;
        case 7: {
            const bool le = (hi08.icr & 0x20u) != 0;
            const uint32_t word = le ? ((hi08.hrxLatch & 0x00FFFFu) | (uint32_t(val) << 16))
                                     : ((hi08.hrxLatch & 0xFFFF00u) | uint32_t(val));
            hi08.hrxLatch = word;
            ++hi08.wordsFromHost;
            if (hi08.booting) {
                if (hi08.bootStage == 0) {
                    hi08.bootCount = word;
                    hi08.bootStage = 1;
                    return;
                }
                if (hi08.bootStage == 1) {
                    hi08.bootAddr = word;
                    hi08.bootLoaded = 0;
                    hi08.bootStage = 2;
                    return;
                }
                writeP((hi08.bootAddr + hi08.bootLoaded) & kMask24, word);
                ++hi08.bootLoaded;
                if (hi08.bootLoaded >= hi08.bootCount) {
                    hi08.booting = false;
                    pc = hi08.bootAddr & kMask24;
                }
                return;
            }
            hi08.hrx = word & kMask24;
            hi08.hrxFull = true;
            return;
        }
        default:
            return;
    }
}

// -----------------------------------------------------------------------------
// ESSI0 Audio Slot Clocking & Triple Timer
// -----------------------------------------------------------------------------
void Dsp56303::clockEssi0Slot(bool isLeft, int32_t extInSample) {
    essi0.tfs = isLeft;
    essi0.rfs = isLeft;
    essi0.isLastSlot = !isLeft;
    essi0.rx0 = static_cast<uint32_t>(extInSample) & kMask24;

    // ESSI0 CRB bits (Motorola DSP56303UM Table 7-1):
    // bit 21=RLIE, 20=TLIE, 19=RIE, 18=TIE, 17=RE, 16=TE0, 15=TE1, 14=TE2.
    if (essi0.crb & (1u << 17)) { // RE enabled
        essi0.rdf = true;
        if (essi0.crb & (1u << 19)) // RIE enabled
            essi0.rxIrqPending = true;
    }
    if (essi0.crb & (7u << 14)) { // TE0/TE1/TE2 enabled
        essi0.tde = true;
        essi0.txWrittenMask = 0;
        if (essi0.crb & (1u << 18)) // TIE enabled
            essi0.txIrqPending = true;
    }
    if (!isLeft)
        ++essi0FrameCount;
}

void Dsp56303::captureEssi0Tx(bool isLeft) {
    const int ch = isLeft ? 0 : 1;
    essi0.out1[ch] = signExt24(essi0.tx0);
    essi0.out2[ch] = signExt24(essi0.tx1);
    essi0.out3[ch] = signExt24(essi0.tx2);
}

uint32_t Dsp56303::cyclesToNextTimerEvent() const {
    // Timers tick on every even DSP half-tick (CLK/2). Return exact DSP cycles until
    // the earliest enabled timer hits compare (tcpr) or overflow (0x1000000).
    uint32_t minTicks = 0x01000000u;
    bool anyEnabled = false;
    for (int i = 0; i < 3; ++i) {
        const auto& t = timers[static_cast<size_t>(i)];
        if ((t.tcsr & 0x01u) == 0)
            continue;
        anyEnabled = true;
        const uint32_t ovfDist = (0x01000000u - (t.tcr & kMask24));
        if (ovfDist < minTicks)
            minTicks = ovfDist;
        const uint32_t cmpDist = (t.tcpr - t.tcr) & kMask24;
        if (cmpDist > 0 && cmpDist < minTicks)
            minTicks = cmpDist;
    }
    if (!anyEnabled)
        return 0x01000000u;
    // If timerHalfTick is currently even, next increment advances timerHalfTick to odd (no tick),
    // so first tick occurs in 2 DSP cycles; if odd, first tick occurs in 1 DSP cycle.
    const uint32_t firstOffset = ((timerHalfTick & 1ULL) == 0) ? 2u : 1u;
    return firstOffset + (minTicks - 1u) * 2u;
}

VA_COLD_ABI void Dsp56303::advanceTimersBy(uint32_t dspCycles) {
    if (dspCycles == 0)
        return;
    const uint64_t prevHalf = timerHalfTick;
    timerHalfTick += uint64_t(dspCycles);
    const uint32_t ticks = static_cast<uint32_t>((timerHalfTick >> 1) - (prevHalf >> 1));
    if (ticks == 0)
        return;

    for (int i = 0; i < 3; ++i) {
        auto& t = timers[static_cast<size_t>(i)];
        if ((t.tcsr & 0x01u) == 0)
            continue;
        uint32_t rem = ticks;
        while (rem > 0) {
            const uint32_t cur = t.tcr & kMask24;
            const uint32_t ovfDist = 0x01000000u - cur;
            const uint32_t cmpDist = (t.tcpr - cur) & kMask24;
            uint32_t step = rem;
            if (ovfDist < step) step = ovfDist;
            if (cmpDist > 0 && cmpDist < step) step = cmpDist;
            t.tcr = (cur + step) & kMask24;
            rem -= step;
            if (t.tcr == t.tcpr) {
                t.tcsr |= (1u << 20); // TCF
                if (t.tcsr & (1u << 2))
                    t.cmpIrqPending = true;
            }
            if (t.tcr == 0) {
                t.tcsr |= (1u << 21); // TOF
                if (t.tcsr & (1u << 1))
                    t.ovfIrqPending = true;
                if (t.tcsr & (1u << 9))
                    t.tcr = t.tlr;
            }
        }
    }
}

void Dsp56303::advanceTimers() {
    advanceTimersBy(1);
}

float Dsp56303::getTimerPwmDuty(int timerIdx) const {
    if (timerIdx < 0 || timerIdx >= 3)
        return 0.0f;
    const auto& t = timers[static_cast<size_t>(timerIdx)];
    if ((t.tcsr & 0x01u) == 0)
        return 0.0f;
    // Virus A OS 2.80 programs TLR = $FFFBFE (-1026), TCSR = $001371 (PWM, INV=1).
    const int32_t tlrS = signExt24(t.tlr);
    const int32_t tcprS = signExt24(t.tcpr);
    const int32_t span = -tlrS;
    if (span <= 0)
        return 0.0f;
    const float raw = static_cast<float>(tcprS - tlrS) / static_cast<float>(span);
    const float clamped = std::clamp(raw, 0.0f, 1.0f);
    const bool inv = (t.tcsr & (1u << 8)) != 0; // INV = bit 8 on DSP56303
    return inv ? (1.0f - clamped) : clamped;
}

void Dsp56303::dispatchInterruptVector(uint32_t vecOffset, uint32_t ipl) {
    halted = false;
    ++irqServicedCount;
    const uint32_t vecAddr = (vba + vecOffset) & kMask24;
    const uint32_t w0 = readP(vecAddr);
    const uint32_t w1 = readP((vecAddr + 1u) & kMask24);
    const uint32_t savedPc = pc;
    const uint32_t savedSr = sr;
    const uint32_t nextMask = std::min<uint32_t>(3u, ipl + 1u);

    // Motorola DSP56300FM Sec 6.3.1: long interrupt entry pushes PC/SR,
    // clears LF(15), DM(14), T(13), S1(11), S0(10), FV(16), and raises I1:I0.
    constexpr uint32_t kLongIrqClearMask = 0x01EF00u;

    auto dispatchLongCall = [&](uint32_t callOp, uint32_t nextPc) -> bool {
        if ((callOp & 0xFFF000u) == 0x0D0000u) {
            pushStack(savedPc, savedSr);
            sr = (sr & ~kLongIrqClearMask) | (nextMask << 8);
            pc = callOp & 0xFFFu;
            return true;
        }
        const uint8_t oldSp = sp;
        pc = nextPc;
        execInstruction(callOp);
        if (sp != oldSp) {
            stackH[(sp - 1) & 15] = savedPc & kMask24;
            stackL[(sp - 1) & 15] = savedSr & kMask24;
            sr = (sr & ~kLongIrqClearMask) | (nextMask << 8);
            return true;
        }
        return false;
    };

    const uint32_t afterW0 = (vecAddr + 1u) & kMask24;
    const bool w0IsLong = isLongInterruptOp(w0);
    if (w0IsLong) {
        // Most common fast path: JSR >xxxx (0x0BF080 target).
        if (w0 == 0x0BF080u) {
            pushStack(savedPc, savedSr);
            sr = (sr & ~kLongIrqClearMask) | (nextMask << 8);
            pc = w1 & kMask24;
            return;
        }
        if (dispatchLongCall(w0, afterW0))
            return;
    }
    if (!w0IsLong) {
        // Fast interrupt: execute first word without touching PC, SR, or stack.
        pc = afterW0;
        execInstruction(w0);
    }

    // Execute second word if w0 was a single-word non-taken call or fast interrupt op.
    if (pc == afterW0 && w1 != 0) {
        const uint32_t afterW1 = (vecAddr + 2u) & kMask24;
        if (isLongInterruptOp(w1)) {
            if (dispatchLongCall(w1, afterW1))
                return;
            pc = savedPc;
            return;
        }
        pc = afterW1;
        execInstruction(w1);
    }
    pc = savedPc;
}

VA_COLD_ABI bool Dsp56303::serviceInterrupts() {
    if (inRep)
        return false;

    const uint32_t curMask = (sr >> 8) & 3u;
    const uint32_t hpl = iprp & 3u;
    const uint32_t s0l = (iprp >> 2) & 3u;
    // DSP56303 shares IPRP[9:8] (T0L) across all three Triple Timer channels.
    const uint32_t t0l = (iprp >> 8) & 3u;
    const uint32_t t1l = t0l;
    const uint32_t t2l = t0l;

    uint32_t bestPrio = 0;
    uint32_t bestVec = 0;
    int bestSrc = -1; // 0=ESSI0_RX, 1=ESSI0_TX, 2=HI08_HC, 3=HI08_HRDF, 4=HI08_HTDE, 5..10=timers

    auto consider = [&](uint32_t prio, uint32_t vec, int src) {
        if (prio == 0 || prio <= curMask)
            return;
        if (prio > bestPrio) {
            bestPrio = prio;
            bestVec = vec;
            bestSrc = src;
        }
    };

    // ESSI0 RX / TX interrupts (CRB bit 19=RIE, 18=TIE, 21=RLIE, 20=TLIE)
    if (essi0.rxIrqPending && (essi0.crb & (1u << 19))) {
        const uint32_t vec = (essi0.isLastSlot && (essi0.crb & (1u << 21))) ? 0x0034u : 0x0030u;
        consider(s0l, vec, 0);
    }
    if (essi0.txIrqPending && (essi0.crb & (1u << 18))) {
        const uint32_t vec = (essi0.isLastSlot && (essi0.crb & (1u << 20))) ? 0x003Au : 0x0036u;
        consider(s0l, vec, 1);
    }

    // HI08 Host Command, HRDF, HTDE
    if (hi08.hcPending && (hi08.hcr & 0x04u))
        consider(hpl, (hi08.cvr & 0x7Fu) << 1, 2);
    if (hi08.hrxFull && (hi08.hcr & 0x01u))
        consider(hpl, 0x0060u, 3);
    if (!hi08.htxFull && (hi08.hcr & 0x02u))
        consider(hpl, 0x0062u, 4);

    // Triple Timer interrupts (DSP56303 vectors: T0=$24/$26, T1=$28/$2A, T2=$2C/$2E)
    const uint32_t tPrios[3] = { t0l, t1l, t2l };
    for (int i = 0; i < 3; ++i) {
        const auto& t = timers[static_cast<size_t>(i)];
        if (t.cmpIrqPending) consider(tPrios[i], 0x0024u + uint32_t(i) * 4u, 5 + i * 2);
        if (t.ovfIrqPending) consider(tPrios[i], 0x0026u + uint32_t(i) * 4u, 6 + i * 2);
    }

    if (bestSrc < 0)
        return false;

    if (bestSrc == 0) essi0.rxIrqPending = false;
    if (bestSrc == 1) essi0.txIrqPending = false;
    if (bestSrc == 2) { hi08.hcPending = false; hi08.cvr &= 0x7Fu; }
    if (bestSrc >= 5) {
        const int ti = (bestSrc - 5) / 2;
        const bool isOvf = ((bestSrc - 5) & 1) != 0;
        if (isOvf) timers[static_cast<size_t>(ti)].ovfIrqPending = false;
        if (!isOvf) timers[static_cast<size_t>(ti)].cmpIrqPending = false;
    }

    dispatchInterruptVector(bestVec, bestPrio - 1u);
    return true;
}

// -----------------------------------------------------------------------------
// Peripheral Register Map ($FFFF80..$FFFFFF)
// -----------------------------------------------------------------------------
VA_COLD_ABI uint32_t Dsp56303::readPeriph(uint32_t addr) {
    // Triple Timer ($FFFF82..$FFFF8F)
    if (addr == 0xFFFF82u) return tpcr;
    if (addr == 0xFFFF83u) return tplr;
    if (addr >= 0xFFFF84u && addr <= 0xFFFF8Fu) {
        const int idx = 2 - static_cast<int>((addr - 0xFFFF84u) >> 2);
        const uint32_t off = (addr - 0xFFFF84u) & 3u;
        const auto& t = timers[static_cast<size_t>(idx)];
        if (off == 0) return t.tcr;
        if (off == 1) return t.tcpr;
        if (off == 2) return t.tlr;
        return t.tcsr;
    }

    // ESSI1 ($FFFFA5..$FFFFAF); $FFFFA7 is ESSI1 SSISR (RDF/TDE ready)
    if (addr >= 0xFFFFA5u && addr <= 0xFFFFAFu) {
        if (addr == 0xFFFFA7u)
            return essi1Regs[addr - 0xFFFFA0u] | 0x0000C0u;
        return essi1Regs[addr - 0xFFFFA0u];
    }

    // ESSI0 ($FFFFB5..$FFFFBC) + Port C GPIO ($FFFFBD..$FFFFBF)
    if (addr == 0xFFFFB5u) return essi0.cra;
    if (addr == 0xFFFFB6u) return essi0.crb;
    if (addr == 0xFFFFB7u) {
        uint32_t s = 0;
        if (essi0.rdf) s |= (1u << 7);
        if (essi0.tde) s |= (1u << 6);
        if (essi0.rfs) s |= (1u << 3);
        if (essi0.tfs) s |= (1u << 2);
        return s;
    }
    if (addr == 0xFFFFB8u) {
        essi0.rdf = false;
        return essi0.rx0 & kMask24;
    }
    if (addr == 0xFFFFB9u) return essi0.tsr;
    if (addr == 0xFFFFBAu) return essi0.tx2;
    if (addr == 0xFFFFBBu) return essi0.tx1;
    if (addr == 0xFFFFBCu) return essi0.tx0;
    if (addr == 0xFFFFBDu) return essi0.pdrc;
    if (addr == 0xFFFFBEu) return essi0.prrc;
    if (addr == 0xFFFFBFu) return essi0.pcrc;

    // HI08 ($FFFFC0..$FFFFC7)
    if (addr == 0xFFFFC2u) return hi08.hcr;
    if (addr == 0xFFFFC3u) {
        uint32_t hsr = 0;
        if (hi08.hrxFull) hsr |= 0x01u;
        if (!hi08.htxFull) hsr |= 0x02u;
        if (hi08.cvr & 0x80u) hsr |= 0x04u;
        if (hi08.icr & 0x08u) hsr |= 0x08u; // HF0
        if (hi08.icr & 0x10u) hsr |= 0x10u; // HF1
        return hsr;
    }
    if (addr == 0xFFFFC4u) return hi08.hpcr;
    if (addr == 0xFFFFC5u) return hi08.hbar;
    if (addr == 0xFFFFC6u) {
        hi08.hrxFull = false;
        return hi08.hrx & kMask24;
    }
    if (addr == 0xFFFFC7u) return hi08.htx & kMask24;

    // System & Interrupt Controller ($FFFFF6..$FFFFFF; $FFFFFE=IPRP, $FFFFFF=IPRC on DSP56303)
    if (addr >= 0xFFFFF6u && addr <= 0xFFFFF9u) return aar[0xFFFFF9u - addr];
    if (addr == 0xFFFFFAu) return dcr;
    if (addr == 0xFFFFFBu) return bcr;
    if (addr == 0xFFFFFDu) return pctl;
    if (addr == 0xFFFFFEu) return iprp;
    if (addr == 0xFFFFFFu) return iprc;
    return 0;
}

VA_COLD_ABI void Dsp56303::writePeriph(uint32_t addr, uint32_t val) {
    val &= kMask24;

    // Triple Timer ($FFFF82..$FFFF8F)
    if (addr == 0xFFFF82u) { tpcr = val; timerRegWritten_ = true; return; }
    if (addr == 0xFFFF83u) { tplr = val; timerRegWritten_ = true; return; }
    if (addr >= 0xFFFF84u && addr <= 0xFFFF8Fu) {
        timerRegWritten_ = true;
        const int idx = 2 - static_cast<int>((addr - 0xFFFF84u) >> 2);
        const uint32_t off = (addr - 0xFFFF84u) & 3u;
        auto& t = timers[static_cast<size_t>(idx)];
        if (off == 0) { t.tcr = val; return; }
        if (off == 1) { t.tcpr = val; return; }
        if (off == 2) { t.tlr = val; return; }
        const bool wasEnabled = (t.tcsr & 0x01u) != 0;
        // Writing 1 to TCF (bit 20) or TOF (bit 21) clears those status bits.
        uint32_t status = t.tcsr & 0x300000u;
        status &= ~(val & 0x300000u);
        t.tcsr = (val & ~0x300000u) | status;
        if ((t.tcsr & (1u << 20)) == 0 || (t.tcsr & (1u << 2)) == 0)
            t.cmpIrqPending = false;
        if ((t.tcsr & (1u << 21)) == 0 || (t.tcsr & (1u << 1)) == 0)
            t.ovfIrqPending = false;
        if (!wasEnabled && (t.tcsr & 0x01u))
            t.tcr = t.tlr;
        return;
    }

    // ESSI1 ($FFFFA5..$FFFFAF)
    if (addr >= 0xFFFFA5u && addr <= 0xFFFFAFu) {
        essi1Regs[addr - 0xFFFFA0u] = val;
        return;
    }

    // ESSI0 ($FFFFB5..$FFFFBC) + Port C GPIO ($FFFFBD..$FFFFBF)
    if (addr == 0xFFFFB5u) { essi0.cra = val; return; }
    if (addr == 0xFFFFB6u) { essi0.crb = val; return; }
    if (addr == 0xFFFFB9u) { essi0.tsr = val; return; }
    auto markEssi0TxWritten = [&](uint8_t txBit) {
        ++essi0.txWriteCount;
        essi0.txWrittenMask |= txBit;
        // DSP56303UM SSISR.TDE clears once all CRB[16:14]-enabled transmitters (TE0/TE1/TE2) are written.
        const uint8_t enabledMask = static_cast<uint8_t>(
            ((essi0.crb >> 16) & 1u) |
            (((essi0.crb >> 15) & 1u) << 1) |
            (((essi0.crb >> 14) & 1u) << 2));
        if (enabledMask != 0u && (essi0.txWrittenMask & enabledMask) == enabledMask) {
            essi0.tde = false;
            essi0.txIrqPending = false;
        }
    };
    if (addr == 0xFFFFBAu) { essi0.tx2 = val; markEssi0TxWritten(0x04u); return; }
    if (addr == 0xFFFFBBu) { essi0.tx1 = val; markEssi0TxWritten(0x02u); return; }
    if (addr == 0xFFFFBCu) { essi0.tx0 = val; markEssi0TxWritten(0x01u); return; }
    if (addr == 0xFFFFBDu) { essi0.pdrc = val; return; }
    if (addr == 0xFFFFBEu) { essi0.prrc = val; return; }
    if (addr == 0xFFFFBFu) { essi0.pcrc = val; return; }

    // HI08 ($FFFFC0..$FFFFC7)
    if (addr == 0xFFFFC2u) { hi08.hcr = val; return; }
    if (addr == 0xFFFFC4u) { hi08.hpcr = val; return; }
    if (addr == 0xFFFFC5u) { hi08.hbar = val; return; }
    if (addr == 0xFFFFC7u) {
        hi08.htx = val;
        hi08.htxFull = true;
        ++hi08.wordsToHost;
        return;
    }

    // System & Interrupt Controller ($FFFFFE=IPRP, $FFFFFF=IPRC on DSP56303)
    if (addr >= 0xFFFFF6u && addr <= 0xFFFFF9u) { aar[0xFFFFF9u - addr] = val; return; }
    if (addr == 0xFFFFFAu) { dcr = val; return; }
    if (addr == 0xFFFFFBu) { bcr = val; return; }
    if (addr == 0xFFFFFDu) { pctl = val; return; }
    if (addr == 0xFFFFFEu) { iprp = val; return; }
    if (addr == 0xFFFFFFu) { iprc = val; return; }
}

// -----------------------------------------------------------------------------
// Register Read / Write, Limiting, CCR, Condition Evaluation, AGU
// -----------------------------------------------------------------------------
uint32_t Dsp56303::readAccLimited(int64_t acc) {
    if (sr & SR_S1)
        acc = shl64(acc, 1u);
    if ((sr & SR_S1) == 0 && (sr & SR_S0))
        acc >>= 1;
    const int64_t ext = acc >> 47;
    if (ext != 0 && ext != -1) {
        sr |= SR_L;
        return (acc >= 0) ? 0x7FFFFFu : 0x800000u;
    }
    return static_cast<uint32_t>((acc >> 24) & kMask24);
}

VA_COLD_ABI uint32_t Dsp56303::readReg(uint8_t idx) {
    switch (idx & 0x3Fu) {
        case REG_X0: return x0;
        case REG_X1: return x1;
        case REG_Y0: return y0;
        case REG_Y1: return y1;
        case REG_A0: return static_cast<uint32_t>(a & kMask24);
        case REG_B0: return static_cast<uint32_t>(b & kMask24);
        case REG_A2: return static_cast<uint32_t>(static_cast<int32_t>(a >> 48)) & kMask24;
        case REG_B2: return static_cast<uint32_t>(static_cast<int32_t>(b >> 48)) & kMask24;
        case REG_A1: return static_cast<uint32_t>((a >> 24) & kMask24);
        case REG_B1: return static_cast<uint32_t>((b >> 24) & kMask24);
        case REG_A:  return readAccLimited(a);
        case REG_B:  return readAccLimited(b);
        case REG_R0: case REG_R1: case REG_R2: case REG_R3:
        case REG_R4: case REG_R5: case REG_R6: case REG_R7:
            return r[idx - REG_R0];
        case REG_N0: case REG_N1: case REG_N2: case REG_N3:
        case REG_N4: case REG_N5: case REG_N6: case REG_N7:
            return n[idx - REG_N0];
        case REG_M0: case REG_M1: case REG_M2: case REG_M3:
        case REG_M4: case REG_M5: case REG_M6: case REG_M7:
            return m[idx - REG_M0];
        case REG_EP:  return ep;
        case REG_VBA: return vba;
        case REG_SC:  return sp & 0x1Fu;
        case REG_SZ:  return sz;
        case REG_SR:  return sr & 0xFBEFFFu;
        case REG_OMR: return omr & 0xFFFFDFu;
        case REG_SP:  return sp & 0x3Fu;
        case REG_SSH: {
            const uint32_t v = (sp > 0) ? stackH[(sp - 1) & 15] : 0;
            if (sp > 0) --sp;
            return v;
        }
        case REG_SSL: return (sp > 0) ? stackL[(sp - 1) & 15] : 0;
        case REG_LA:  return la;
        case REG_LC:  return lc;
        default: return 0;
    }
}

VA_COLD_ABI void Dsp56303::writeReg(uint8_t idx, uint32_t val) {
    val &= kMask24;
    switch (idx & 0x3Fu) {
        case REG_X0: x0 = val; return;
        case REG_X1: x1 = val; return;
        case REG_Y0: y0 = val; return;
        case REG_Y1: y1 = val; return;
        case REG_A0: a = signExt56((a & ~int64_t(kMask24)) | int64_t(val)); return;
        case REG_B0: b = signExt56((b & ~int64_t(kMask24)) | int64_t(val)); return;
        case REG_A2: a = signExt56((a & 0x0000FFFFFFFFFFFFLL) | (int64_t(val & 0xFFu) << 48)); return;
        case REG_B2: b = signExt56((b & 0x0000FFFFFFFFFFFFLL) | (int64_t(val & 0xFFu) << 48)); return;
        case REG_A1: a = signExt56((a & ~0x0000FFFFFF000000LL) | (int64_t(val) << 24)); return;
        case REG_B1: b = signExt56((b & ~0x0000FFFFFF000000LL) | (int64_t(val) << 24)); return;
        case REG_A:  a = signExt24To56(val); return;
        case REG_B:  b = signExt24To56(val); return;
        case REG_R0: case REG_R1: case REG_R2: case REG_R3:
        case REG_R4: case REG_R5: case REG_R6: case REG_R7:
            r[idx - REG_R0] = val; return;
        case REG_N0: case REG_N1: case REG_N2: case REG_N3:
        case REG_N4: case REG_N5: case REG_N6: case REG_N7:
            n[idx - REG_N0] = val; return;
        case REG_M0: case REG_M1: case REG_M2: case REG_M3:
        case REG_M4: case REG_M5: case REG_M6: case REG_M7:
            m[idx - REG_M0] = val; return;
        case REG_EP:  ep = val; return;
        case REG_VBA: vba = val & 0xFFFF00u; return;
        case REG_SZ:  sz = val; return;
        case REG_SR:  sr = val & 0xFBEFFFu; return;
        case REG_OMR: omr = val & 0xFFFFDFu; syncDataRomOverlay(); return;
        case REG_SP:  sp = static_cast<uint8_t>(val & 0x3Fu); return;
        case REG_SSH: pushStack(val, 0); return;
        case REG_SSL: if (sp > 0) stackL[(sp - 1) & 15] = val; return;
        case REG_LA:  la = val; return;
        case REG_LC:  lc = val; return;
        default: return;
    }
}

void Dsp56303::updateCcrFromAcc(int64_t res56, bool updateC, bool carry, bool updateV, bool overflow) {
    uint32_t clearMask = SR_N | SR_Z | SR_E | SR_U;
    if (updateV) clearMask |= SR_V;
    if (updateC) clearMask |= SR_C;
    sr &= ~clearMask;

    if (res56 == 0) sr |= SR_Z;
    if (res56 < 0)  sr |= SR_N;
    int64_t v = res56;
    if ((sr & (SR_S0 | SR_S1)) != 0) v = (sr & SR_S1) ? shl64(v, 1u) : (v >> 1);
    const int64_t ext = v >> 47;
    if (ext != 0 && ext != -1) sr |= SR_E;
    const uint64_t uv = static_cast<uint64_t>(v);
    if (((uv ^ (uv << 1)) & (1ULL << 47)) == 0) sr |= SR_U;
    if (updateV && overflow) sr |= (SR_V | SR_L);
    if (updateC && carry) sr |= SR_C;
}

bool Dsp56303::evalCond(uint8_t cc) const {
    const bool c = (sr & SR_C) != 0;
    const bool v = (sr & SR_V) != 0;
    const bool z = (sr & SR_Z) != 0;
    const bool nBit = (sr & SR_N) != 0;
    const bool u = (sr & SR_U) != 0;
    const bool e = (sr & SR_E) != 0;
    const bool l = (sr & SR_L) != 0;
    switch (cc & 0xFu) {
        case 0x0: return !c;
        case 0x1: return nBit == v;
        case 0x2: return !z;
        case 0x3: return !nBit;
        case 0x4: return !(z || (!u && !e));
        case 0x5: return !e;
        case 0x6: return !l;
        case 0x7: return !z && (nBit == v);
        case 0x8: return c;
        case 0x9: return nBit != v;
        case 0xA: return z;
        case 0xB: return nBit;
        case 0xC: return z || (!u && !e);
        case 0xD: return e;
        case 0xE: return l;
        default:  return z || (nBit != v);
    }
}

VA_COLD_ABI void Dsp56303::updateAddrReg(uint8_t regIdx, int32_t delta) {
    // DSP56300FM Table 4-2: $XXFFFF linear (mod 2^24), $XX0000 16-bit reverse-carry,
    // $XX0001..$XX7FFF modulo M+1, $XX8001..$XXBFFF (0x8000 | (2^k - 1)) multi-wrap modulo 2^k;
    // reserved encodings ($XX8000, $XXC000..$XXFFFE, non-power-of-two $XX8000..$XXBFFF) fall back to linear.
    const uint32_t m16 = m[regIdx] & 0xFFFFu;
    const uint32_t cur = r[regIdx] & kMask24;
    const uint32_t uDelta = static_cast<uint32_t>(delta);
    if (m16 == 0xFFFFu) {
        r[regIdx] = (cur + uDelta) & kMask24;
        return;
    }
    if (m16 == 0u) {
        const uint32_t sum = (reverseBits16(cur) + reverseBits16(uDelta)) & 0xFFFFu;
        r[regIdx] = (cur & 0xFF0000u) | reverseBits16(sum);
        return;
    }
    if (m16 <= 0x7FFFu) {
        r[regIdx] = calcModuloAddr(cur, m16, delta);
        return;
    }
    if (m16 <= 0xBFFFu) {
        const uint32_t mask = m16 & 0x3FFFu;
        if (mask != 0u && (mask & (mask + 1u)) == 0u) {
            r[regIdx] = (cur & ~mask) | ((cur + uDelta) & mask);
            return;
        }
    }
    r[regIdx] = (cur + uDelta) & kMask24;
}

uint32_t Dsp56303::calcEa(uint8_t eaMode, bool& isImm, uint32_t& extWord, bool& usedExt, bool fetchExt) {
    isImm = false;
    usedExt = false;
    const uint8_t mode = (eaMode >> 3) & 7u;
    const uint8_t reg  = eaMode & 7u;
    const uint32_t addr = r[reg];
    switch (mode) {
        case 0: updateAddrReg(reg, -signExt24(n[reg])); return addr;
        case 1: updateAddrReg(reg, signExt24(n[reg])); return addr;
        case 2: updateAddrReg(reg, -1); return addr;
        case 3: updateAddrReg(reg, +1); return addr;
        case 4: return addr;
        case 5: {
            const uint32_t saved = r[reg];
            updateAddrReg(reg, signExt24(n[reg]));
            const uint32_t eff = r[reg];
            r[reg] = saved;
            return eff;
        }
        case 6:
            usedExt = true;
            if (fetchExt) {
                extWord = readP(pc);
                pc = (pc + 1) & kMask24;
            }
            if ((reg & 4u) != 0) isImm = true;
            return extWord;
        case 7:
            updateAddrReg(reg, -1);
            return r[reg];
        default:
            return addr;
    }
}

VA_COLD_ABI void Dsp56303::checkLoopEnd() {
    if ((sr & SR_LF) == 0)
        return;
    if (pc != ((la + 1) & kMask24))
        return;
    if (sr & SR_FV) {
        pc = stackH[(sp - 1) & 15];
        return;
    }
    if (lc > 1) {
        --lc;
        pc = stackH[(sp - 1) & 15];
        return;
    }
    uint32_t dummyH = 0;
    uint32_t savedSr = 0;
    popStack(dummyH, savedSr);
    popStack(la, lc);
    sr = (sr & ~(SR_LF | SR_FV)) | (savedSr & (SR_LF | SR_FV));
}

// -----------------------------------------------------------------------------
// Parallel ALU Execution
// -----------------------------------------------------------------------------
VA_COLD_ABI void Dsp56303::execParallelAlu(uint8_t aluByte, int64_t& aOut, int64_t& bOut,
                                           bool& writeA, bool& writeB, bool updateCcr) {
    writeA = false;
    writeB = false;
    aOut = a;
    bOut = b;
    if (aluByte == 0x00)
        return;

    auto setDest = [&](int dIdx, int64_t val) {
        val = signExt56(val);
        if (dIdx == 0) { aOut = val; writeA = true; return; }
        bOut = val;
        writeB = true;
    };

    if (aluByte & 0x80u) {
        const uint8_t qqq = (aluByte >> 4) & 7u;
        const int dIdx = (aluByte >> 3) & 1;
        const bool negate = ((aluByte >> 2) & 1u) != 0;
        const uint8_t kind = aluByte & 3u;

        const int64_t s1 = signExt24(readReg(kQqqMpy[qqq][0]));
        const int64_t s2 = signExt24(readReg(kQqqMpy[qqq][1]));
        int64_t prod = shl64(s1 * s2, 1u);
        if (negate) prod = -prod;

        int64_t res = (kind >= 2) ? (readAcc56(dIdx) + prod) : prod;
        if (kind == 1 || kind == 3)
            res = roundAcc56(res, sr);
        const int64_t res56 = signExt56(res);
        setDest(dIdx, res56);
        if (updateCcr)
            updateCcrFromAcc(res56, false, false, true, res != res56);
        return;
    }

    const uint8_t jjj = (aluByte >> 4) & 7u;
    const int dIdx = (aluByte >> 3) & 1;
    const int sIdx = dIdx ^ 1;
    const uint8_t kkk = aluByte & 7u;
    const int64_t accD = readAcc56(dIdx);
    const int64_t accS = readAcc56(sIdx);

    auto doAdd56 = [&](int64_t dst, int64_t src, bool isSub, uint64_t cin = 0) {
        const uint64_t uDst = static_cast<uint64_t>(dst) & 0x00FFFFFFFFFFFFFFULL;
        const uint64_t uSrc = static_cast<uint64_t>(src) & 0x00FFFFFFFFFFFFFFULL;
        const uint64_t uRes = isSub ? (uDst - uSrc - cin) : (uDst + uSrc + cin);
        const bool carry = isSub ? (uDst < uSrc + cin) : ((uRes >> 56) != 0);
        const int64_t full = isSub ? (dst - src - static_cast<int64_t>(cin)) : (dst + src + static_cast<int64_t>(cin));
        const int64_t res56 = signExt56(static_cast<int64_t>(uRes));
        const bool ovf = (full != res56);
        if (updateCcr)
            updateCcrFromAcc(res56, true, carry, true, ovf);
        return res56;
    };

    if (jjj == 0) {
        if (kkk == 1) { setDest(dIdx, accS); return; }
        if (kkk == 2) { setDest(dIdx, doAdd56(accD >> 1, accS, false)); return; }
        if (kkk == 3) { if (updateCcr) updateCcrFromAcc(accD, false, false, true, false); return; }
        if (kkk == 5) { doAdd56(accD, accS, true); return; }
        if (kkk == 6) { setDest(dIdx, doAdd56(accD >> 1, accS, true)); return; }
        if (kkk == 7) {
            const int64_t ad = (accD < 0) ? -accD : accD;
            const int64_t as = (accS < 0) ? -accS : accS;
            doAdd56(ad, as, true);
        }
        return;
    }

    if (jjj == 1) {
        if (kkk == 0) { setDest(dIdx, doAdd56(accD, accS, false)); return; }
        if (kkk == 1) {
            const int64_t res = roundAcc56(accD, sr);
            const int64_t res56 = signExt56(res);
            setDest(dIdx, res56);
            if (updateCcr) updateCcrFromAcc(res56, false, false, true, res != res56);
            return;
        }
        if (kkk == 2) {
            const int64_t rawDl = static_cast<int64_t>(static_cast<uint64_t>(accD) << 1);
            const int64_t dl = signExt56(rawDl);
            setDest(dIdx, doAdd56(dl, accS, false));
            if (dl != rawDl) sr |= (SR_L | (updateCcr ? SR_V : 0u));
            return;
        }
        if (kkk == 3) {
            setDest(dIdx, 0);
            if (updateCcr) updateCcrFromAcc(0, false, false, true, false);
            return;
        }
        if (kkk == 4) { setDest(dIdx, doAdd56(accD, accS, true)); return; }
        if (kkk == 5) {
            const int64_t cmpA = (aluByte == 0x15) ? ((a < 0) ? -a : a) : a;
            const int64_t cmpB = (aluByte == 0x15) ? ((b < 0) ? -b : b) : b;
            const bool takeA = (cmpA >= cmpB);
            if (takeA) { bOut = a; writeB = true; }
            if (updateCcr) sr = takeA ? (sr | SR_C) : (sr & ~SR_C);
            return;
        }
        if (kkk == 6) {
            const int64_t rawDl = static_cast<int64_t>(static_cast<uint64_t>(accD) << 1);
            const int64_t dl = signExt56(rawDl);
            setDest(dIdx, doAdd56(dl, accS, true));
            if (dl != rawDl) sr |= (SR_L | (updateCcr ? SR_V : 0u));
            return;
        }
        if (kkk == 7) {
            const uint32_t d1 = (~static_cast<uint32_t>((accD >> 24) & kMask24)) & kMask24;
            setDest(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(d1) << 24));
            if (updateCcr) {
                sr &= ~(SR_N | SR_Z | SR_V);
                if (d1 == 0) sr |= SR_Z;
                if (d1 & 0x800000u) sr |= SR_N;
            }
        }
        return;
    }

    if (jjj == 2 || jjj == 3) {
        const uint32_t hi = (jjj == 2) ? x1 : y1;
        const uint32_t lo = (jjj == 2) ? x0 : y0;
        const int64_t xy56 = signExt24To56(hi) | int64_t(lo & kMask24);
        if (kkk == 0) { setDest(dIdx, doAdd56(accD, xy56, false)); return; }
        if (kkk == 1) { setDest(dIdx, doAdd56(accD, xy56, false, (sr & SR_C) ? 1ULL : 0ULL)); return; }
        if (kkk == 2) {
            if (jjj == 2) {
                const bool c = (accD & 1LL) != 0;
                const int64_t res = accD >> 1;
                setDest(dIdx, res);
                if (updateCcr) updateCcrFromAcc(res, true, c, true, false);
                return;
            }
            const bool c = ((accD >> 55) & 1LL) != 0;
            const int64_t res = signExt56(shl64(accD, 1u));
            const bool ovf = (((accD >> 55) & 1LL) != ((accD >> 54) & 1LL));
            setDest(dIdx, res);
            if (updateCcr) updateCcrFromAcc(res, true, c, true, ovf);
            return;
        }
        if (kkk == 3) {
            uint32_t d1 = static_cast<uint32_t>((accD >> 24) & kMask24);
            const bool c = (jjj == 2) ? ((d1 & 1u) != 0) : ((d1 & 0x800000u) != 0);
            d1 = (jjj == 2) ? (d1 >> 1) : ((d1 << 1) & kMask24);
            setDest(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(d1) << 24));
            if (updateCcr) {
                sr &= ~(SR_C | SR_V | SR_Z | SR_N);
                if (c) sr |= SR_C;
                if (d1 == 0) sr |= SR_Z;
                if (d1 & 0x800000u) sr |= SR_N;
            }
            return;
        }
        if (kkk == 4) { setDest(dIdx, doAdd56(accD, xy56, true)); return; }
        if (kkk == 5) { setDest(dIdx, doAdd56(accD, xy56, true, (sr & SR_C) ? 1ULL : 0ULL)); return; }
        if (kkk == 6) {
            const int64_t res = (jjj == 2) ? ((accD < 0) ? signExt56(-accD) : accD) : signExt56(-accD);
            const bool ovf = (accD == -36028797018963968LL);
            setDest(dIdx, res);
            if (updateCcr) updateCcrFromAcc(res, false, false, true, ovf);
            return;
        }
        if (kkk == 7) {
            uint32_t d1 = static_cast<uint32_t>((accD >> 24) & kMask24);
            const bool newC = (jjj == 2) ? ((d1 & 1u) != 0) : ((d1 & 0x800000u) != 0);
            d1 = (jjj == 2) ? ((d1 >> 1) | ((sr & SR_C) ? 0x800000u : 0u))
                            : (((d1 << 1) | ((sr & SR_C) ? 1u : 0u)) & kMask24);
            setDest(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(d1) << 24));
            if (updateCcr) {
                sr &= ~(SR_C | SR_V | SR_Z | SR_N);
                if (newC) sr |= SR_C;
                if (d1 == 0) sr |= SR_Z;
                if (d1 & 0x800000u) sr |= SR_N;
            }
        }
        return;
    }

    // jjj 4..7: single register X0/Y0/X1/Y1
    const uint32_t s24 = readReg(kJjRegs[jjj & 3u]);
    const int64_t s56 = signExt24To56(s24);
    const uint32_t d1 = static_cast<uint32_t>((accD >> 24) & kMask24);
    if (kkk == 0) { setDest(dIdx, doAdd56(accD, s56, false)); return; }
    if (kkk == 1) { setDest(dIdx, s56); return; }
    if (kkk == 4) { setDest(dIdx, doAdd56(accD, s56, true)); return; }
    if (kkk == 5) { doAdd56(accD, s56, true); return; }
    if (kkk == 7) {
        const int64_t ad = (accD < 0) ? -accD : accD;
        const int64_t as = (s56 < 0) ? -s56 : s56;
        doAdd56(ad, as, true);
        return;
    }
    const uint32_t r24 = ((kkk == 2) ? (d1 | s24) : ((kkk == 3) ? (d1 ^ s24) : (d1 & s24))) & kMask24;
    setDest(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(r24) << 24));
    if (updateCcr) {
        sr &= ~(SR_N | SR_Z | SR_V);
        if (r24 == 0) sr |= SR_Z;
        if (r24 & 0x800000u) sr |= SR_N;
    }
}

// -----------------------------------------------------------------------------
// Parallel Move + ALU
// -----------------------------------------------------------------------------
VA_COLD_ABI void Dsp56303::execParallel(uint32_t op, uint8_t moveType) {
    const uint8_t aluByte = static_cast<uint8_t>(op & 0xFFu);

    if (moveType == 2 && (((op >> 8) & 0xFFE0u) == 0x2020u)) {
        const bool updateCcr = ((op >> 12) & 1u) != 0;
        const uint8_t cc = static_cast<uint8_t>((op >> 8) & 0x0Fu);
        if (evalCond(cc)) {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execParallelAlu(aluByte, aOut, bOut, wA, wB, updateCcr);
            if (wA) a = aOut;
            if (wB) b = bOut;
        }
        return;
    }

    int64_t aOut = a, bOut = b;
    bool wA = false, wB = false;
    execParallelAlu(aluByte, aOut, bOut, wA, wB, true);

    bool moveWroteA = false;
    bool moveWroteB = false;
    auto markDst = [&](uint8_t reg) {
        if (isAccReg(reg, 0)) moveWroteA = true;
        if (isAccReg(reg, 1)) moveWroteB = true;
    };

    if (moveType == 0) {
        const uint8_t memspace = static_cast<uint8_t>((op >> 15) & 1u);
        const uint8_t regAcc = static_cast<uint8_t>(REG_A + ((op >> 16) & 1u));
        const uint8_t eaMode = static_cast<uint8_t>((op >> 8) & 0x3Fu);
        bool isImm = false, usedExt = false;
        uint32_t extW = 0;
        const uint32_t addr = calcEa(eaMode, isImm, extW, usedExt);
        const uint32_t accVal = readReg(regAcc);
        const uint32_t src2Val = readReg(memspace ? REG_Y0 : REG_X0);
        if (memspace) writeY(addr, accVal);
        if (!memspace) writeX(addr, accVal);
        writeReg(regAcc, src2Val);
        markDst(regAcc);
    }

    if (moveType == 1) {
        const uint8_t memspace = static_cast<uint8_t>((op >> 14) & 1u);
        const bool isRead = ((op >> 15) & 1u) != 0;
        const uint8_t eaMode = static_cast<uint8_t>((op >> 8) & 0x3Fu);
        bool isImm = false, usedExt = false;
        uint32_t extW = 0;
        const uint32_t addr = calcEa(eaMode, isImm, extW, usedExt);
        if (memspace == 1) {
            static constexpr uint8_t kD2[4] = { REG_Y0, REG_Y1, REG_A, REG_B };
            const uint8_t d2 = kD2[(op >> 16) & 3u];
            const uint8_t s1 = static_cast<uint8_t>(REG_A + ((op >> 19) & 1u));
            const uint8_t d1 = static_cast<uint8_t>(REG_X0 + ((op >> 18) & 1u));
            const uint32_t vS1 = readReg(s1);
            if (isRead) {
                const uint32_t vMem = isImm ? addr : readY(addr);
                writeReg(d1, vS1); markDst(d1);
                writeReg(d2, vMem); markDst(d2);
            }
            if (!isRead) {
                const uint32_t vD2 = readReg(d2);
                writeReg(d1, vS1); markDst(d1);
                writeY(addr, vD2);
            }
        }
        if (memspace == 0) {
            static constexpr uint8_t kD1[4] = { REG_X0, REG_X1, REG_A, REG_B };
            const uint8_t d1 = kD1[(op >> 18) & 3u];
            const uint8_t s2 = static_cast<uint8_t>(REG_A + ((op >> 17) & 1u));
            const uint8_t d2 = static_cast<uint8_t>(REG_Y0 + ((op >> 16) & 1u));
            const uint32_t vS2 = readReg(s2);
            if (isRead) {
                const uint32_t vMem = isImm ? addr : readX(addr);
                writeReg(d1, vMem); markDst(d1);
                writeReg(d2, vS2); markDst(d2);
            }
            if (!isRead) {
                const uint32_t vD1 = readReg(d1);
                writeX(addr, vD1);
                writeReg(d2, vS2); markDst(d2);
            }
        }
    }

    if (moveType == 2 || moveType == 3) {
        const uint32_t upper = (op >> 8) & 0xFFFFu;
        if ((upper & 0xFFE0u) == 0x2040u) {
            bool isImm = false, usedExt = false;
            uint32_t extW = 0;
            (void)calcEa(static_cast<uint8_t>((op >> 8) & 0x1Fu), isImm, extW, usedExt, false);
        }
        if (upper != 0x2000u && (upper & 0xFFE0u) != 0x2040u && (upper & 0xFC00u) == 0x2000u) {
            const uint8_t src = static_cast<uint8_t>((op >> 13) & 0x1Fu);
            const uint8_t dst = static_cast<uint8_t>((op >> 8) & 0x1Fu);
            writeReg(dst, readReg(src));
            markDst(dst);
        }
        if ((upper & 0xFC00u) != 0x2000u) {
            const uint8_t dst = static_cast<uint8_t>((op >> 16) & 0x1Fu);
            const uint32_t imm8 = (op >> 8) & 0xFFu;
            const bool isFracDst = (dst >= REG_X0 && dst <= REG_Y1) || dst == REG_A || dst == REG_B;
            writeReg(dst, isFracDst ? (imm8 << 16) : imm8);
            markDst(dst);
        }
    }

    if (moveType == 4 || moveType == 5) {
        const uint8_t value = static_cast<uint8_t>(((op >> 16) & 7u) | ((op >> 17) & 0x18u));
        const uint8_t eaMode = static_cast<uint8_t>((op >> 8) & 0x3Fu);
        const bool isEa = ((op >> 14) & 1u) != 0;
        const bool isRead = ((op >> 15) & 1u) != 0;
        bool isImm = false, usedExt = false;
        uint32_t extW = 0;
        const uint32_t addr = isEa ? calcEa(eaMode, isImm, extW, usedExt) : uint32_t(eaMode);
        if ((value >> 2) == 0) {
            const uint8_t lreg = static_cast<uint8_t>(((op >> 16) & 3u) | ((op >> 17) & 4u));
            if (isRead) {
                const uint32_t vx = readX(addr);
                const uint32_t vy = readY(addr);
                switch (lreg) {
                    case 0: a = signExt56((a & 0x00FF000000000000LL) | (int64_t(vx) << 24) | int64_t(vy)); moveWroteA = true; break;
                    case 1: b = signExt56((b & 0x00FF000000000000LL) | (int64_t(vx) << 24) | int64_t(vy)); moveWroteB = true; break;
                    case 2: x1 = vx; x0 = vy; break;
                    case 3: y1 = vx; y0 = vy; break;
                    case 4: a = signExt56(signExt24To56(vx) | int64_t(vy)); moveWroteA = true; break;
                    case 5: b = signExt56(signExt24To56(vx) | int64_t(vy)); moveWroteB = true; break;
                    case 6: writeReg(REG_A, vx); writeReg(REG_B, vy); moveWroteA = moveWroteB = true; break;
                    case 7: writeReg(REG_B, vx); writeReg(REG_A, vy); moveWroteA = moveWroteB = true; break;
                }
            }
            if (!isRead) {
                uint32_t vx = 0, vy = 0;
                switch (lreg) {
                    case 0: vx = readReg(REG_A1); vy = readReg(REG_A0); break;
                    case 1: vx = readReg(REG_B1); vy = readReg(REG_B0); break;
                    case 2: vx = x1; vy = x0; break;
                    case 3: vx = y1; vy = y0; break;
                    case 4: fastReadAcc48Limited(a, vx, vy); break;
                    case 5: fastReadAcc48Limited(b, vx, vy); break;
                    case 6: vx = readReg(REG_A); vy = readReg(REG_B); break;
                    case 7: vx = readReg(REG_B); vy = readReg(REG_A); break;
                }
                writeX(addr, vx);
                writeY(addr, vy);
            }
        }
        if ((value >> 2) != 0) {
            const bool isY = ((op >> 19) & 1u) != 0;
            if (isRead) {
                writeReg(value, isImm ? addr : (isY ? readY(addr) : readX(addr)));
                markDst(value);
            }
            if (!isRead) {
                const uint32_t v = readReg(value);
                if (isY) writeY(addr, v);
                if (!isY) writeX(addr, v);
            }
        }
    }

    if (moveType == 8) {
        static constexpr uint8_t kXRegs[4] = { REG_X0, REG_X1, REG_A, REG_B };
        static constexpr uint8_t kYRegs[4] = { REG_Y0, REG_Y1, REG_A, REG_B };
        const uint8_t r1 = kXRegs[(op >> 18) & 3u];
        const uint8_t r2 = kYRegs[(op >> 16) & 3u];
        uint8_t ea1 = static_cast<uint8_t>((op >> 8) & 0x1Fu);
        if ((ea1 >> 3) == 0) ea1 |= (1u << 5);
        uint8_t ea2 = static_cast<uint8_t>(((op >> 13) & 3u) | (((op >> 20) & 3u) << 3));
        if ((ea1 & 4u) == 0) ea2 |= 4u;
        if ((ea2 >> 3) == 0) ea2 |= (1u << 5);
        bool i1 = false, u1 = false, i2 = false, u2 = false;
        uint32_t e1 = 0, e2 = 0;
        const uint32_t addr1 = calcEa(ea1, i1, e1, u1, false);
        const uint32_t addr2 = calcEa(ea2, i2, e2, u2, false);
        const bool rx = ((op >> 15) & 1u) != 0;
        const bool ry = ((op >> 22) & 1u) != 0;
        const uint32_t v1 = rx ? readX(addr1) : readReg(r1);
        const uint32_t v2 = ry ? readY(addr2) : readReg(r2);
        if (rx) { writeReg(r1, v1); markDst(r1); }
        if (!rx) writeX(addr1, v1);
        if (ry) { writeReg(r2, v2); markDst(r2); }
        if (!ry) writeY(addr2, v2);
    }

    if (wA && !moveWroteA) a = aOut;
    if (wB && !moveWroteB) b = bOut;
}

// -----------------------------------------------------------------------------
// Non-Parallel Instructions (Complete DSP56303 ISA including all 7 Virus A opcodes)
// -----------------------------------------------------------------------------
VA_COLD_ABI void Dsp56303::execNonParallel(uint32_t op) {
    if (op == 0x000000u) return; // NOP
    if (op == 0x000084u) { resetPeripherals(); return; } // RESET
    if (op == 0x000086u || op == 0x000087u) { halted = true; return; } // WAIT / STOP
    if (op == 0x00000Cu) { uint32_t retPc = 0, d = 0; popStack(retPc, d); pc = retPc; return; } // RTS
    if (op == 0x000004u) { uint32_t retPc = 0, retSr = 0; popStack(retPc, retSr); pc = retPc; sr = retSr & 0xFBEFFFu; return; } // RTI
    if (op == 0x00008Cu) {
        uint32_t d = 0, savedSr = 0;
        popStack(d, savedSr);
        popStack(la, lc);
        sr = (sr & ~(SR_LF | SR_FV)) | (savedSr & (SR_LF | SR_FV));
        return;
    }
    if (op == 0x000008u || op == 0x000009u) {
        const int dIdx = op & 1;
        const int64_t cur = readAcc56(dIdx);
        const int64_t full = cur + 1LL;
        const int64_t v = signExt56(full);
        writeAcc56(dIdx, v);
        updateCcrFromAcc(v, true, cur == -1LL, true, full != v);
        return;
    }
    if (op == 0x00000Au || op == 0x00000Bu) {
        const int dIdx = op & 1;
        const int64_t cur = readAcc56(dIdx);
        const int64_t full = cur - 1LL;
        const int64_t v = signExt56(full);
        writeAcc56(dIdx, v);
        updateCcrFromAcc(v, true, cur == 0LL, true, full != v);
        return;
    }
    if (op == 0x000203u) { // DO FOREVER, expr
        const uint32_t endAddr = readP(pc);
        pc = (pc + 1) & kMask24;
        pushStack(la, lc);
        pushStack(pc, sr);
        la = endAddr & kMask24;
        sr |= (SR_LF | SR_FV);
        return;
    }
    if (op == 0x000202u) { // DOR FOREVER, label
        const uint32_t base = pc - 1;
        const int32_t rel = signExt24(readP(pc));
        pc = (pc + 1) & kMask24;
        pushStack(la, lc);
        pushStack(pc, sr);
        la = static_cast<uint32_t>(base + rel) & kMask24;
        sr |= (SR_LF | SR_FV);
        return;
    }
    if ((op & 0xFFFFF0u) == 0x000210u) { // BRKcc
        if (evalCond(static_cast<uint8_t>(op & 0xFu))) {
            pc = (la + 1) & kMask24;
            uint32_t d = 0, savedSr = 0;
            popStack(d, savedSr);
            popStack(la, lc);
            sr = (sr & ~(SR_LF | SR_FV)) | (savedSr & (SR_LF | SR_FV));
        }
        return;
    }
    if ((op & 0xFF00FCu) == 0x0000B8u) { // ANDI
        const uint32_t imm = (op >> 8) & 0xFFu;
        const uint8_t ee = static_cast<uint8_t>(op & 3u);
        if (ee == 0) sr = (sr & ~0xFF00u) | ((sr & (imm << 8)) & 0xFF00u);
        if (ee == 1) sr = (sr & ~0x00FFu) | (sr & imm);
        if (ee == 2) omr = (omr & ~0x00FFu) | (omr & imm);
        if (ee == 3) omr = (omr & ~0xFF00u) | ((omr & (imm << 8)) & 0xFF00u);
        syncDataRomOverlay();
        return;
    }
    if ((op & 0xFF00FCu) == 0x0000F8u) { // ORI
        const uint32_t imm = (op >> 8) & 0xFFu;
        const uint8_t ee = static_cast<uint8_t>(op & 3u);
        if (ee == 0) sr |= (imm << 8);
        if (ee == 1) sr |= imm;
        if (ee == 2) omr |= imm;
        if (ee == 3) omr |= (imm << 8);
        sr &= 0xFBEFFFu;
        omr &= 0xFFFFDFu;
        syncDataRomOverlay();
        return;
    }

    auto doImmAlu = [&](uint8_t opCode3, int dIdx, uint32_t val24) {
        const int64_t accD = readAcc56(dIdx);
        const int64_t s56 = signExt24To56(val24);
        const uint32_t d1 = static_cast<uint32_t>((accD >> 24) & kMask24);
        if (opCode3 == 0) {
            const int64_t res = signExt56(accD + s56);
            const bool ovf = (((~(accD ^ s56)) & (accD ^ res)) < 0);
            const uint64_t uD = static_cast<uint64_t>(accD) & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t uS = static_cast<uint64_t>(s56) & 0x00FFFFFFFFFFFFFFULL;
            writeAcc56(dIdx, res);
            updateCcrFromAcc(res, true, ((uD + uS) >> 56) != 0, true, ovf);
            return;
        }
        if (opCode3 == 4 || opCode3 == 5) {
            const int64_t res = signExt56(accD - s56);
            const bool ovf = (((accD ^ s56) & (accD ^ res)) < 0);
            const uint64_t uD = static_cast<uint64_t>(accD) & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t uS = static_cast<uint64_t>(s56) & 0x00FFFFFFFFFFFFFFULL;
            if (opCode3 == 4) writeAcc56(dIdx, res);
            updateCcrFromAcc(res, true, uD < uS, true, ovf);
            return;
        }
        const uint32_t r24 = ((opCode3 == 2) ? (d1 | val24) : ((opCode3 == 3) ? (d1 ^ val24) : (d1 & val24))) & kMask24;
        writeAcc56(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(r24) << 24));
        sr &= ~(SR_N | SR_Z | SR_V);
        if (r24 == 0) sr |= SR_Z;
        if (r24 & 0x800000u) sr |= SR_N;
    };

    auto startDoLoop = [&](uint32_t cnt, uint32_t endAddr) {
        if (cnt == 0) {
            pc = (endAddr + 1) & kMask24;
            return;
        }
        pushStack(la, lc);
        pushStack(pc, sr);
        la = endAddr & kMask24;
        lc = cnt;
        sr = (sr & ~SR_FV) | SR_LF;
    };

    auto execShift56 = [&](int sIdx, int dIdx, uint32_t sh, bool isRight) {
        const int64_t val = readAcc56(sIdx);
        int64_t res = val;
        bool carry = false;
        bool ovf = false;
        if (sh > 0 && !isRight) {
            if (sh >= 56) {
                carry = (sh == 56) ? ((val & 1LL) != 0) : false;
                ovf = (val != 0);
                res = 0;
            }
            if (sh < 56) {
                carry = ((val >> (56 - sh)) & 1LL) != 0;
                const int64_t signBits = val >> (55 - sh);
                ovf = (signBits != 0 && signBits != -1);
                res = signExt56(shl64(val, sh));
            }
        }
        if (sh > 0 && isRight) {
            if (sh >= 56) {
                carry = (val < 0);
                res = (val < 0) ? -1LL : 0LL;
            }
            if (sh < 56) {
                carry = ((val >> (sh - 1)) & 1LL) != 0;
                res = val >> sh;
            }
        }
        writeAcc56(dIdx, res);
        updateCcrFromAcc(res, true, carry, true, ovf);
    };

    auto execExtract = [&](uint32_t ctrl, int s2Idx, int dIdx, bool isUnsigned) {
        const uint32_t width = (ctrl >> 12) & 0x3Fu;
        const uint32_t offset = ctrl & 0x3Fu;
        const int64_t sVal = readAcc56(s2Idx);
        const uint64_t uVal = static_cast<uint64_t>(sVal) & 0x00FFFFFFFFFFFFFFULL;
        uint64_t resU = 0;
        if (width > 0 && offset < 56) {
            const uint64_t mask = (width >= 56) ? 0x00FFFFFFFFFFFFFFULL : ((1ULL << width) - 1ULL);
            const uint64_t shifted = isUnsigned ? (uVal >> offset) : static_cast<uint64_t>(sVal >> offset);
            resU = shifted & mask;
            if (!isUnsigned && width < 56 && ((resU >> (width - 1)) & 1ULL))
                resU |= (~mask) & 0x00FFFFFFFFFFFFFFULL;
        }
        const int64_t res56 = signExt56(static_cast<int64_t>(resU));
        writeAcc56(dIdx, res56);
        updateCcrFromAcc(res56, true, false, true, false);
    };

    const uint8_t pfx = static_cast<uint8_t>((op >> 16) & 0xFu);

    switch (pfx) {
        case 0x1: {
            if ((op & 0xFFC0F0u) == 0x014080u) {
                doImmAlu(static_cast<uint8_t>(op & 7u), (op >> 3) & 1, (op >> 8) & 0x3Fu);
                return;
            }
            if ((op & 0xFFFFF0u) == 0x0140C0u) {
                const uint32_t imm24 = readP(pc);
                pc = (pc + 1) & kMask24;
                doImmAlu(static_cast<uint8_t>(op & 7u), (op >> 3) & 1, imm24);
                return;
            }
            if ((op & 0xFFFFC0u) == 0x0141C0u) { // MPYI/MPYRI/MACI/MACRI
                const uint32_t imm24 = readP(pc);
                pc = (pc + 1) & kMask24;
                const uint8_t qq = static_cast<uint8_t>((op >> 4) & 3u);
                const int dIdx = (op >> 3) & 1;
                const bool negate = ((op >> 2) & 1u) != 0;
                const uint8_t kind = static_cast<uint8_t>(op & 3u);
                int64_t prod = shl64(int64_t(signExt24(imm24)) * int64_t(signExt24(readReg(kJjRegs[qq]))), 1u);
                if (negate) prod = -prod;
                int64_t res = (kind >= 2) ? (readAcc56(dIdx) + prod) : prod;
                if (kind == 1 || kind == 3) res = roundAcc56(res, sr);
                const int64_t res56 = signExt56(res);
                writeAcc56(dIdx, res56);
                updateCcrFromAcc(res56, false, false, true, res != res56);
                return;
            }
            if ((op & 0xFFE0C0u) == 0x0100C0u) { // MulShift
                const uint8_t shift = static_cast<uint8_t>((op >> 8) & 0x1Fu);
                const uint8_t qq = static_cast<uint8_t>((op >> 4) & 3u);
                const int dIdx = (op >> 3) & 1;
                const bool negate = ((op >> 2) & 1u) != 0;
                const uint8_t kind = static_cast<uint8_t>(op & 3u);
                const int64_t sVal = signExt24(readReg(kMulShiftRegs[qq]));
                int64_t prod = (shift <= 24) ? shl64(sVal, 24u - shift) : (sVal >> (shift - 24));
                if (negate) prod = -prod;
                int64_t res = (kind >= 2) ? (readAcc56(dIdx) + prod) : prod;
                if (kind == 1 || kind == 3) res = roundAcc56(res, sr);
                const int64_t res56 = signExt56(res);
                writeAcc56(dIdx, res56);
                updateCcrFromAcc(res56, false, false, true, res != res56);
                return;
            }
            if ((op & 0xFFFE80u) == 0x012480u) { // DMAC
                const uint8_t ss = static_cast<uint8_t>((((op >> 8) & 1u) << 1) | ((op >> 6) & 1u));
                const int dIdx = (op >> 5) & 1;
                const bool neg = ((op >> 4) & 1u) != 0;
                const uint8_t qq = static_cast<uint8_t>(op & 0xFu);
                const uint32_t r1 = readReg(kQqqqMpy[qq][0]);
                const uint32_t r2 = readReg(kQqqqMpy[qq][1]);
                const int64_t v1 = (ss == 3) ? int64_t(r1) : int64_t(signExt24(r1));
                const int64_t v2 = (ss == 0) ? int64_t(signExt24(r2)) : int64_t(r2);
                int64_t prod = shl64(v1 * v2, 1u);
                if (neg) prod = -prod;
                const int64_t res = (readAcc56(dIdx) >> 24) + prod;
                const int64_t res56 = signExt56(res);
                writeAcc56(dIdx, res56);
                updateCcrFromAcc(res56, false, false, true, res != res56);
                return;
            }
            if ((op & 0xFFFE80u) == 0x012680u) { // MAC(su,uu) / MPY(su,uu)
                const bool isMpy = ((op >> 8) & 1u) != 0;
                const bool isUu = ((op >> 6) & 1u) != 0;
                const int dIdx = (op >> 5) & 1;
                const bool neg = ((op >> 4) & 1u) != 0;
                const uint8_t qq = static_cast<uint8_t>(op & 0xFu);
                const uint32_t r1 = readReg(kQqqqMpy[qq][0]);
                const uint32_t r2 = readReg(kQqqqMpy[qq][1]);
                const int64_t v1 = isUu ? int64_t(r1) : int64_t(signExt24(r1));
                int64_t prod = shl64(v1 * int64_t(r2), 1u);
                if (neg) prod = -prod;
                const int64_t res = isMpy ? prod : (readAcc56(dIdx) + prod);
                const int64_t res56 = signExt56(res);
                writeAcc56(dIdx, res56);
                updateCcrFromAcc(res56, false, false, true, res != res56);
                return;
            }
            if ((op & 0xFFFFC7u) == 0x018040u) { // DIV
                const uint8_t jj = static_cast<uint8_t>((op >> 4) & 3u);
                const int dIdx = (op >> 3) & 1;
                const uint32_t s24 = readReg(kJjRegs[jj]);
                const int64_t accD = readAcc56(dIdx);
                const bool prevSame = (((accD >> 55) & 1LL) == ((s24 >> 23) & 1u));
                const int64_t shifted = signExt56(shl64(accD, 1u) | ((sr & SR_C) ? 1LL : 0LL));
                const int64_t s56 = signExt24To56(s24);
                const bool ovf = (((accD >> 55) ^ (accD >> 54)) & 1LL) != 0;
                const int64_t res = prevSame ? signExt56(shifted - s56) : signExt56(shifted + s56);
                writeAcc56(dIdx, res);
                sr = ovf ? (sr | SR_V | SR_L) : (sr & ~SR_V);
                sr = (res >= 0) ? (sr | SR_C) : (sr & ~SR_C);
                return;
            }
            if ((op & 0xFFC080u) == 0x010000u) { // BCLR / BSET qq
                const uint32_t qq = 0xFFFF80u + ((op >> 8) & 0x3Fu);
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                uint32_t v = isY ? readY(qq) : readX(qq);
                sr = (v & (1u << bit)) ? (sr | SR_C) : (sr & ~SR_C);
                v = isSet ? (v | (1u << bit)) : (v & ~(1u << bit));
                if (isY) writeY(qq, v);
                if (!isY) writeX(qq, v);
                return;
            }
            if ((op & 0xFFC080u) == 0x014000u) { // BCHG / BTST qq
                const uint32_t qq = 0xFFFF80u + ((op >> 8) & 0x3Fu);
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isTst = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                uint32_t v = isY ? readY(qq) : readX(qq);
                sr = (v & (1u << bit)) ? (sr | SR_C) : (sr & ~SR_C);
                if (!isTst) {
                    v ^= (1u << bit);
                    if (isY) writeY(qq, v);
                    if (!isY) writeX(qq, v);
                }
                return;
            }
            if ((op & 0xFF8080u) == 0x018080u) { // JCLR/JSET/JSCLR/JSSET qq
                const uint32_t target = readP(pc);
                pc = (pc + 1) & kMask24;
                const bool isSub = ((op >> 14) & 1u) != 0;
                const uint32_t qq = 0xFFFF80u + ((op >> 8) & 0x3Fu);
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                const uint32_t v = isY ? readY(qq) : readX(qq);
                if (((v & (1u << bit)) != 0) == isSet) {
                    if (isSub) pushStack(pc, sr);
                    pc = target & kMask24;
                }
                return;
            }
            break;
        }

        case 0x2:
        case 0x3: {
            if ((op & 0xFE0080u) == 0x020080u) { // MOVE [X/Y]:(Rn+xxx) <-> D
                const uint8_t aHi = static_cast<uint8_t>((op >> 11) & 0x3Fu);
                const uint8_t aLo = static_cast<uint8_t>((op >> 6) & 1u);
                int32_t off7 = static_cast<int32_t>((aHi << 1) | aLo);
                if (off7 & 0x40) off7 -= 128;
                const uint8_t rn = static_cast<uint8_t>((op >> 8) & 7u);
                const bool isY = ((op >> 5) & 1u) != 0;
                const bool isRead = ((op >> 4) & 1u) != 0;
                const uint8_t dReg = static_cast<uint8_t>(op & 0xFu);
                const uint32_t saved = r[rn];
                updateAddrReg(rn, off7);
                const uint32_t addr = r[rn];
                r[rn] = saved;
                if (isRead) { writeReg(dReg, isY ? readY(addr) : readX(addr)); return; }
                const uint32_t v = readReg(dReg);
                if (isY) writeY(addr, v);
                if (!isY) writeX(addr, v);
                return;
            }
            // Tcc
            const uint8_t cc = static_cast<uint8_t>((op >> 12) & 0xFu);
            if (evalCond(cc)) {
                const bool bit16 = ((op >> 16) & 1u) != 0;
                const bool bit11 = ((op >> 11) & 1u) != 0;
                if (!bit11) {
                    const uint8_t idx = static_cast<uint8_t>((op >> 3) & 0xFu);
                    const uint8_t s1 = kTccPairs[idx][0];
                    const uint8_t d1 = kTccPairs[idx][1];
                    if (s1 && d1) {
                        if (s1 == REG_A && d1 == REG_B) b = a;
                        if (s1 == REG_B && d1 == REG_A) a = b;
                        if (!(s1 == REG_A && d1 == REG_B) && !(s1 == REG_B && d1 == REG_A))
                            writeReg(d1, readReg(s1));
                    }
                }
                if (bit16 || bit11)
                    r[op & 7u] = r[(op >> 8) & 7u];
            }
            return;
        }

        case 0x4: {
            if ((op & 0xFFC000u) == 0x040000u) { // LUA (Rn+aa), D
                const uint8_t aHi = static_cast<uint8_t>((op >> 11) & 7u);
                const uint8_t aLo = static_cast<uint8_t>((op >> 4) & 0xFu);
                int32_t off7 = static_cast<int32_t>((aHi << 4) | aLo);
                if (off7 & 0x40) off7 -= 128;
                const uint8_t rn = static_cast<uint8_t>((op >> 8) & 7u);
                const uint8_t dReg = static_cast<uint8_t>(op & 7u);
                const bool dstIsN = ((op >> 3) & 1u) != 0;
                const uint32_t saved = r[rn];
                updateAddrReg(rn, off7);
                const uint32_t res = r[rn];
                r[rn] = saved;
                if (dstIsN) n[dReg] = res;
                if (!dstIsN) r[dReg] = res;
                return;
            }
            if ((op & 0xFFE0E0u) == 0x044000u) { // LUA ea, D
                const uint8_t eaMode = static_cast<uint8_t>((op >> 8) & 0x1Fu);
                const uint8_t rn = eaMode & 7u;
                const uint8_t mm = (eaMode >> 3) & 3u;
                const uint8_t dst = static_cast<uint8_t>(op & 0x1Fu);
                const uint32_t saved = r[rn];
                const int32_t delta = (mm == 0) ? -signExt24(n[rn])
                                    : (mm == 1) ? signExt24(n[rn])
                                    : (mm == 2) ? -1 : +1;
                updateAddrReg(rn, delta);
                const uint32_t res = r[rn];
                r[rn] = saved;
                writeReg(dst, res);
                return;
            }
            if ((op & 0xFFFFE0u) == 0x044040u) { // LRA xxxx, D
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                writeReg(static_cast<uint8_t>(op & 0x1Fu),
                         static_cast<uint32_t>(base + rel) & kMask24);
                return;
            }
            if ((op & 0xFFF8E0u) == 0x04C040u) { // LRA Rn, D
                const uint32_t base = pc - 1;
                const uint8_t rn = static_cast<uint8_t>((op >> 8) & 7u);
                const int32_t rel = signExt24(r[rn]);
                writeReg(static_cast<uint8_t>(op & 0x1Fu),
                         static_cast<uint32_t>(base + rel) & kMask24);
                return;
            }
            if ((op & 0xFFC000u) == 0x048000u) { // BRCLR/BRSET/BSCLR/BSSET qq
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                const bool isSub = ((op >> 7) & 1u) != 0;
                const uint32_t qq = 0xFFFF80u + ((op >> 8) & 0x3Fu);
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                const uint32_t v = isY ? readY(qq) : readX(qq);
                if (((v & (1u << bit)) != 0) == isSet) {
                    if (isSub) pushStack(pc, sr);
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                }
                return;
            }
            if ((op & 0xFF40E0u) == 0x0440A0u) { // MOVEC R1, R2
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t e = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const uint8_t d = static_cast<uint8_t>(op & 0x3Fu);
                if (w) { writeReg(d, readReg(e)); return; }
                writeReg(e, readReg(d));
                return;
            }
            if ((op & 0xFF40A0u) == 0x044080u) { // MOVEP X:qq <-> R
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t regIdx = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const uint32_t qq = 0xFFFF80u + (((op >> 1) & 0x20u) | (op & 0x1Fu));
                if (w) { writeX(qq, readReg(regIdx)); return; }
                writeReg(regIdx, readX(qq));
                return;
            }
            if ((op & 0xFF40A0u) == 0x044020u) { // MOVEP Y:qq <-> R
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t regIdx = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const uint32_t qq = 0xFFFF80u + (((op >> 1) & 0x20u) | (op & 0x1Fu));
                if (w) { writeY(qq, readReg(regIdx)); return; }
                writeReg(regIdx, readY(qq));
                return;
            }
            break;
        }

        case 0x5: {
            if ((op & 0xFF00E0u) == 0x0500A0u) { // MOVEC #xx, D1
                writeReg(static_cast<uint8_t>(op & 0x3Fu), (op >> 8) & 0xFFu);
                return;
            }
            if ((op & 0xFF0C20u) == 0x050400u) { // Bcc xxx (9-bit)
                const uint32_t a9 = (((op >> 6) & 0xFu) << 5) | (op & 0x1Fu);
                const int32_t rel = (a9 & 0x100u) ? static_cast<int32_t>(a9 | 0xFFFFFE00u) : static_cast<int32_t>(a9);
                if (evalCond(static_cast<uint8_t>((op >> 12) & 0xFu)))
                    pc = static_cast<uint32_t>((pc - 1) + rel) & kMask24;
                return;
            }
            if ((op & 0xFF0C20u) == 0x050000u) { // BScc xxx (9-bit)
                const uint32_t a9 = (((op >> 6) & 0xFu) << 5) | (op & 0x1Fu);
                const int32_t rel = (a9 & 0x100u) ? static_cast<int32_t>(a9 | 0xFFFFFE00u) : static_cast<int32_t>(a9);
                if (evalCond(static_cast<uint8_t>((op >> 12) & 0xFu))) {
                    pushStack(pc, sr);
                    pc = static_cast<uint32_t>((pc - 1) + rel) & kMask24;
                }
                return;
            }
            if ((op & 0xFFFC20u) == 0x050C00u) { // BRA xxx
                const uint32_t a9 = (((op >> 6) & 0xFu) << 5) | (op & 0x1Fu);
                const int32_t rel = (a9 & 0x100u) ? static_cast<int32_t>(a9 | 0xFFFFFE00u) : static_cast<int32_t>(a9);
                pc = static_cast<uint32_t>((pc - 1) + rel) & kMask24;
                return;
            }
            if ((op & 0xFFFC20u) == 0x050800u) { // BSR xxx
                const uint32_t a9 = (((op >> 6) & 0xFu) << 5) | (op & 0x1Fu);
                const int32_t rel = (a9 & 0x100u) ? static_cast<int32_t>(a9 | 0xFFFFFE00u) : static_cast<int32_t>(a9);
                pushStack(pc, sr);
                pc = static_cast<uint32_t>((pc - 1) + rel) & kMask24;
                return;
            }
            if ((op & 0xFF40A0u) == 0x054020u) { // MOVEC [X/Y]:ea <-> R
                const bool isRead = ((op >> 15) & 1u) != 0;
                const uint8_t ea = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const bool isY = ((op >> 6) & 1u) != 0;
                const uint8_t reg = static_cast<uint8_t>(op & 0x3Fu);
                bool isImm = false, usedExt = false;
                uint32_t extW = 0;
                const uint32_t addr = calcEa(ea, isImm, extW, usedExt);
                if (isRead) { writeReg(reg, isImm ? addr : (isY ? readY(addr) : readX(addr))); return; }
                const uint32_t v = readReg(reg);
                if (isY) writeY(addr, v);
                if (!isY) writeX(addr, v);
                return;
            }
            if ((op & 0xFF40A0u) == 0x050020u) { // MOVEC [X/Y]:aa <-> R
                const bool isRead = ((op >> 15) & 1u) != 0;
                const uint32_t aa = (op >> 8) & 0x3Fu;
                const bool isY = ((op >> 6) & 1u) != 0;
                const uint8_t reg = static_cast<uint8_t>(op & 0x3Fu);
                if (isRead) { writeReg(reg, isY ? readY(aa) : readX(aa)); return; }
                const uint32_t v = readReg(reg);
                if (isY) writeY(aa, v);
                if (!isY) writeX(aa, v);
                return;
            }
            break;
        }

        case 0x6: {
            // DO #xxx, expr (0x06xx8x) & DOR #xxx, expr (0x06xx9x)
            if ((op & 0xFF00E0u) == 0x060080u) {
                const bool isRel = ((op >> 4) & 1u) != 0;
                const uint32_t base = pc - 1;
                const uint32_t cnt = ((op & 0xFu) << 8) | ((op >> 8) & 0xFFu);
                const uint32_t word = readP(pc);
                pc = (pc + 1) & kMask24;
                const uint32_t endAddr = isRel ? (static_cast<uint32_t>(base + signExt24(word)) & kMask24)
                                               : (word & kMask24);
                startDoLoop(cnt, endAddr);
                return;
            }
            // DO S, expr (0x06C000) & DOR S, expr (0x06C010)
            if ((op & 0xFFC0EFu) == 0x06C000u) {
                const bool isRel = ((op >> 4) & 1u) != 0;
                const uint32_t base = pc - 1;
                const uint32_t cnt = readReg(static_cast<uint8_t>((op >> 8) & 0x3Fu)) & kMask24;
                const uint32_t word = readP(pc);
                pc = (pc + 1) & kMask24;
                const uint32_t endAddr = isRel ? (static_cast<uint32_t>(base + signExt24(word)) & kMask24)
                                               : (word & kMask24);
                startDoLoop(cnt, endAddr);
                return;
            }
            // DO/DOR [X/Y]:ea/aa, expr (0x060000 / 0x064000 / 0x060010 / 0x064010)
            if ((op & 0xFF80AFu) == 0x060000u) {
                const bool isRel = ((op >> 4) & 1u) != 0;
                const bool isEa = ((op >> 14) & 1u) != 0;
                const bool isY = ((op >> 6) & 1u) != 0;
                const uint32_t base = pc - 1;
                uint32_t addr = (op >> 8) & 0x3Fu;
                if (isEa) {
                    bool isImm = false, usedExt = false;
                    uint32_t extW = 0;
                    addr = calcEa(static_cast<uint8_t>(addr), isImm, extW, usedExt);
                }
                const uint32_t cnt = (isY ? readY(addr) : readX(addr)) & kMask24;
                const uint32_t word = readP(pc);
                pc = (pc + 1) & kMask24;
                const uint32_t endAddr = isRel ? (static_cast<uint32_t>(base + signExt24(word)) & kMask24)
                                               : (word & kMask24);
                startDoLoop(cnt, endAddr);
                return;
            }
            // REP #xxx (0x06xxAx)
            if ((op & 0xFF00F0u) == 0x0600A0u) {
                const uint32_t cnt = ((op & 0xFu) << 8) | ((op >> 8) & 0xFFu);
                if (cnt == 0) { pc = (pc + 1) & kMask24; return; }
                savedLc = lc;
                lc = cnt;
                inRep = true;
                return;
            }
            // REP S (0x06C020)
            if ((op & 0xFFC0FFu) == 0x06C020u) {
                const uint32_t cnt = readReg(static_cast<uint8_t>((op >> 8) & 0x3Fu)) & kMask24;
                if (cnt == 0) { pc = (pc + 1) & kMask24; return; }
                savedLc = lc;
                lc = cnt;
                inRep = true;
                return;
            }
            // REP [X/Y]:ea/aa (0x060020 / 0x064020)
            if ((op & 0xFF80BFu) == 0x060020u) {
                const bool isEa = ((op >> 14) & 1u) != 0;
                const bool isY = ((op >> 6) & 1u) != 0;
                uint32_t addr = (op >> 8) & 0x3Fu;
                if (isEa) {
                    bool isImm = false, usedExt = false;
                    uint32_t extW = 0;
                    addr = calcEa(static_cast<uint8_t>(addr), isImm, extW, usedExt);
                }
                const uint32_t cnt = (isY ? readY(addr) : readX(addr)) & kMask24;
                if (cnt == 0) { pc = (pc + 1) & kMask24; return; }
                savedLc = lc;
                lc = cnt;
                inRep = true;
                return;
            }
            break;
        }

        case 0x7: {
            if ((op & 0xFF4080u) == 0x074000u) { // MOVEP [X/Y]:ea <-> X:qq
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t ea = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const bool eaIsY = ((op >> 6) & 1u) != 0;
                const uint32_t qq = 0xFFFF80u + (op & 0x3Fu);
                bool isImm = false, usedExt = false;
                uint32_t extW = 0;
                const uint32_t addr = calcEa(ea, isImm, extW, usedExt);
                if (w) { writeX(qq, isImm ? addr : (eaIsY ? readY(addr) : readX(addr))); return; }
                const uint32_t v = readX(qq);
                if (eaIsY) writeY(addr, v);
                if (!eaIsY) writeX(addr, v);
                return;
            }
            if ((op & 0xFF40C0u) == 0x074080u) { // MOVEM P:ea <-> R
                const bool isRead = ((op >> 15) & 1u) != 0;
                const uint8_t ea = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const uint8_t reg = static_cast<uint8_t>(op & 0x3Fu);
                bool isImm = false, usedExt = false;
                uint32_t extW = 0;
                const uint32_t addr = calcEa(ea, isImm, extW, usedExt);
                if (isRead) { writeReg(reg, readP(addr)); return; }
                writeP(addr, readReg(reg));
                return;
            }
            if ((op & 0xFF40C0u) == 0x070080u) { // MOVEM P:aa <-> R
                const bool isRead = ((op >> 15) & 1u) != 0;
                const uint32_t aa = (op >> 8) & 0x3Fu;
                const uint8_t reg = static_cast<uint8_t>(op & 0x3Fu);
                if (isRead) { writeReg(reg, readP(aa)); return; }
                writeP(aa, readReg(reg));
                return;
            }
            break;
        }

        case 0x8:
        case 0x9: {
            const bool perIsY = (pfx == 0x9);
            const uint32_t pp = 0xFFFFC0u + (op & 0x3Fu);
            if ((op & 0xFE4080u) == 0x084080u) { // MOVEP [X/Y]:ea <-> [X/Y]:pp
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t ea = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const bool eaIsY = ((op >> 6) & 1u) != 0;
                bool isImm = false, usedExt = false;
                uint32_t extW = 0;
                const uint32_t addr = calcEa(ea, isImm, extW, usedExt);
                if (w) {
                    const uint32_t v = isImm ? addr : (eaIsY ? readY(addr) : readX(addr));
                    if (perIsY) writeY(pp, v);
                    if (!perIsY) writeX(pp, v);
                    return;
                }
                const uint32_t v = perIsY ? readY(pp) : readX(pp);
                if (eaIsY) writeY(addr, v);
                if (!eaIsY) writeX(addr, v);
                return;
            }
            if ((op & 0xFE40C0u) == 0x084040u) { // MOVEP [X/Y]:pp <-> P:ea
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t ea = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                bool isImm = false, usedExt = false;
                uint32_t extW = 0;
                const uint32_t addr = calcEa(ea, isImm, extW, usedExt);
                if (w) {
                    const uint32_t v = readP(addr);
                    if (perIsY) writeY(pp, v);
                    if (!perIsY) writeX(pp, v);
                    return;
                }
                writeP(addr, perIsY ? readY(pp) : readX(pp));
                return;
            }
            if ((op & 0xFE40C0u) == 0x084000u) { // MOVEP [X/Y]:pp <-> R
                const bool w = ((op >> 15) & 1u) != 0;
                const uint8_t reg = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                if (w) {
                    const uint32_t v = readReg(reg);
                    if (perIsY) writeY(pp, v);
                    if (!perIsY) writeX(pp, v);
                    return;
                }
                writeReg(reg, perIsY ? readY(pp) : readX(pp));
                return;
            }
            break;
        }

        case 0xA:
        case 0xB: {
            // MOVE [X/Y]:(Rn+xxxx) <-> R
            if ((op & 0xFEF880u) == 0x0A7080u) {
                const int32_t disp = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                const bool isY = (pfx == 0xB);
                const uint8_t rn = static_cast<uint8_t>((op >> 8) & 7u);
                const bool isRead = ((op >> 6) & 1u) != 0;
                const uint8_t reg = static_cast<uint8_t>(op & 0x3Fu);
                const uint32_t saved = r[rn];
                updateAddrReg(rn, disp);
                const uint32_t addr = r[rn];
                r[rn] = saved;
                if (isRead) { writeReg(reg, isY ? readY(addr) : readX(addr)); return; }
                const uint32_t v = readReg(reg);
                if (isY) writeY(addr, v);
                if (!isY) writeX(addr, v);
                return;
            }
            // PLOCK ea (0x0BC081) / PUNLOCK ea (0x0AC081): instruction-cache hints (consume EA ext word).
            if ((op & 0xFFC0FFu) == 0x0BC081u || (op & 0xFFC0FFu) == 0x0AC081u) {
                bool i = false, u = false; uint32_t e = 0;
                (void)calcEa(static_cast<uint8_t>((op >> 8) & 0x3Fu), i, e, u);
                return;
            }
            // JMP / JSR / Jcc / JScc ea
            if ((op & 0xFFC0FFu) == 0x0AC080u) {
                bool i = false, u = false; uint32_t e = 0;
                pc = calcEa(static_cast<uint8_t>((op >> 8) & 0x3Fu), i, e, u) & kMask24;
                return;
            }
            if ((op & 0xFFC0FFu) == 0x0BC080u) {
                bool i = false, u = false; uint32_t e = 0;
                const uint32_t tgt = calcEa(static_cast<uint8_t>((op >> 8) & 0x3Fu), i, e, u) & kMask24;
                pushStack(pc, sr);
                pc = tgt;
                return;
            }
            if ((op & 0xFFC0F0u) == 0x0AC0A0u) {
                bool i = false, u = false; uint32_t e = 0;
                const uint32_t tgt = calcEa(static_cast<uint8_t>((op >> 8) & 0x3Fu), i, e, u) & kMask24;
                if (evalCond(static_cast<uint8_t>(op & 0xFu))) pc = tgt;
                return;
            }
            if ((op & 0xFFC0F0u) == 0x0BC0A0u) {
                bool i = false, u = false; uint32_t e = 0;
                const uint32_t tgt = calcEa(static_cast<uint8_t>((op >> 8) & 0x3Fu), i, e, u) & kMask24;
                if (evalCond(static_cast<uint8_t>(op & 0xFu))) { pushStack(pc, sr); pc = tgt; }
                return;
            }
            // JCLR/JSET/JSCLR/JSSET #n, S, xxxx (reg: 0x0AC000/020, 0x0BC000/020)
            if ((op & 0xFEC0C0u) == 0x0AC000u) {
                const uint32_t target = readP(pc);
                pc = (pc + 1) & kMask24;
                const uint8_t reg = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                if (((readReg(reg) & (1u << bit)) != 0) == isSet) {
                    if (pfx == 0xB) pushStack(pc, sr);
                    pc = target & kMask24;
                }
                return;
            }
            // BCLR/BSET/BCHG/BTST reg (0x0AC040, 0x0BC040): copy prior D[n] -> C before modifying D[n].
            if ((op & 0xFEC0C0u) == 0x0AC040u) {
                const uint8_t reg = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const uint8_t kind = static_cast<uint8_t>(((op >> 5) & 1u) | (((pfx == 0xB) ? 1u : 0u) << 1));
                const uint32_t bit = op & 0x1Fu;
                const uint32_t bitMask = 1u << bit;
                const uint32_t v = readReg(reg);
                const bool oldBit = (v & bitMask) != 0u;
                sr = oldBit ? (sr | SR_C) : (sr & ~SR_C);
                if (kind == 3u)
                    return;
                const uint32_t base = (reg == REG_SR) ? sr : v;
                writeReg(reg, applyBitOp(base, bitMask, kind));
                return;
            }
            // BCLR/BSET/BCHG/BTST pp / ea / aa
            if ((op & 0xFEC080u) == 0x0A8000u || (op & 0xFEC080u) == 0x0A4000u || (op & 0xFEC080u) == 0x0A0000u) {
                const uint8_t modeBits = static_cast<uint8_t>((op >> 14) & 3u);
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool b5 = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                uint32_t addr = (op >> 8) & 0x3Fu;
                if (modeBits == 2) addr += 0xFFFFC0u;
                if (modeBits == 1) {
                    bool i = false, u = false; uint32_t e = 0;
                    addr = calcEa(static_cast<uint8_t>(addr), i, e, u);
                }
                uint32_t v = isY ? readY(addr) : readX(addr);
                sr = (v & (1u << bit)) ? (sr | SR_C) : (sr & ~SR_C);
                if (pfx == 0xA) {
                    v = b5 ? (v | (1u << bit)) : (v & ~(1u << bit));
                    if (isY) writeY(addr, v);
                    if (!isY) writeX(addr, v);
                    return;
                }
                if (!b5) {
                    v ^= (1u << bit);
                    if (isY) writeY(addr, v);
                    if (!isY) writeX(addr, v);
                }
                return;
            }
            // JCLR/JSET/JSCLR/JSSET pp / ea / aa
            if ((op & 0xFEC080u) == 0x0A8080u || (op & 0xFEC080u) == 0x0A4080u || (op & 0xFEC080u) == 0x0A0080u) {
                const uint8_t modeBits = static_cast<uint8_t>((op >> 14) & 3u);
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                uint32_t addr = (op >> 8) & 0x3Fu;
                if (modeBits == 2) addr += 0xFFFFC0u;
                if (modeBits == 1) {
                    bool i = false, u = false; uint32_t e = 0;
                    addr = calcEa(static_cast<uint8_t>(addr), i, e, u);
                }
                const uint32_t target = readP(pc);
                pc = (pc + 1) & kMask24;
                const uint32_t v = isY ? readY(addr) : readX(addr);
                if (((v & (1u << bit)) != 0) == isSet) {
                    if (pfx == 0xB) pushStack(pc, sr);
                    pc = target & kMask24;
                }
                return;
            }
            break;
        }

        case 0xC: {
            if ((op & 0xFFF000u) == 0x0C0000u) { pc = op & 0xFFFu; return; } // JMP 12-bit
            if ((op & 0xFFF000u) == 0x0C1000u) {
                // ASL / ASR #ii, S2, D
                if ((op & 0xFFFE00u) == 0x0C1C00u) {
                    const bool isRight = ((op >> 8) & 1u) == 0;
                    execShift56((op >> 7) & 1, op & 1, (op >> 1) & 0x3Fu, isRight);
                    return;
                }
                // Variable-shift ASL S1, S2, D (0x0C1E40, bit5=0) & ASR S1, S2, D (0x0C1E60, bit5=1)
                if ((op & 0xFFFFC0u) == 0x0C1E40u) {
                    const bool isRight = ((op >> 5) & 1u) != 0;
                    const int s2Idx = (op >> 4) & 1;
                    const uint8_t s1Reg = decodeSssReg(static_cast<uint8_t>((op >> 1) & 7u));
                    const int dIdx = op & 1;
                    const uint32_t sh = readReg(s1Reg) & 0x3Fu;
                    execShift56(s2Idx, dIdx, sh, isRight);
                    return;
                }
                // LSL #ii, D (0x0C1E80) / LSR #ii, D (0x0C1EC0)
                if ((op & 0xFFFF80u) == 0x0C1E80u) {
                    const bool isRight = ((op >> 6) & 1u) != 0;
                    const uint8_t sh = static_cast<uint8_t>((op >> 1) & 0x1Fu);
                    const int dIdx = op & 1;
                    const int64_t accD = readAcc56(dIdx);
                    uint32_t d1 = static_cast<uint32_t>((accD >> 24) & kMask24);
                    bool carry = false;
                    if (sh > 0 && isRight) {
                        carry = (sh <= 24) && (((d1 >> (sh - 1)) & 1u) != 0);
                        d1 = (sh >= 24) ? 0u : (d1 >> sh);
                    }
                    if (sh > 0 && !isRight) {
                        carry = (sh <= 24) && (((d1 >> (24 - sh)) & 1u) != 0);
                        d1 = (sh >= 24) ? 0u : ((d1 << sh) & kMask24);
                    }
                    writeAcc56(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(d1) << 24));
                    sr &= ~(SR_C | SR_V | SR_Z | SR_N);
                    if (carry) sr |= SR_C;
                    if (d1 == 0) sr |= SR_Z;
                    if (d1 & 0x800000u) sr |= SR_N;
                    return;
                }
                // LSL S1, D (0x0C1E10) & LSR S1, D (0x0C1E30)
                if ((op & 0xFFFFD0u) == 0x0C1E10u) {
                    const bool isRight = ((op >> 5) & 1u) != 0;
                    const uint8_t s1Reg = decodeSssReg(static_cast<uint8_t>((op >> 1) & 7u));
                    const uint32_t sh = readReg(s1Reg) & 0x3Fu;
                    const int dIdx = op & 1;
                    const int64_t accD = readAcc56(dIdx);
                    uint32_t d1 = static_cast<uint32_t>((accD >> 24) & kMask24);
                    bool carry = false;
                    if (sh > 0 && isRight) {
                        carry = (sh <= 24) && (((d1 >> (sh - 1)) & 1u) != 0);
                        d1 = (sh >= 24) ? 0u : (d1 >> sh);
                    }
                    if (sh > 0 && !isRight) {
                        carry = (sh <= 24) && (((d1 >> (24 - sh)) & 1u) != 0);
                        d1 = (sh >= 24) ? 0u : ((d1 << sh) & kMask24);
                    }
                    writeAcc56(dIdx, (accD & ~0x0000FFFFFF000000LL) | (int64_t(d1) << 24));
                    sr &= ~(SR_C | SR_V | SR_Z | SR_N);
                    if (carry) sr |= SR_C;
                    if (d1 == 0) sr |= SR_Z;
                    if (d1 & 0x800000u) sr |= SR_N;
                    return;
                }
                // NORMF S, D (0x0C1E20)
                if ((op & 0xFFFFF0u) == 0x0C1E20u) {
                    const uint8_t sReg = decodeSssReg(static_cast<uint8_t>((op >> 1) & 7u));
                    const int dIdx = op & 1;
                    const int32_t cnt = signExt24(readReg(sReg));
                    if (cnt < 0) { execShift56(dIdx, dIdx, static_cast<uint32_t>(-cnt), false); return; }
                    execShift56(dIdx, dIdx, static_cast<uint32_t>(cnt), true);
                    return;
                }
                // CLB S, D (0x0C1E00)
                if ((op & 0xFFFFFCu) == 0x0C1E00u) {
                    const int sIdx = (op >> 1) & 1;
                    const int dIdx = op & 1;
                    const int64_t val = readAcc56(sIdx);
                    int32_t r24 = 0;
                    if (val != 0) {
                        const int signB = static_cast<int>((val >> 55) & 1LL);
                        int leading = 1;
                        for (int bit = 54; bit >= 0; --bit) {
                            if (static_cast<int>((val >> bit) & 1LL) != signB) break;
                            ++leading;
                        }
                        r24 = 9 - leading;
                    }
                    writeAcc56(dIdx, shl64(r24, 24u));
                    sr &= ~(SR_N | SR_Z | SR_V);
                    if (r24 == 0) sr |= SR_Z;
                    if (r24 < 0) sr |= SR_N;
                    return;
                }
                // EXTRACT / EXTRACTU #CO, S2, D (0x0C1800 / 0x0C1880)
                if ((op & 0xFFFF6Eu) == 0x0C1800u) {
                    const uint32_t co = readP(pc);
                    pc = (pc + 1) & kMask24;
                    const bool isUnsigned = ((op >> 7) & 1u) != 0;
                    execExtract(co, (op >> 4) & 1, op & 1, isUnsigned);
                    return;
                }
                // EXTRACT / EXTRACTU S1, S2, D (0x0C1A00 / 0x0C1A80)
                if ((op & 0xFFFF60u) == 0x0C1A00u) {
                    const bool isUnsigned = ((op >> 7) & 1u) != 0;
                    const uint8_t s1Rg = decodeSssReg(static_cast<uint8_t>((op >> 1) & 7u));
                    execExtract(readReg(s1Rg), (op >> 4) & 1, op & 1, isUnsigned);
                    return;
                }
                // INSERT #CO, S, D (0x0C1900) & INSERT S1, S2, D (0x0C1B00)
                if ((op & 0xFFFF80u) == 0x0C1900u || (op & 0xFFFF80u) == 0x0C1B00u) {
                    const bool isImmCo = ((op >> 9) & 1u) == 0;
                    uint32_t ctrl = 0;
                    if (isImmCo) {
                        ctrl = readP(pc);
                        pc = (pc + 1) & kMask24;
                    }
                    if (!isImmCo) {
                        const uint8_t s1Rg = decodeSssReg(static_cast<uint8_t>((op >> 1) & 7u));
                        ctrl = readReg(s1Rg);
                    }
                    const uint8_t qqq = static_cast<uint8_t>((op >> 4) & 7u);
                    const int dIdx = op & 1;
                    const uint32_t width = (ctrl >> 12) & 0x3Fu;
                    const uint32_t offset = ctrl & 0x3Fu;
                    const uint32_t src24 = readReg(decodeSssReg(qqq));
                    uint64_t dst = static_cast<uint64_t>(readAcc56(dIdx)) & 0x00FFFFFFFFFFFFFFULL;
                    if (width > 0 && offset < 56) {
                        const uint64_t mask = (width >= 56) ? 0x00FFFFFFFFFFFFFFULL : ((1ULL << width) - 1ULL);
                        dst = (dst & ~(mask << offset)) | ((uint64_t(src24) & mask) << offset);
                        dst &= 0x00FFFFFFFFFFFFFFULL;
                    }
                    const int64_t res56 = signExt56(static_cast<int64_t>(dst));
                    writeAcc56(dIdx, res56);
                    updateCcrFromAcc(res56, true, false, true, false);
                    return;
                }
                // CMPU S, D (0x0C1FF0): compare 48-bit unsigned D1:D0 against S1:S0 or S24<<24 (DSP56300FM).
                if ((op & 0xFFFFF0u) == 0x0C1FF0u) {
                    constexpr uint64_t kMask48 = 0x0000FFFFFFFFFFFFULL;
                    const uint8_t ggg = static_cast<uint8_t>((op >> 1) & 7u);
                    const int dIdx = op & 1;
                    const uint64_t uD48 = static_cast<uint64_t>(readAcc56(dIdx)) & kMask48;
                    const uint64_t uS48 = (ggg == 0u)
                        ? (static_cast<uint64_t>(readAcc56(dIdx ^ 1)) & kMask48)
                        : (static_cast<uint64_t>(readReg(decodeSssReg(ggg)) & kMask24) << 24);
                    const uint64_t uRes48 = (uD48 - uS48) & kMask48;
                    sr &= ~(SR_C | SR_Z | SR_N | SR_V);
                    if (uRes48 == 0u) sr |= SR_Z;
                    if (uD48 < uS48) sr |= SR_C;
                    if ((uRes48 & (1ULL << 47)) != 0u) sr |= SR_N;
                    return;
                }
            }
            // BRCLR / BRSET reg (0x0CC080 / 0x0CC0A0)
            if ((op & 0xFFC0C0u) == 0x0CC080u) {
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                const uint8_t reg = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                if (((readReg(reg) & (1u << bit)) != 0) == isSet)
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                return;
            }
            // BRCLR / BRSET pp (0x0CC000), ea (0x0C8000), aa (0x0C8080)
            if ((op & 0xFFC080u) == 0x0CC000u || (op & 0xFFC000u) == 0x0C8000u) {
                const uint32_t base = pc - 1;
                const bool isPp = ((op >> 14) & 1u) != 0;
                const bool isAa = (!isPp) && (((op >> 7) & 1u) != 0);
                uint32_t addr = (op >> 8) & 0x3Fu;
                if (isPp) addr += 0xFFFFC0u;
                if (!isPp && !isAa) {
                    bool i = false, u = false; uint32_t e = 0;
                    addr = calcEa(static_cast<uint8_t>(addr), i, e, u);
                }
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                const uint32_t v = isY ? readY(addr) : readX(addr);
                if (((v & (1u << bit)) != 0) == isSet)
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                return;
            }
            break;
        }

        case 0xD: {
            if ((op & 0xFFF000u) == 0x0D0000u) { pushStack(pc, sr); pc = op & 0xFFFu; return; } // JSR 12-bit
            if ((op & 0xFFFFF0u) == 0x0D1040u) { // Bcc xxxx
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                if (evalCond(static_cast<uint8_t>(op & 0xFu)))
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                return;
            }
            if ((op & 0xFFFFF0u) == 0x0D1000u) { // BScc xxxx
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                if (evalCond(static_cast<uint8_t>(op & 0xFu))) {
                    pushStack(pc, sr);
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                }
                return;
            }
            if (op == 0x0D10C0u) { // BRA xxxx
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = static_cast<uint32_t>(base + rel) & kMask24;
                return;
            }
            if (op == 0x0D1080u) { // BSR xxxx
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                pushStack(pc, sr);
                pc = static_cast<uint32_t>(base + rel) & kMask24;
                return;
            }
            // BRA Rn (0x0D18C0), BSR Rn (0x0D1880), Bcc Rn (0x0D1840), BScc Rn (0x0D1800)
            if ((op & 0xFFF800u) == 0x0D1800u) {
                const uint32_t base = pc - 1;
                const uint8_t rn = static_cast<uint8_t>((op >> 8) & 7u);
                const int32_t rel = signExt24(r[rn]);
                const uint8_t sub = static_cast<uint8_t>(op & 0xF0u);
                if (sub == 0xC0u) { pc = static_cast<uint32_t>(base + rel) & kMask24; return; }
                if (sub == 0x80u) { pushStack(pc, sr); pc = static_cast<uint32_t>(base + rel) & kMask24; return; }
                if (sub == 0x40u) {
                    if (evalCond(static_cast<uint8_t>(op & 0xFu)))
                        pc = static_cast<uint32_t>(base + rel) & kMask24;
                    return;
                }
                if (sub == 0x00u) {
                    if (evalCond(static_cast<uint8_t>(op & 0xFu))) {
                        pushStack(pc, sr);
                        pc = static_cast<uint32_t>(base + rel) & kMask24;
                    }
                    return;
                }
            }
            // BSCLR / BSSET reg (0x0DC080 / 0x0DC0A0)
            if ((op & 0xFFC0C0u) == 0x0DC080u) {
                const uint32_t base = pc - 1;
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                const uint8_t reg = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                if (((readReg(reg) & (1u << bit)) != 0) == isSet) {
                    pushStack(pc, sr);
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                }
                return;
            }
            // BSCLR / BSSET pp (0x0DC000), ea (0x0D8000), aa (0x0D8080)
            if ((op & 0xFFC080u) == 0x0DC000u || (op & 0xFFC000u) == 0x0D8000u) {
                const uint32_t base = pc - 1;
                const bool isPp = ((op >> 14) & 1u) != 0;
                const bool isAa = (!isPp) && (((op >> 7) & 1u) != 0);
                uint32_t addr = (op >> 8) & 0x3Fu;
                if (isPp) addr += 0xFFFFC0u;
                if (!isPp && !isAa) {
                    bool i = false, u = false; uint32_t e = 0;
                    addr = calcEa(static_cast<uint8_t>(addr), i, e, u);
                }
                const int32_t rel = signExt24(readP(pc));
                pc = (pc + 1) & kMask24;
                const bool isY = ((op >> 6) & 1u) != 0;
                const bool isSet = ((op >> 5) & 1u) != 0;
                const uint32_t bit = op & 0x1Fu;
                const uint32_t v = isY ? readY(addr) : readX(addr);
                if (((v & (1u << bit)) != 0) == isSet) {
                    pushStack(pc, sr);
                    pc = static_cast<uint32_t>(base + rel) & kMask24;
                }
                return;
            }
            break;
        }

        case 0xE:
            if (evalCond(static_cast<uint8_t>((op >> 12) & 0xFu))) pc = op & 0xFFFu;
            return;

        case 0xF:
            if (evalCond(static_cast<uint8_t>((op >> 12) & 0xFu))) {
                pushStack(pc, sr);
                pc = op & 0xFFFu;
            }
            return;
    }

    ++unknownOpCount;
    lastUnknownPc = (pc - 1) & kMask24;
    lastUnknownOp = op;
}

// -----------------------------------------------------------------------------
// Pre-Decoded Cache & Fast Execution
// -----------------------------------------------------------------------------
VA_COLD_ABI void Dsp56303::decodeWord(uint32_t op, DecodedOp& dec) const {
    dec = DecodedOp{};
    dec.raw = op;

    auto decodeAlu = [&](uint8_t aluByte) {
        dec.aluByte = aluByte;
        if (aluByte == 0x00u) { dec.aluKind = AluKind::Nop; return; }
        if (aluByte & 0x80u) {
            static constexpr uint8_t kQqqXy[8][2] = {
                {0, 0}, {2, 2}, {1, 0}, {3, 2},
                {0, 3}, {2, 0}, {1, 2}, {3, 1}
            };
            const uint8_t qqq = (aluByte >> 4) & 7u;
            const uint8_t dIdx = (aluByte >> 3) & 1u;
            const uint8_t neg = (aluByte >> 2) & 1u;
            const uint8_t kind = aluByte & 3u;
            const uint8_t rnd = (kind == 1 || kind == 3) ? 1u : 0u;
            const uint8_t mac = (kind >= 2) ? 1u : 0u;
            dec.aluKind = AluKind::Mpy;
            dec.aluMeta = static_cast<uint8_t>(
                dIdx | (neg << 1) | (rnd << 2) | (mac << 3) |
                (kQqqXy[qqq][0] << 4) | (kQqqXy[qqq][1] << 6));
            return;
        }
        const uint8_t jjj = (aluByte >> 4) & 7u;
        const uint8_t dIdx = (aluByte >> 3) & 1u;
        const uint8_t kkk = aluByte & 7u;
        if (jjj == 0 && kkk == 1) { dec.aluKind = AluKind::TfrAcc; dec.aluMeta = dIdx; return; }
        if (jjj == 0 && kkk == 3) { dec.aluKind = AluKind::Tst; dec.aluMeta = dIdx; return; }
        if (jjj == 1 && (kkk == 0 || kkk == 4)) {
            dec.aluKind = AluKind::AddSubAcc;
            dec.aluMeta = static_cast<uint8_t>(dIdx | ((kkk == 4) ? 2u : 0u));
            return;
        }
        if (jjj == 1 && kkk == 1) { dec.aluKind = AluKind::Rnd; dec.aluMeta = dIdx; return; }
        if (jjj == 1 && kkk == 3) { dec.aluKind = AluKind::Clr; dec.aluMeta = dIdx; return; }
        if ((jjj == 2 || jjj == 3) && kkk == 2) {
            dec.aluKind = AluKind::Shift1;
            dec.aluMeta = static_cast<uint8_t>(dIdx | ((jjj == 3) ? 2u : 0u));
            return;
        }
        if (jjj >= 4) {
            static constexpr uint8_t kJjXy[4] = { 0, 2, 1, 3 };
            const uint8_t xyIdx = kJjXy[jjj & 3u];
            if (kkk == 1) { dec.aluKind = AluKind::TfrXy; dec.aluMeta = static_cast<uint8_t>(dIdx | (xyIdx << 4)); return; }
            if (kkk == 0 || kkk == 4 || kkk == 5) {
                dec.aluKind = AluKind::AddSubXy;
                dec.aluMeta = static_cast<uint8_t>(dIdx | ((kkk != 0) ? 2u : 0u) | ((kkk == 5) ? 8u : 0u) | (xyIdx << 4));
                return;
            }
        }
        dec.aluKind = AluKind::Generic;
    };

    if (op >= 0x100000u) {
        decodeAlu(static_cast<uint8_t>(op & 0xFFu));
        const uint8_t hi = static_cast<uint8_t>((op >> 20) & 0xFu);
        if (hi == 1) { dec.kind = DecKind::ParPm1; dec.a = 1; return; }
        if (hi == 2 || hi == 3) {
            const uint32_t upper = (op >> 8) & 0xFFFFu;
            if (hi == 2 && (upper & 0xFFE0u) == 0x2020u) {
                dec.kind = DecKind::ParIfcc;
                dec.a = static_cast<uint8_t>(upper & 0x0Fu);
                dec.b = static_cast<uint8_t>((upper >> 4) & 1u);
                return;
            }
            if (upper == 0x2000u) {
                dec.kind = (dec.aluKind == AluKind::Mpy) ? DecKind::FastAluMpy : DecKind::ParNone;
                return;
            }
            if ((upper & 0xFFE0u) == 0x2040u) { dec.kind = DecKind::ParPm2Ea; dec.a = static_cast<uint8_t>((op >> 8) & 0x1Fu); return; }
            if ((upper & 0xFC00u) == 0x2000u) {
                dec.kind = (dec.aluKind == AluKind::Nop) ? DecKind::FastPm2RegNoAlu : DecKind::ParPm2Reg;
                dec.a = static_cast<uint8_t>((op >> 13) & 0x1Fu);
                dec.b = static_cast<uint8_t>((op >> 8) & 0x1Fu);
                return;
            }
            dec.kind = DecKind::ParPm2Imm;
            dec.a = static_cast<uint8_t>((op >> 16) & 0x1Fu);
            dec.b = static_cast<uint8_t>((op >> 8) & 0xFFu);
            return;
        }
        if (hi <= 7) {
            const uint8_t value = static_cast<uint8_t>(((op >> 16) & 7u) | ((op >> 17) & 0x18u));
            if ((value >> 2) == 0) {
                dec.kind = DecKind::ParLMove;
                dec.a = static_cast<uint8_t>(((op >> 16) & 3u) | ((op >> 17) & 4u));
                dec.b = static_cast<uint8_t>((op >> 8) & 0x3Fu);
                dec.c = static_cast<uint8_t>(((op >> 14) & 1u) | (((op >> 15) & 1u) << 1));
                return;
            }
            dec.a = value;
            dec.b = static_cast<uint8_t>((op >> 8) & 0x3Fu);
            dec.c = static_cast<uint8_t>(((op >> 14) & 1u) | (((op >> 15) & 1u) << 1) | (((op >> 19) & 1u) << 2));
            if (dec.aluKind == AluKind::Nop) {
                const bool isRead = (dec.c & 2u) != 0;
                const bool isY = (dec.c & 4u) != 0;
                dec.kind = isRead ? (isY ? DecKind::FastPm4RdY : DecKind::FastPm4RdX)
                                  : (isY ? DecKind::FastPm4WrY : DecKind::FastPm4WrX);
                return;
            }
            dec.kind = (dec.aluKind == AluKind::Mpy) ? DecKind::FastPm4Mpy : DecKind::ParPm4Single;
            return;
        }
        static constexpr uint8_t kXRegs[4] = { REG_X0, REG_X1, REG_A, REG_B };
        static constexpr uint8_t kYRegs[4] = { REG_Y0, REG_Y1, REG_A, REG_B };
        dec.a = kXRegs[(op >> 18) & 3u];
        dec.b = kYRegs[(op >> 16) & 3u];
        uint8_t ea1 = static_cast<uint8_t>((op >> 8) & 0x1Fu);
        if ((ea1 >> 3) == 0) ea1 |= (1u << 5);
        uint8_t ea2 = static_cast<uint8_t>(((op >> 13) & 3u) | (((op >> 20) & 3u) << 3));
        if ((ea1 & 4u) == 0) ea2 |= 4u;
        if ((ea2 >> 3) == 0) ea2 |= (1u << 5);
        dec.c = ea1;
        dec.d = static_cast<uint8_t>((ea2 & 0x3Fu) | (((op >> 15) & 1u) << 6) | (((op >> 22) & 1u) << 7));
        dec.kind = (dec.aluKind == AluKind::Nop) ? DecKind::FastPm8NoAlu
                 : (dec.aluKind == AluKind::Mpy) ? DecKind::FastPm8Mpy
                 : DecKind::ParPm8Dual;
        return;
    }

    if ((op & 0xFE4000u) == 0x080000u) {
        decodeAlu(static_cast<uint8_t>(op & 0xFFu));
        dec.kind = DecKind::ParGeneric;
        dec.a = 0;
        return;
    }

    if (op == 0x000000u) { dec.kind = DecKind::Nop; return; }
    if (op == 0x00000Cu) { dec.kind = DecKind::Rts; return; }
    if (op == 0x000004u) { dec.kind = DecKind::Rti; return; }
    if ((op & 0xFFF000u) == 0x0C0000u) { dec.kind = DecKind::Jmp12; return; }
    if ((op & 0xFFF000u) == 0x0D0000u) { dec.kind = DecKind::Jsr12; return; }
    if ((op & 0xFF0000u) == 0x0E0000u) { dec.kind = DecKind::Jcc12; dec.a = static_cast<uint8_t>((op >> 12) & 0xFu); return; }
    if ((op & 0xFFFC20u) == 0x050C00u) { dec.kind = DecKind::BraShort; return; }
    if ((op & 0xFF0C20u) == 0x050400u) { dec.kind = DecKind::BccShort; dec.a = static_cast<uint8_t>((op >> 12) & 0xFu); return; }
    if ((op & 0xFFC000u) == 0x040000u) {
        dec.kind = DecKind::LuaOff7;
        dec.a = static_cast<uint8_t>((op >> 8) & 7u);
        dec.b = static_cast<uint8_t>(op & 0xFu);
        dec.c = static_cast<uint8_t>((((op >> 11) & 7u) << 4) | ((op >> 4) & 0xFu));
        return;
    }
    if ((op & 0xFFE0C0u) == 0x0100C0u) {
        static constexpr uint8_t kMulXy[4] = { 3, 0, 2, 1 };
        dec.kind = DecKind::MulShift;
        dec.a = static_cast<uint8_t>((op >> 8) & 0x1Fu);
        dec.b = kMulXy[(op >> 4) & 3u];
        dec.c = static_cast<uint8_t>(op & 0x0Fu);
        return;
    }
    if ((op & 0xFE0080u) == 0x020080u) {
        dec.kind = DecKind::MoveRnDisp;
        dec.a = static_cast<uint8_t>((op >> 8) & 7u);
        dec.b = static_cast<uint8_t>(op & 0xFu);
        dec.c = static_cast<uint8_t>((((op >> 11) & 0x3Fu) << 1) | ((op >> 6) & 1u));
        dec.d = static_cast<uint8_t>((op >> 4) & 3u);
        return;
    }
    if ((op & 0xFE0000u) == 0x020000u) {
        dec.kind = DecKind::Tcc;
        dec.a = static_cast<uint8_t>((op >> 12) & 0xFu);
        dec.b = static_cast<uint8_t>((op >> 3) & 0xFu);
        dec.c = static_cast<uint8_t>(((op >> 16) & 1u) | (((op >> 11) & 1u) << 1));
        return;
    }
    if ((op & 0xFFFE00u) == 0x0C1C00u) {
        dec.kind = DecKind::AslAsrImm;
        dec.a = static_cast<uint8_t>((op >> 1) & 0x3Fu);
        dec.b = static_cast<uint8_t>(((op >> 8) & 1u) | (((op >> 7) & 1u) << 1) | ((op & 1u) << 2));
        return;
    }
    if ((op & 0xFEF880u) == 0x0A7080u) {
        dec.kind = DecKind::MoveRnLongDisp;
        dec.a = static_cast<uint8_t>((op >> 8) & 7u);
        dec.b = static_cast<uint8_t>(op & 0x3Fu);
        dec.c = static_cast<uint8_t>((((op >> 6) & 1u)) | (((op >> 16) & 1u) << 1));
        return;
    }
    if (op == 0x0AF080u || op == 0x0BF080u || (op & 0xFFFFF0u) == 0x0AF0A0u || (op & 0xFFFFF0u) == 0x0BF0A0u) {
        dec.kind = DecKind::JmpJsrLong;
        dec.a = static_cast<uint8_t>(op & 0xFu);
        dec.b = static_cast<uint8_t>((((op >> 16) & 1u)) | (((op >> 5) & 1u) << 1)); // bit0=JSR, bit1=cond
        return;
    }
    if ((op & 0xFEC0C0u) == 0x0AC000u) {
        dec.kind = DecKind::JBitReg;
        dec.a = static_cast<uint8_t>((op >> 8) & 0x3Fu);
        dec.b = static_cast<uint8_t>(op & 0x1Fu);
        dec.c = static_cast<uint8_t>((((op >> 5) & 1u)) | (((op >> 16) & 1u) << 1)); // bit0=isSet, bit1=JSR
        return;
    }
    if ((op & 0xFEC0C0u) == 0x0AC040u) {
        dec.kind = DecKind::BitOpReg;
        dec.a = static_cast<uint8_t>((op >> 8) & 0x3Fu);
        dec.b = static_cast<uint8_t>(op & 0x1Fu);
        dec.c = static_cast<uint8_t>((((op >> 5) & 1u)) | (((op >> 16) & 1u) << 1)); // 0=BCLR,1=BSET,2=BCHG,3=BTST
        return;
    }
    dec.kind = DecKind::NonParFallback;
}

VA_COLD_ABI const Dsp56303::DecodedOp& Dsp56303::getDecoded(uint32_t addr) {
    addr &= kMask24;
    if (addr < kIntPSize) {
        DecodedOp& slot = pCacheInt[addr];
        if (slot.kind == DecKind::Uncompiled) {
            decodeWord(pInt[addr] & kMask24, slot);
            slot.handler = compileHandler;
        }
        return slot;
    }
    if (addr >= kExtBase && addr < kExtBase + kExtSize) {
        const uint32_t idx = addr - kExtBase;
        DecodedOp& slot = pCacheExt[idx];
        if (slot.kind == DecKind::Uncompiled) {
            decodeWord(extRam[idx] & kMask24, slot);
            slot.handler = compileHandler;
            extCodePage[idx >> 8] = 1;
        }
        return slot;
    }
    static const DecodedOp kNop{ nullptr, 0, DecKind::Nop, AluKind::Nop, 0, 0, 0, 0, 0, 0 };
    return kNop;
}

void Dsp56303::execAluFast(const DecodedOp& dec, int64_t& aOut, int64_t& bOut, bool& wA, bool& wB) {
    wA = false;
    wB = false;
    switch (dec.aluKind) {
        case AluKind::Nop: return;
        case AluKind::Mpy: {
            const uint8_t meta = dec.aluMeta;
            const int64_t s1 = signExt24(xy[(meta >> 4) & 3u]);
            const int64_t s2 = signExt24(xy[(meta >> 6) & 3u]);
            int64_t prod = shl64(s1 * s2, 1u);
            if (meta & 2u) prod = -prod;
            const int dIdx = meta & 1;
            int64_t res = (meta & 8u) ? ((dIdx == 0 ? a : b) + prod) : prod;
            if (meta & 4u) res = roundAcc56(res, sr);
            const int64_t res56 = signExt56(res);
            if (dIdx == 0) { aOut = res56; wA = true; }
            if (dIdx != 0) { bOut = res56; wB = true; }
            fastUpdateCcr(res56);
            if (res != res56) sr |= (SR_V | SR_L);
            return;
        }
        case AluKind::AddSubAcc: {
            const uint8_t meta = dec.aluMeta;
            const int dIdx = meta & 1;
            const bool isSub = (meta & 2u) != 0;
            const int64_t dst = (dIdx == 0) ? a : b;
            const int64_t src = (dIdx == 0) ? b : a;
            const int64_t res56 = signExt56(isSub ? (dst - src) : (dst + src));
            if (dIdx == 0) { aOut = res56; wA = true; }
            if (dIdx != 0) { bOut = res56; wB = true; }
            const uint64_t uD = static_cast<uint64_t>(dst) & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t uS = static_cast<uint64_t>(src) & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t uR = isSub ? (uD - uS) : (uD + uS);
            const bool carry = isSub ? (uD < uS) : ((uR >> 56) != 0);
            const bool ovf = isSub ? (((dst ^ src) & (dst ^ res56)) < 0)
                                   : (((~(dst ^ src)) & (dst ^ res56)) < 0);
            fastUpdateCcr(res56);
            sr = carry ? (sr | SR_C) : (sr & ~SR_C);
            if (ovf) sr |= (SR_V | SR_L);
            return;
        }
        case AluKind::AddSubXy: {
            const uint8_t meta = dec.aluMeta;
            const int dIdx = meta & 1;
            const bool isSub = (meta & 2u) != 0;
            const bool isCmp = (meta & 8u) != 0;
            const int64_t dst = (dIdx == 0) ? a : b;
            const int64_t src = signExt24To56(xy[(meta >> 4) & 3u]);
            const int64_t res56 = signExt56(isSub ? (dst - src) : (dst + src));
            if (!isCmp && dIdx == 0) { aOut = res56; wA = true; }
            if (!isCmp && dIdx != 0) { bOut = res56; wB = true; }
            const uint64_t uD = static_cast<uint64_t>(dst) & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t uS = static_cast<uint64_t>(src) & 0x00FFFFFFFFFFFFFFULL;
            const uint64_t uR = isSub ? (uD - uS) : (uD + uS);
            const bool carry = isSub ? (uD < uS) : ((uR >> 56) != 0);
            const bool ovf = isSub ? (((dst ^ src) & (dst ^ res56)) < 0)
                                   : (((~(dst ^ src)) & (dst ^ res56)) < 0);
            fastUpdateCcr(res56);
            sr = carry ? (sr | SR_C) : (sr & ~SR_C);
            if (ovf) sr |= (SR_V | SR_L);
            return;
        }
        case AluKind::TfrAcc:
            if ((dec.aluMeta & 1u) == 0) { aOut = b; wA = true; return; }
            bOut = a; wB = true;
            return;
        case AluKind::TfrXy: {
            const int64_t s56 = signExt24To56(xy[(dec.aluMeta >> 4) & 3u]);
            if ((dec.aluMeta & 1u) == 0) { aOut = s56; wA = true; return; }
            bOut = s56; wB = true;
            return;
        }
        case AluKind::Clr:
            if ((dec.aluMeta & 1u) == 0) { aOut = 0; wA = true; }
            if ((dec.aluMeta & 1u) != 0) { bOut = 0; wB = true; }
            sr = (sr & ~(SR_N | SR_E | SR_V)) | (SR_Z | SR_U);
            return;
        case AluKind::Shift1: {
            const int dIdx = dec.aluMeta & 1;
            const int64_t accD = (dIdx == 0) ? a : b;
            const bool isAsl = (dec.aluMeta & 2u) != 0;
            const int64_t res56 = isAsl ? signExt56(shl64(accD, 1u)) : (accD >> 1);
            if (dIdx == 0) { aOut = res56; wA = true; }
            if (dIdx != 0) { bOut = res56; wB = true; }
            const bool carry = isAsl ? (((accD >> 55) & 1) != 0) : ((accD & 1) != 0);
            const bool ovf = isAsl && ((((accD >> 55) ^ (accD >> 54)) & 1) != 0);
            fastUpdateCcr(res56);
            sr = carry ? (sr | SR_C) : (sr & ~SR_C);
            if (ovf) sr |= (SR_V | SR_L);
            return;
        }
        case AluKind::Tst:
            fastUpdateCcr(((dec.aluMeta & 1u) == 0) ? a : b);
            return;
        case AluKind::Rnd: {
            const int dIdx = dec.aluMeta & 1;
            const int64_t res = roundAcc56((dIdx == 0) ? a : b, sr);
            const int64_t res56 = signExt56(res);
            if (dIdx == 0) { aOut = res56; wA = true; }
            if (dIdx != 0) { bOut = res56; wB = true; }
            fastUpdateCcr(res56);
            if (res != res56) sr |= (SR_V | SR_L);
            return;
        }
        case AluKind::Generic:
            aOut = a;
            bOut = b;
            execParallelAlu(dec.aluByte, aOut, bOut, wA, wB, true);
            return;
    }
}

VA_COLD_ABI void Dsp56303::execDecoded(const DecodedOp& dec) {
    auto resolvePm4Addr = [&](uint8_t flags, uint8_t eaOrAa, bool& isImm) -> uint32_t {
        isImm = false;
        if ((flags & 1u) == 0)
            return eaOrAa;
        if (((eaOrAa >> 3) & 7u) == 6u) {
            const uint32_t extW = readP(pc);
            pc = (pc + 1) & kMask24;
            isImm = (eaOrAa & 4u) != 0;
            return extW;
        }
        return fastCalcEaNoExt(eaOrAa);
    };

    switch (dec.kind) {
        case DecKind::Nop: return;
        case DecKind::FastPm4RdX:
        case DecKind::FastPm4WrX:
        case DecKind::FastPm4RdY:
        case DecKind::FastPm4WrY: {
            bool isImm = false;
            const uint32_t addr = resolvePm4Addr(dec.c, dec.b, isImm);
            if (dec.c & 2u) {
                fastWriteReg(dec.a, isImm ? addr : ((dec.c & 4u) ? fastReadY(addr) : fastReadX(addr)));
                return;
            }
            const uint32_t v = fastReadReg(dec.a);
            if (dec.c & 4u) fastWriteY(addr, v);
            if ((dec.c & 4u) == 0) fastWriteX(addr, v);
            return;
        }
        case DecKind::FastPm4Mpy: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            bool isImm = false;
            const uint32_t addr = resolvePm4Addr(dec.c, dec.b, isImm);
            if (dec.c & 2u) {
                fastWriteReg(dec.a, isImm ? addr : ((dec.c & 4u) ? fastReadY(addr) : fastReadX(addr)));
                if (wA && !isAccReg(dec.a, 0)) a = aOut;
                if (wB && !isAccReg(dec.a, 1)) b = bOut;
                return;
            }
            const uint32_t v = fastReadReg(dec.a);
            if (dec.c & 4u) fastWriteY(addr, v);
            if ((dec.c & 4u) == 0) fastWriteX(addr, v);
            if (wA) a = aOut;
            if (wB) b = bOut;
            return;
        }
        case DecKind::FastPm8NoAlu: {
            const uint32_t addr1 = fastCalcEaNoExt(dec.c);
            const uint32_t addr2 = fastCalcEaNoExt(dec.d & 0x3Fu);
            const bool rx = (dec.d & 0x40u) != 0;
            const bool ry = (dec.d & 0x80u) != 0;
            const uint32_t v1 = rx ? fastReadX(addr1) : fastReadReg(dec.a);
            const uint32_t v2 = ry ? fastReadY(addr2) : fastReadReg(dec.b);
            if (rx) fastWriteReg(dec.a, v1);
            if (!rx) fastWriteX(addr1, v1);
            if (ry) fastWriteReg(dec.b, v2);
            if (!ry) fastWriteY(addr2, v2);
            return;
        }
        case DecKind::FastPm8Mpy:
        case DecKind::ParPm8Dual: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            const uint32_t addr1 = fastCalcEaNoExt(dec.c);
            const uint32_t addr2 = fastCalcEaNoExt(dec.d & 0x3Fu);
            const bool rx = (dec.d & 0x40u) != 0;
            const bool ry = (dec.d & 0x80u) != 0;
            const uint32_t v1 = rx ? fastReadX(addr1) : fastReadReg(dec.a);
            const uint32_t v2 = ry ? fastReadY(addr2) : fastReadReg(dec.b);
            bool mA = false, mB = false;
            if (rx) {
                fastWriteReg(dec.a, v1);
                if (dec.a == REG_A) mA = true;
                if (dec.a == REG_B) mB = true;
            }
            if (!rx) fastWriteX(addr1, v1);
            if (ry) {
                fastWriteReg(dec.b, v2);
                if (dec.b == REG_A) mA = true;
                if (dec.b == REG_B) mB = true;
            }
            if (!ry) fastWriteY(addr2, v2);
            if (wA && !mA) a = aOut;
            if (wB && !mB) b = bOut;
            return;
        }
        case DecKind::FastPm2RegNoAlu:
            fastWriteReg(dec.b, fastReadReg(dec.a));
            return;
        case DecKind::FastAluMpy:
        case DecKind::ParNone: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            if (wA) a = aOut;
            if (wB) b = bOut;
            return;
        }
        case DecKind::ParPm4Single: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            bool isImm = false;
            const uint32_t addr = resolvePm4Addr(dec.c, dec.b, isImm);
            if (dec.c & 2u) {
                fastWriteReg(dec.a, isImm ? addr : ((dec.c & 4u) ? fastReadY(addr) : fastReadX(addr)));
                if (wA && !isAccReg(dec.a, 0)) a = aOut;
                if (wB && !isAccReg(dec.a, 1)) b = bOut;
                return;
            }
            const uint32_t v = fastReadReg(dec.a);
            if (dec.c & 4u) fastWriteY(addr, v);
            if ((dec.c & 4u) == 0) fastWriteX(addr, v);
            if (wA) a = aOut;
            if (wB) b = bOut;
            return;
        }
        case DecKind::ParPm2Reg: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            fastWriteReg(dec.b, fastReadReg(dec.a));
            if (wA && !isAccReg(dec.b, 0)) a = aOut;
            if (wB && !isAccReg(dec.b, 1)) b = bOut;
            return;
        }
        case DecKind::ParPm2Imm: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            const bool isFracDst = (dec.a >= REG_X0 && dec.a <= REG_Y1) || dec.a == REG_A || dec.a == REG_B;
            fastWriteReg(dec.a, isFracDst ? (uint32_t(dec.b) << 16) : uint32_t(dec.b));
            if (wA && !isAccReg(dec.a, 0)) a = aOut;
            if (wB && !isAccReg(dec.a, 1)) b = bOut;
            return;
        }
        case DecKind::ParPm2Ea: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            (void)fastCalcEaNoExt(dec.a);
            if (wA) a = aOut;
            if (wB) b = bOut;
            return;
        }
        case DecKind::ParIfcc: {
            if (!evalCond(dec.a)) return;
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            const uint32_t savedSr = sr;
            execAluFast(dec, aOut, bOut, wA, wB);
            if (!dec.b) sr = savedSr;
            if (wA) a = aOut;
            if (wB) b = bOut;
            return;
        }
        case DecKind::ParLMove: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            bool isImm = false;
            const uint32_t addr = resolvePm4Addr(dec.c & 1u, dec.b, isImm);
            bool mA = false, mB = false;
            if (dec.c & 2u) {
                const uint32_t vx = fastReadX(addr);
                const uint32_t vy = fastReadY(addr);
                switch (dec.a) {
                    case 0: a = signExt56((a & 0x00FF000000000000LL) | (int64_t(vx) << 24) | int64_t(vy)); mA = true; break;
                    case 1: b = signExt56((b & 0x00FF000000000000LL) | (int64_t(vx) << 24) | int64_t(vy)); mB = true; break;
                    case 2: x1 = vx; x0 = vy; break;
                    case 3: y1 = vx; y0 = vy; break;
                    case 4: a = signExt56(signExt24To56(vx) | int64_t(vy)); mA = true; break;
                    case 5: b = signExt56(signExt24To56(vx) | int64_t(vy)); mB = true; break;
                    case 6: a = signExt24To56(vx); b = signExt24To56(vy); mA = mB = true; break;
                    case 7: b = signExt24To56(vx); a = signExt24To56(vy); mA = mB = true; break;
                }
            }
            if ((dec.c & 2u) == 0) {
                uint32_t vx = 0, vy = 0;
                switch (dec.a) {
                    case 0: vx = static_cast<uint32_t>((a >> 24) & kMask24); vy = static_cast<uint32_t>(a & kMask24); break;
                    case 1: vx = static_cast<uint32_t>((b >> 24) & kMask24); vy = static_cast<uint32_t>(b & kMask24); break;
                    case 2: vx = x1; vy = x0; break;
                    case 3: vx = y1; vy = y0; break;
                    case 4: fastReadAcc48Limited(a, vx, vy); break;
                    case 5: fastReadAcc48Limited(b, vx, vy); break;
                    case 6: vx = fastReadAccLimited(a); vy = fastReadAccLimited(b); break;
                    case 7: vx = fastReadAccLimited(b); vy = fastReadAccLimited(a); break;
                }
                fastWriteX(addr, vx);
                fastWriteY(addr, vy);
            }
            if (wA && !mA) a = aOut;
            if (wB && !mB) b = bOut;
            return;
        }
        case DecKind::LuaOff7: {
            int32_t off7 = static_cast<int32_t>(dec.c);
            if (off7 & 0x40) off7 -= 128;
            const uint8_t rn = dec.a;
            const uint32_t saved = r[rn];
            fastUpdateAddrReg(rn, off7);
            const uint32_t res = r[rn];
            r[rn] = saved;
            if (dec.b & 8u) n[dec.b & 7u] = res;
            if ((dec.b & 8u) == 0) r[dec.b & 7u] = res;
            return;
        }
        case DecKind::MulShift: {
            const uint8_t shift = dec.a;
            const int64_t sVal = signExt24(xy[dec.b & 3u]);
            int64_t prod = (shift <= 24) ? shl64(sVal, 24u - shift) : (sVal >> (shift - 24));
            if (dec.c & 4u) prod = -prod;
            const int dIdx = (dec.c >> 3) & 1;
            const uint8_t kind = dec.c & 3u;
            int64_t res = (kind >= 2) ? ((dIdx == 0 ? a : b) + prod) : prod;
            if (kind == 1 || kind == 3) res = roundAcc56(res, sr);
            const int64_t res56 = signExt56(res);
            writeAcc56(dIdx, res56);
            fastUpdateCcr(res56);
            if (res != res56) sr |= (SR_V | SR_L);
            return;
        }
        case DecKind::MoveRnDisp: {
            int32_t off7 = static_cast<int32_t>(dec.c);
            if (off7 & 0x40) off7 -= 128;
            const uint8_t rn = dec.a;
            const uint32_t saved = r[rn];
            fastUpdateAddrReg(rn, off7);
            const uint32_t addr = r[rn];
            r[rn] = saved;
            if (dec.d & 1u) {
                fastWriteReg(dec.b, (dec.d & 2u) ? fastReadY(addr) : fastReadX(addr));
                return;
            }
            const uint32_t v = fastReadReg(dec.b);
            if (dec.d & 2u) fastWriteY(addr, v);
            if ((dec.d & 2u) == 0) fastWriteX(addr, v);
            return;
        }
        case DecKind::Tcc: {
            if (!evalCond(dec.a)) return;
            if ((dec.c & 2u) == 0) {
                const uint8_t s1 = kTccPairs[dec.b][0];
                const uint8_t d1 = kTccPairs[dec.b][1];
                if (s1 && d1) {
                    if (s1 == REG_A && d1 == REG_B) b = a;
                    if (s1 == REG_B && d1 == REG_A) a = b;
                    if (!(s1 == REG_A && d1 == REG_B) && !(s1 == REG_B && d1 == REG_A))
                        fastWriteReg(d1, fastReadReg(s1));
                }
            }
            if (dec.c != 0)
                r[dec.raw & 7u] = r[(dec.raw >> 8) & 7u];
            return;
        }
        case DecKind::AslAsrImm: {
            const uint8_t sh = dec.a;
            const bool isRight = (dec.b & 1u) == 0;
            const int sIdx = (dec.b >> 1) & 1;
            const int dIdx = (dec.b >> 2) & 1;
            const int64_t val = (sIdx == 0) ? a : b;
            int64_t res = val;
            bool carry = false, ovf = false;
            if (sh > 0 && !isRight) {
                if (sh >= 56) { carry = (sh == 56) && ((val & 1LL) != 0); ovf = (val != 0); res = 0; }
                if (sh < 56) {
                    carry = ((val >> (56 - sh)) & 1LL) != 0;
                    const int64_t sb = val >> (55 - sh);
                    ovf = (sb != 0 && sb != -1);
                    res = signExt56(shl64(val, sh));
                }
            }
            if (sh > 0 && isRight) {
                if (sh >= 56) { carry = (val < 0); res = (val < 0) ? -1LL : 0LL; }
                if (sh < 56) { carry = ((val >> (sh - 1)) & 1LL) != 0; res = val >> sh; }
            }
            writeAcc56(dIdx, res);
            fastUpdateCcr(res);
            sr = carry ? (sr | SR_C) : (sr & ~SR_C);
            if (ovf) sr |= (SR_V | SR_L);
            return;
        }
        case DecKind::Rts: { uint32_t retPc = 0, d = 0; popStack(retPc, d); pc = retPc; return; }
        case DecKind::Rti: { uint32_t retPc = 0, retSr = 0; popStack(retPc, retSr); pc = retPc; sr = retSr & 0xFBEFFFu; return; }
        case DecKind::Jmp12: pc = dec.raw & 0xFFFu; return;
        case DecKind::Jsr12: pushStack(pc, sr); pc = dec.raw & 0xFFFu; return;
        case DecKind::Jcc12: if (evalCond(dec.a)) pc = dec.raw & 0xFFFu; return;
        case DecKind::BraShort: {
            int32_t rel = static_cast<int32_t>(((dec.raw >> 1) & 0x1E0u) | (dec.raw & 0x1Fu));
            if (rel & 0x100) rel |= ~0x1FF;
            pc = static_cast<uint32_t>((pc - 1) + rel) & kMask24;
            return;
        }
        case DecKind::BccShort: {
            if (!evalCond(dec.a)) return;
            int32_t rel = static_cast<int32_t>(((dec.raw >> 1) & 0x1E0u) | (dec.raw & 0x1Fu));
            if (rel & 0x100) rel |= ~0x1FF;
            pc = static_cast<uint32_t>((pc - 1) + rel) & kMask24;
            return;
        }
        case DecKind::ParPm1: {
            int64_t aOut = a, bOut = b;
            bool wA = false, wB = false;
            execAluFast(dec, aOut, bOut, wA, wB);
            const uint32_t op = dec.raw;
            const uint8_t memspace = static_cast<uint8_t>((op >> 14) & 1u);
            const bool isRead = ((op >> 15) & 1u) != 0;
            const uint8_t eaMode = static_cast<uint8_t>((op >> 8) & 0x3Fu);
            bool isImm = false;
            uint32_t addr = 0;
            if ((eaMode & 0x38u) == 0x30u) {
                bool u = false; uint32_t e = 0;
                addr = calcEa(eaMode, isImm, e, u);
            }
            if ((eaMode & 0x38u) != 0x30u)
                addr = fastCalcEaNoExt(eaMode);
            bool mA = false, mB = false;
            auto markD = [&](uint8_t rIdx) {
                if (rIdx == REG_A) mA = true;
                if (rIdx == REG_B) mB = true;
            };
            if (memspace == 1) {
                static constexpr uint8_t kD2[4] = { REG_Y0, REG_Y1, REG_A, REG_B };
                const uint8_t d2 = kD2[(op >> 16) & 3u];
                const uint8_t s1 = static_cast<uint8_t>(REG_A + ((op >> 19) & 1u));
                const uint8_t d1 = static_cast<uint8_t>(REG_X0 + ((op >> 18) & 1u));
                const uint32_t vS1 = fastReadReg(s1);
                if (isRead) {
                    const uint32_t vMem = isImm ? addr : fastReadY(addr);
                    fastWriteReg(d1, vS1); markD(d1);
                    fastWriteReg(d2, vMem); markD(d2);
                }
                if (!isRead) {
                    const uint32_t vD2 = fastReadReg(d2);
                    fastWriteReg(d1, vS1); markD(d1);
                    fastWriteY(addr, vD2);
                }
            }
            if (memspace == 0) {
                static constexpr uint8_t kD1[4] = { REG_X0, REG_X1, REG_A, REG_B };
                const uint8_t d1 = kD1[(op >> 18) & 3u];
                const uint8_t s2 = static_cast<uint8_t>(REG_A + ((op >> 17) & 1u));
                const uint8_t d2 = static_cast<uint8_t>(REG_Y0 + ((op >> 16) & 1u));
                const uint32_t vS2 = fastReadReg(s2);
                if (isRead) {
                    const uint32_t vMem = isImm ? addr : fastReadX(addr);
                    fastWriteReg(d1, vMem); markD(d1);
                    fastWriteReg(d2, vS2); markD(d2);
                }
                if (!isRead) {
                    const uint32_t vD1 = fastReadReg(d1);
                    fastWriteX(addr, vD1);
                    fastWriteReg(d2, vS2); markD(d2);
                }
            }
            if (wA && !mA) a = aOut;
            if (wB && !mB) b = bOut;
            return;
        }
        case DecKind::ParGeneric:
            execParallel(dec.raw, dec.a);
            return;
        default:
            execNonParallel(dec.raw);
            return;
    }
}

void Dsp56303::execInstruction(uint32_t op) {
    ++totalInsns;
    if (op >= 0x100000u) {
        const uint8_t hi = static_cast<uint8_t>((op >> 20) & 0xFu);
        const uint8_t mt = (hi <= 4) ? hi : ((hi <= 7) ? 5 : 8);
        execParallel(op, mt);
        return;
    }
    if ((op & 0xFE4000u) == 0x080000u) {
        execParallel(op, 0);
        return;
    }
    execNonParallel(op);
}

bool Dsp56303::step() {
    if (hi08.booting)
        return false;
    if (((omr & 0x04u) != 0u) != dataRomMapped_)
        syncDataRomOverlay();

    advanceTimers();
    (void)serviceInterrupts();
    if (halted)
        return false;

    if (inRep) {
        const DecodedOp& dec = getDecoded(pc);
        ++totalInsns;
        execDecoded(dec);
        if (lc > 1) {
            --lc;
            return true;
        }
        lc = savedLc;
        inRep = false;
        pc = (pc + 1) & kMask24;
        checkLoopEnd();
        return true;
    }

    const DecodedOp& dec = getDecoded(pc);
    pc = (pc + 1) & kMask24;
    ++totalInsns;
    execDecoded(dec);
    if (!inRep)
        checkLoopEnd();
    return true;
}

int Dsp56303::runInstructions(int maxInsns) {
    if (hi08.booting || maxInsns <= 0)
        return 0;
    if (((omr & 0x04u) != 0u) != dataRomMapped_)
        syncDataRomOverlay();

    int remaining = maxInsns;
    int executed = 0;

    const uint32_t* __restrict const pIntP = pInt.data();
    uint32_t* __restrict const xP = xInt.data();
    uint32_t* __restrict const yP = yInt.data();
    uint32_t* __restrict const extP = extRam.data();
    uint32_t* __restrict const xyP = xy;
    uint32_t* __restrict const rP = r.data();
    uint32_t* __restrict const nP = n.data();
    const uint32_t* __restrict const mP = m.data();
    DecodedOp* __restrict const cInt = pCacheInt.data();
    DecodedOp* __restrict const cExt = pCacheExt.data();

    int64_t rA = a;
    int64_t rB = b;
    uint32_t rPc = pc;
    uint32_t rSr = sr;
    uint8_t linMask = computeLinearMask();
    uint32_t laPlus1 = (rSr & SR_LF) ? ((la + 1u) & kMask24) : 0xFFFFFFFFu;
    bool irqReady = false;
    uint8_t* __restrict const extPageP = extCodePage.data();
    const DecodedOp* dec = nullptr;
    const DecodedOp* pcPtr = nullptr;
    uint32_t stopPc = 0;
    int batch = 0;
    int ran = 0;
    int timerSyncedRan = 0;

#if defined(__GNUC__) || defined(__clang__)
#define V56_INL __attribute__((always_inline))
#define V56_LIKELY(x) __builtin_expect(!!(x), 1)
#define V56_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define V56_INL
#define V56_LIKELY(x) (x)
#define V56_UNLIKELY(x) (x)
#endif

    auto syncTimers = [&]() V56_INL {
        if (ran > timerSyncedRan) {
            advanceTimersBy(static_cast<uint32_t>(ran - timerSyncedRan));
            timerSyncedRan = ran;
        }
    };
    auto syncOut = [&]() V56_INL {
        a = rA; b = rB; pc = rPc; sr = rSr;
    };
    auto syncInPeriph = [&]() V56_INL {
        irqReady = hasServiceableIrq(rSr);
        if (V56_UNLIKELY(timerRegWritten_)) {
            timerRegWritten_ = false;
            const int left = batch - ran;
            if (left > 0) {
                const uint32_t dist = cyclesToNextTimerEvent();
                if (dist < static_cast<uint32_t>(left))
                    batch = ran + static_cast<int>(dist);
            }
            stopPc = rPc;
        }
        if (V56_UNLIKELY(irqReady))
            stopPc = rPc;
    };
    auto syncIn = [&]() V56_INL {
        const uint32_t prevLa = laPlus1;
        rA = a; rB = b; rPc = pc; rSr = sr;
        linMask = computeLinearMask();
        laPlus1 = (rSr & SR_LF) ? ((la + 1u) & kMask24) : 0xFFFFFFFFu;
        syncInPeriph();
        if (V56_UNLIKELY(laPlus1 != prevLa))
            stopPc = rPc;
    };

    // Keep [&] lambdas force-inlined so hot locals stay in GPRs; the cold targets use VA_COLD_ABI (preserve_most).
    auto rdPeriphSlow = [&](uint32_t addr) V56_INL -> uint32_t {
        if (addr >= 0xFFFF82u && addr <= 0xFFFF8Fu)
            syncTimers();
        syncOut();
        const uint32_t v = readPeriph(addr);
        syncInPeriph();
        return v;
    };
    auto wrPeriphSlow = [&](uint32_t addr, uint32_t val) V56_INL {
        if (addr >= 0xFFFF82u && addr <= 0xFFFF8Fu)
            syncTimers();
        syncOut();
        writePeriph(addr, val);
        syncInPeriph();
    };
    auto rdRegSlow = [&](uint8_t idx) V56_INL -> uint32_t {
        syncOut();
        const uint32_t v = readReg(idx);
        syncIn();
        return v;
    };
    auto wrRegSlow = [&](uint8_t idx, uint32_t val) V56_INL {
        syncOut();
        writeReg(idx, val);
        syncIn();
    };
    auto aluGenericSlow = [&](uint8_t aluByte, int64_t& aOut, int64_t& bOut, bool& wA, bool& wB) V56_INL {
        syncOut();
        execParallelAlu(aluByte, aOut, bOut, wA, wB, true);
        rSr = sr;
    };

    auto rdX = [&](uint32_t addr) V56_INL -> uint32_t {
        addr &= kMask24;
        if (addr < kIntXYSize)
            return xP[addr];
        if ((addr - kExtBase) < kExtSize)
            return extP[addr - kExtBase];
        if (V56_UNLIKELY(addr >= 0xFFFF80u))
            return rdPeriphSlow(addr);
        return 0;
    };
    auto wrX = [&](uint32_t addr, uint32_t val) V56_INL {
        addr &= kMask24;
        val &= kMask24;
        if (addr < kIntXYSize) {
            if (V56_UNLIKELY(dataRomMapped_ && (addr - 0x0100u) < 0x0100u)) {
                xLowShadow_[addr - 0x0100u] = val;
                return;
            }
            xP[addr] = val;
            return;
        }
        if ((addr - kExtBase) < kExtSize) {
            const uint32_t idx = addr - kExtBase;
            extP[idx] = val;
            invalidateExtCacheAt(extPageP, cExt, compileHandler, idx);
            return;
        }
        if (V56_UNLIKELY(addr >= 0xFFFF80u)) wrPeriphSlow(addr, val);
    };
    auto rdY = [&](uint32_t addr) V56_INL -> uint32_t {
        addr &= kMask24;
        if (addr < kIntXYSize)
            return yP[addr];
        if ((addr - kExtBase) < kExtSize)
            return extP[addr - kExtBase];
        if (V56_UNLIKELY(addr >= 0xFFFF80u))
            return rdPeriphSlow(addr);
        return 0;
    };
    auto wrY = [&](uint32_t addr, uint32_t val) V56_INL {
        addr &= kMask24;
        val &= kMask24;
        if (addr < kIntXYSize) {
            if (V56_UNLIKELY(dataRomMapped_ && (addr - 0x0100u) < 0x0100u)) {
                yLowShadow_[addr - 0x0100u] = val;
                return;
            }
            yP[addr] = val;
            return;
        }
        if ((addr - kExtBase) < kExtSize) {
            const uint32_t idx = addr - kExtBase;
            extP[idx] = val;
            invalidateExtCacheAt(extPageP, cExt, compileHandler, idx);
            return;
        }
        if (V56_UNLIKELY(addr >= 0xFFFF80u)) wrPeriphSlow(addr, val);
    };
    auto modStep = [&](uint8_t reg, uint32_t cur, uint32_t mod, int32_t delta) V56_INL -> uint32_t {
        const uint32_t m16 = mod & 0xFFFFu;
        if (V56_LIKELY(m16 == 0xFFFFu))
            return (cur + static_cast<uint32_t>(delta)) & kMask24;
        if (m16 != 0u && m16 <= 0x7FFFu)
            return calcModuloAddr(cur & kMask24, m16, delta);
        const uint32_t saved = rP[reg];
        rP[reg] = cur;
        updateAddrReg(reg, delta);
        const uint32_t next = rP[reg];
        rP[reg] = saved;
        return next;
    };
    auto eaFast = [&](uint8_t eaMode) V56_INL -> uint32_t {
        const uint8_t mode = (eaMode >> 3) & 7u;
        const uint8_t reg = eaMode & 7u;
        const uint32_t addr = rP[reg];
        if (mode == 4) return addr;
        if (V56_LIKELY((linMask & (1u << reg)) != 0u)) {
            if (mode == 3) { rP[reg] = (addr + 1u) & kMask24; return addr; }
            if (mode == 1) { rP[reg] = (addr + nP[reg]) & kMask24; return addr; }
            if (mode == 2) { rP[reg] = (addr - 1u) & kMask24; return addr; }
            if (mode == 0) { rP[reg] = (addr - nP[reg]) & kMask24; return addr; }
            if (mode == 7) { const uint32_t na = (addr - 1u) & kMask24; rP[reg] = na; return na; }
            if (mode == 5) return (addr + nP[reg]) & kMask24;
        }
        const uint32_t mod = mP[reg];
        if (mode == 3) { rP[reg] = modStep(reg, addr, mod, +1); return addr; }
        if (mode == 1) { rP[reg] = modStep(reg, addr, mod, signExt24(nP[reg])); return addr; }
        if (mode == 2) { rP[reg] = modStep(reg, addr, mod, -1); return addr; }
        if (mode == 0) { rP[reg] = modStep(reg, addr, mod, -signExt24(nP[reg])); return addr; }
        if (mode == 7) { const uint32_t na = modStep(reg, addr, mod, -1); rP[reg] = na; return na; }
        if (mode == 5) return modStep(reg, addr, mod, signExt24(nP[reg]));
        return fastCalcEaNoExt(eaMode);
    };
    auto dualEaFast = [&](uint8_t eaMode) V56_INL -> uint32_t {
        const uint8_t mode = (eaMode >> 3) & 7u;
        const uint8_t reg = eaMode & 7u;
        const uint32_t addr = rP[reg];
        if (mode == 4) return addr;
        if (V56_LIKELY((linMask & (1u << reg)) != 0u)) {
            if (mode == 3) { rP[reg] = (addr + 1u) & kMask24; return addr; }
            if (mode == 2) { rP[reg] = (addr - 1u) & kMask24; return addr; }
            rP[reg] = (addr + nP[reg]) & kMask24;
            return addr;
        }
        const uint32_t mod = mP[reg];
        if (mode == 3) { rP[reg] = modStep(reg, addr, mod, +1); return addr; }
        if (mode == 2) { rP[reg] = modStep(reg, addr, mod, -1); return addr; }
        rP[reg] = modStep(reg, addr, mod, signExt24(nP[reg]));
        return addr;
    };
    auto pm4Addr = [&](bool eaFlag, uint8_t eaOrAa, bool& isImm) V56_INL -> uint32_t {
        isImm = false;
        if (!eaFlag) return eaOrAa;
        if ((eaOrAa & 0x38u) == 0x30u) {
            const uint32_t extW = (rPc < kIntPSize) ? pIntP[rPc]
                                : (((rPc - kExtBase) < kExtSize) ? extP[rPc - kExtBase] : 0u);
            rPc = (rPc + 1u) & kMask24;
            if (pcPtr) ++pcPtr;
            if (eaOrAa & 4u) isImm = true;
            return extW & kMask24;
        }
        return eaFast(eaOrAa);
    };
    auto limAcc = [&](int64_t acc) V56_INL -> uint32_t {
        if (V56_UNLIKELY((rSr & (SR_S0 | SR_S1)) != 0)) {
            if (rSr & SR_S1) acc = shl64(acc, 1u);
            if ((rSr & SR_S1) == 0) acc >>= 1;
        }
        const int64_t ext = acc >> 47;
        if (V56_UNLIKELY(ext != 0 && ext != -1)) {
            rSr |= SR_L;
            return (acc >= 0) ? 0x7FFFFFu : 0x800000u;
        }
        return static_cast<uint32_t>((acc >> 24) & kMask24);
    };
    auto rdPm8Reg = [&](uint8_t idx) V56_INL -> uint32_t {
        if (idx <= REG_Y1) return xyP[idx - REG_X0];
        return (idx == REG_A) ? limAcc(rA) : limAcc(rB);
    };
    auto wrPm8Reg = [&](uint8_t idx, uint32_t v) V56_INL {
        v &= kMask24;
        if (idx <= REG_Y1) { xyP[idx - REG_X0] = v; return; }
        if (idx == REG_A) { rA = signExt24To56(v); return; }
        rB = signExt24To56(v);
    };
    auto rdReg = [&](uint8_t idx) V56_INL -> uint32_t {
        if ((idx - REG_X0) < 4u) return xyP[idx - REG_X0];
        if ((idx - REG_R0) < 8u) return rP[idx - REG_R0];
        if (idx == REG_A)  return limAcc(rA);
        if (idx == REG_B)  return limAcc(rB);
        if (idx == REG_A1) return static_cast<uint32_t>((rA >> 24) & kMask24);
        if (idx == REG_B1) return static_cast<uint32_t>((rB >> 24) & kMask24);
        if (idx == REG_A0) return static_cast<uint32_t>(rA & kMask24);
        if (idx == REG_B0) return static_cast<uint32_t>(rB & kMask24);
        return rdRegSlow(idx);
    };
    auto wrReg = [&](uint8_t idx, uint32_t val) V56_INL {
        val &= kMask24;
        if ((idx - REG_X0) < 4u) { xyP[idx - REG_X0] = val; return; }
        if ((idx - REG_R0) < 8u) { rP[idx - REG_R0] = val; return; }
        if (idx == REG_A)  { rA = signExt24To56(val); return; }
        if (idx == REG_B)  { rB = signExt24To56(val); return; }
        if (idx == REG_A1) { rA = signExt56((rA & ~0x0000FFFFFF000000LL) | (int64_t(val) << 24)); return; }
        if (idx == REG_B1) { rB = signExt56((rB & ~0x0000FFFFFF000000LL) | (int64_t(val) << 24)); return; }
        if (idx == REG_A0) { rA = signExt56((rA & ~int64_t(kMask24)) | int64_t(val)); return; }
        if (idx == REG_B0) { rB = signExt56((rB & ~int64_t(kMask24)) | int64_t(val)); return; }
        wrRegSlow(idx, val);
    };
    auto ccrFast = [&](int64_t res56) V56_INL {
        uint32_t s = rSr & ~(SR_N | SR_Z | SR_E | SR_U | SR_V);
        if (res56 == 0) s |= SR_Z;
        if (res56 < 0)  s |= SR_N;
        int64_t v = res56;
        if (V56_UNLIKELY((s & (SR_S0 | SR_S1)) != 0)) v = (s & SR_S1) ? shl64(v, 1u) : (v >> 1);
        const int64_t ext = v >> 47;
        if (ext != 0 && ext != -1) s |= SR_E;
        const uint64_t uv = static_cast<uint64_t>(v);
        if (((uv ^ (uv << 1)) & (1ULL << 47)) == 0) s |= SR_U;
        rSr = s;
    };
    auto evalCondFast = [&](uint8_t cc) V56_INL -> bool {
        const bool c = (rSr & SR_C) != 0;
        const bool v = (rSr & SR_V) != 0;
        const bool z = (rSr & SR_Z) != 0;
        const bool nBit = (rSr & SR_N) != 0;
        const bool u = (rSr & SR_U) != 0;
        const bool e = (rSr & SR_E) != 0;
        const bool l = (rSr & SR_L) != 0;
        switch (cc & 0xFu) {
            case 0x0: return !c;
            case 0x1: return nBit == v;
            case 0x2: return !z;
            case 0x3: return !nBit;
            case 0x4: return !(z || (!u && !e));
            case 0x5: return !e;
            case 0x6: return !l;
            case 0x7: return !z && (nBit == v);
            case 0x8: return c;
            case 0x9: return nBit != v;
            case 0xA: return z;
            case 0xB: return nBit;
            case 0xC: return z || (!u && !e);
            case 0xD: return e;
            case 0xE: return l;
            default:  return z || (nBit != v);
        }
    };
    auto aluMpyInline = [&](uint8_t meta, bool updateFlags, int64_t& aOut, int64_t& bOut, bool& wA, bool& wB) V56_INL {
        const int64_t v1 = signExt24(xyP[(meta >> 4) & 3u]);
        const int64_t v2 = signExt24(xyP[(meta >> 6) & 3u]);
        int64_t prod = shl64(v1 * v2, 1u);
        if (meta & 2u) prod = -prod;
        const int dIdx = meta & 1;
        int64_t res = (meta & 8u) ? ((dIdx == 0 ? rA : rB) + prod) : prod;
        if (meta & 4u) res = roundAcc56(res, rSr);
        const int64_t res56 = signExt56(res);
        if (dIdx == 0) { aOut = res56; wA = true; }
        if (dIdx != 0) { bOut = res56; wB = true; }
        if (updateFlags) {
            ccrFast(res56);
            if (res != res56) rSr |= (SR_V | SR_L);
            return;
        }
        if (res != res56) rSr |= SR_L;
    };
    auto aluInline = [&](const DecodedOp& opDec, int64_t& aOut, int64_t& bOut, bool& wA, bool& wB) V56_INL {
        wA = false;
        wB = false;
        switch (opDec.aluKind) {
            case AluKind::Nop: return;
            case AluKind::Mpy: aluMpyInline(opDec.aluMeta, opDec.needCcr != 0 || rPc == laPlus1, aOut, bOut, wA, wB); return;
            case AluKind::AddSubAcc: {
                const int dIdx = opDec.aluMeta & 1;
                const int64_t src = (dIdx == 0) ? rB : rA;
                const int64_t dst = (dIdx == 0) ? rA : rB;
                const bool isSub = (opDec.aluMeta & 2u) != 0;
                const int64_t res = isSub ? (dst - src) : (dst + src);
                const int64_t res56 = signExt56(res);
                if (dIdx == 0) { aOut = res56; wA = true; }
                if (dIdx != 0) { bOut = res56; wB = true; }
                if (opDec.needCcr != 0 || rPc == laPlus1) {
                    ccrFast(res56);
                    const bool carry = isSub ? (static_cast<uint64_t>(dst & 0x00FFFFFFFFFFFFFFLL) < static_cast<uint64_t>(src & 0x00FFFFFFFFFFFFFFLL))
                                             : ((((static_cast<uint64_t>(dst & 0x00FFFFFFFFFFFFFFLL) + static_cast<uint64_t>(src & 0x00FFFFFFFFFFFFFFLL)) >> 56) & 1ULL) != 0);
                    rSr = carry ? (rSr | SR_C) : (rSr & ~SR_C);
                    if (res != res56) rSr |= (SR_V | SR_L);
                    return;
                }
                if (res != res56) rSr |= SR_L;
                return;
            }
            case AluKind::AddSubXy: {
                const int dIdx = opDec.aluMeta & 1;
                const int64_t src = signExt24To56(xyP[(opDec.aluMeta >> 4) & 3u]);
                const int64_t dst = (dIdx == 0) ? rA : rB;
                const bool isSub = (opDec.aluMeta & 2u) != 0;
                const bool isCmp = (opDec.aluMeta & 8u) != 0;
                const int64_t res = isSub ? (dst - src) : (dst + src);
                const int64_t res56 = signExt56(res);
                if (!isCmp) {
                    if (dIdx == 0) { aOut = res56; wA = true; }
                    if (dIdx != 0) { bOut = res56; wB = true; }
                }
                if (opDec.needCcr != 0 || rPc == laPlus1) {
                    ccrFast(res56);
                    const bool carry = isSub ? (static_cast<uint64_t>(dst & 0x00FFFFFFFFFFFFFFLL) < static_cast<uint64_t>(src & 0x00FFFFFFFFFFFFFFLL))
                                             : ((((static_cast<uint64_t>(dst & 0x00FFFFFFFFFFFFFFLL) + static_cast<uint64_t>(src & 0x00FFFFFFFFFFFFFFLL)) >> 56) & 1ULL) != 0);
                    rSr = carry ? (rSr | SR_C) : (rSr & ~SR_C);
                    if (res != res56) rSr |= (SR_V | SR_L);
                    return;
                }
                if (V56_UNLIKELY(res != res56)) rSr |= SR_L;
                return;
            }
            case AluKind::TfrAcc: {
                const int dIdx = opDec.aluMeta & 1;
                const int64_t src = (dIdx == 0) ? rB : rA;
                if (dIdx == 0) { aOut = src; wA = true; }
                if (dIdx != 0) { bOut = src; wB = true; }
                return;
            }
            case AluKind::TfrXy: {
                const int dIdx = opDec.aluMeta & 1;
                const int64_t src = signExt24To56(xyP[(opDec.aluMeta >> 4) & 3u]);
                if (dIdx == 0) { aOut = src; wA = true; }
                if (dIdx != 0) { bOut = src; wB = true; }
                return;
            }
            case AluKind::Clr: {
                const int dIdx = opDec.aluMeta & 1;
                if (dIdx == 0) { aOut = 0; wA = true; }
                if (dIdx != 0) { bOut = 0; wB = true; }
                if (opDec.needCcr != 0 || rPc == laPlus1)
                    rSr = (rSr & ~(SR_N | SR_E | SR_V)) | SR_Z | SR_U;
                return;
            }
            case AluKind::Shift1: {
                const int dIdx = opDec.aluMeta & 1;
                const int64_t dst = (dIdx == 0) ? rA : rB;
                const bool isLeft = (opDec.aluMeta & 2u) != 0;
                const int64_t res56 = isLeft ? signExt56(shl64(dst, 1u)) : (dst >> 1);
                if (dIdx == 0) { aOut = res56; wA = true; }
                if (dIdx != 0) { bOut = res56; wB = true; }
                if (opDec.needCcr != 0 || rPc == laPlus1) {
                    ccrFast(res56);
                    const bool carry = isLeft ? (((dst >> 55) & 1LL) != 0) : ((dst & 1LL) != 0);
                    rSr = carry ? (rSr | SR_C) : (rSr & ~SR_C);
                    if (isLeft && (((dst >> 55) ^ (dst >> 54)) & 1LL)) rSr |= (SR_V | SR_L);
                    return;
                }
                if (isLeft && (((dst >> 55) ^ (dst >> 54)) & 1LL)) rSr |= SR_L;
                return;
            }
            case AluKind::Tst: {
                const int64_t dst = (opDec.aluMeta & 1) ? rB : rA;
                if (opDec.needCcr != 0 || rPc == laPlus1)
                    ccrFast(dst);
                return;
            }
            case AluKind::Rnd: {
                const int dIdx = opDec.aluMeta & 1;
                const int64_t res = roundAcc56((dIdx == 0) ? rA : rB, rSr);
                const int64_t res56 = signExt56(res);
                if (dIdx == 0) { aOut = res56; wA = true; }
                if (dIdx != 0) { bOut = res56; wB = true; }
                if (opDec.needCcr != 0 || rPc == laPlus1) {
                    ccrFast(res56);
                    if (res != res56) rSr |= (SR_V | SR_L);
                    return;
                }
                if (V56_UNLIKELY(res != res56)) rSr |= SR_L;
                return;
            }
            default: {
                aluGenericSlow(opDec.aluByte, aOut, bOut, wA, wB);
                return;
            }
        }
    };
#undef V56_INL
#undef V56_LIKELY
#undef V56_UNLIKELY

#if defined(__GNUC__) || defined(__clang__)
    static void* const kDispatch[] = {
        &&L_Fallback,       // Uncompiled
        &&L_FastPm4RdX,
        &&L_FastPm4WrX,
        &&L_FastPm4RdY,
        &&L_FastPm4WrY,
        &&L_FastPm4Mpy,
        &&L_FastPm8NoAlu,
        &&L_FastPm8Mpy,
        &&L_FastPm2RegNoAlu,
        &&L_FastAluMpy,
        &&L_ParNone,
        &&L_ParPm4Single,
        &&L_ParPm8Dual,
        &&L_ParPm1,
        &&L_ParPm2Reg,
        &&L_ParPm2Imm,
        &&L_ParPm2Ea,
        &&L_ParIfcc,
        &&L_ParLMove,
        &&L_ParGeneric,
        &&L_Nop,
        &&L_Rts,
        &&L_Rti,
        &&L_Jmp12,
        &&L_Jsr12,
        &&L_Jcc12,
        &&L_BraShort,
        &&L_BccShort,
        &&L_LuaOff7,
        &&L_MulShift,
        &&L_Tcc,
        &&L_AslAsrImm,
        &&L_Fallback,       // Normf
        &&L_MoveRnDisp,
        &&L_Fallback,       // DoImm
        &&L_Fallback,       // Mpyi
        &&L_Fallback,       // Extractu
        &&L_BitOpReg,
        &&L_JBitReg,
        &&L_JmpJsrLong,
        &&L_MoveRnLongDisp,
        &&L_Fallback        // NonParFallback
    };
#endif

    while (remaining > 0) {
        batch = 0;
        ran = 0;
        timerSyncedRan = 0;
        timerRegWritten_ = false;
        int irqCount = 0;
        while (hasServiceableIrq(rSr) && irqCount < 16) {
            syncOut();
            const bool serviced = serviceInterrupts();
            syncIn();
            if (!serviced)
                break;
            ++irqCount;
        }
        timerRegWritten_ = false;

        const uint32_t timerDist = cyclesToNextTimerEvent();
        batch = (static_cast<uint32_t>(remaining) < timerDist)
              ? remaining
              : static_cast<int>(timerDist);
        if (batch <= 0)
            batch = 1;

        if (halted) {
            advanceTimersBy(static_cast<uint32_t>(batch));
            remaining -= batch;
            continue;
        }

        irqReady = false;

#if defined(__GNUC__) || defined(__clang__)
        static const DecodedOp kNopSlot{ &&L_Nop, 0, DecKind::Nop, AluKind::Nop, 0, 0, 0, 0, 0, 0 };
        if (!compileHandler) {
            compileHandler = &&L_Compile;
            for (auto& s : pCacheInt)
                if (!s.handler) s.handler = &&L_Compile;
            for (auto& s : pCacheExt)
                if (!s.handler) s.handler = &&L_Compile;
        }

        auto syncSeg = [&]() __attribute__((always_inline)) {
            uint32_t segEnd = rPc;
            pcPtr = &kNopSlot;
            if (rPc < kIntPSize) {
                pcPtr = cInt + rPc;
                segEnd = kIntPSize;
            }
            if ((rPc - kExtBase) < kExtSize) {
                pcPtr = cExt + (rPc - kExtBase);
                segEnd = kExtBase + kExtSize;
            }
            const int left = batch - ran;
            const uint32_t budgetEnd = (left > 0) ? (rPc + static_cast<uint32_t>(left)) : rPc;
            stopPc = segEnd;
            if (budgetEnd < stopPc) stopPc = budgetEnd;
            if (laPlus1 >= rPc && laPlus1 < stopPc) stopPc = laPlus1;
        };

#define V56_DISPATCH() \
    do { \
        if (__builtin_expect(rPc >= stopPc, 0)) goto L_Boundary; \
        dec = pcPtr++; \
        ++rPc; \
        ++ran; \
        void* v56Target = dec->handler; \
        __asm__ volatile("" : "+r"(v56Target)); \
        goto *v56Target; \
    } while (0)

#define V56_END_OP() V56_DISPATCH()

#define V56_BRANCH_END() \
    do { \
        if (rPc == laPlus1 && !inRep) { syncOut(); checkLoopEnd(); syncIn(); } \
        if (__builtin_expect(ran >= batch || halted || irqReady, 0)) goto L_BatchEnd; \
        syncSeg(); \
        V56_DISPATCH(); \
    } while (0)

        syncSeg();
        if (inRep) goto L_RepStep;
        V56_DISPATCH();

        L_Compile: {
            const uint32_t opPc = (rPc - 1u) & kMask24;
            DecodedOp* slot = nullptr;
            if (opPc < kIntPSize) {
                slot = cInt + opPc;
                decodeWord(pInt[opPc] & kMask24, *slot);
                slot->handler = kDispatch[static_cast<size_t>(slot->kind)];
            }
            if (!slot && (opPc - kExtBase) < kExtSize) {
                const uint32_t idx = opPc - kExtBase;
                slot = cExt + idx;
                decodeWord(extP[idx] & kMask24, *slot);
                slot->handler = kDispatch[static_cast<size_t>(slot->kind)];
                extPageP[idx >> 8] = 1;
            }
            if (slot) {
                // Skip dead CCR flag writes when the immediately following single-word instruction
                // unconditionally overwrites N/Z/E/U/V (and C when applicable).
                slot->needCcr = 1;
                const bool isPm4NoExt = ((slot->kind == DecKind::FastPm4Mpy ||
                                          slot->kind == DecKind::ParPm4Single) &&
                                         (!(slot->c & 1u) || (slot->b & 0x38u) != 0x30u));
                const bool isSingleWord = (isPm4NoExt ||
                                           slot->kind == DecKind::FastAluMpy ||
                                           slot->kind == DecKind::FastPm8Mpy ||
                                           slot->kind == DecKind::ParNone ||
                                           slot->kind == DecKind::ParPm8Dual ||
                                           slot->kind == DecKind::ParPm2Reg ||
                                           slot->kind == DecKind::ParPm2Imm ||
                                           slot->kind == DecKind::ParPm2Ea);
                if (isSingleWord) {
                    const uint32_t nxtPc = (opPc + 1u) & kMask24;
                    const uint32_t nxtW = (nxtPc < kIntPSize) ? pInt[nxtPc]
                                        : (((nxtPc - kExtBase) < kExtSize) ? extP[nxtPc - kExtBase] : 0u);
                    if (nxtW >= 0x100000u) {
                        DecodedOp tmp{};
                        decodeWord(nxtW & kMask24, tmp);
                        const bool killsC = (tmp.aluKind == AluKind::AddSubAcc ||
                                             tmp.aluKind == AluKind::AddSubXy ||
                                             tmp.aluKind == AluKind::Shift1);
                        const bool killsNzeuv = killsC || tmp.aluKind == AluKind::Mpy ||
                                                tmp.aluKind == AluKind::Clr ||
                                                tmp.aluKind == AluKind::Tst ||
                                                tmp.aluKind == AluKind::Rnd;
                        if (tmp.kind != DecKind::ParIfcc) {
                            const bool writesNzeuv = (slot->aluKind == AluKind::Mpy ||
                                                      slot->aluKind == AluKind::Clr ||
                                                      slot->aluKind == AluKind::Tst ||
                                                      slot->aluKind == AluKind::Rnd);
                            const bool writesC = (slot->aluKind == AluKind::AddSubAcc ||
                                                  slot->aluKind == AluKind::AddSubXy ||
                                                  slot->aluKind == AluKind::Shift1);
                            if ((writesNzeuv && killsNzeuv) || (writesC && killsC))
                                slot->needCcr = 0;
                        }
                    }
                }
            }
            dec = slot ? slot : &kNopSlot;
            goto *(dec->handler);
        }

        L_Boundary: {
            if (rPc == laPlus1 && !inRep) {
                const bool keepLoop = ((rSr & (SR_LF | SR_FV)) == SR_LF) && (lc > 1u);
                if (keepLoop) {
                    --lc;
                    rPc = stackH[(sp - 1u) & 15u];
                }
                if (!keepLoop) {
                    syncOut();
                    checkLoopEnd();
                    syncIn();
                }
            }
            if (ran >= batch || halted || irqReady)
                goto L_BatchEnd;
            if (inRep)
                goto L_RepStep;
            if (rPc >= kIntPSize && (rPc - kExtBase) >= kExtSize) {
                rPc = (rPc + 1u) & kMask24;
                ++ran;
                if (ran >= batch)
                    goto L_BatchEnd;
            }
            syncSeg();
            if (rPc >= stopPc)
                goto L_BatchEnd;
            V56_DISPATCH();
        }

        L_RepStep: {
            if (__builtin_expect(ran >= batch || halted, 0)) goto L_BatchEnd;
            ++ran;
            syncTimers();
            syncOut();
            const DecodedOp& rDec = getDecoded(rPc);
            execDecoded(rDec);
            if (lc > 1) {
                --lc;
                syncIn();
                goto L_RepStep;
            }
            lc = savedLc;
            inRep = false;
            pc = (pc + 1u) & kMask24;
            if ((sr & SR_LF) != 0 && pc == ((la + 1u) & kMask24))
                checkLoopEnd();
            syncIn();
            V56_BRANCH_END();
        }

        L_Nop:
            V56_END_OP();

        L_FastPm4RdX: {
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            wrReg(dec->a, isImm ? addr : rdX(addr));
            V56_END_OP();
        }
        L_FastPm4WrX: {
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            wrX(addr, rdReg(dec->a));
            V56_END_OP();
        }
        L_FastPm4RdY: {
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            wrReg(dec->a, isImm ? addr : rdY(addr));
            V56_END_OP();
        }
        L_FastPm4WrY: {
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            wrY(addr, rdReg(dec->a));
            V56_END_OP();
        }
        L_FastPm4Mpy: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluMpyInline(dec->aluMeta, dec->needCcr != 0 || rPc == laPlus1, aOut, bOut, wA, wB);
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            const bool isRead = (dec->c & 2u) != 0;
            const bool isY = (dec->c & 4u) != 0;
            bool mA = false, mB = false;
            if (isRead) {
                const uint32_t v = isImm ? addr : (isY ? rdY(addr) : rdX(addr));
                wrReg(dec->a, v);
                if (isAccReg(dec->a, 0)) mA = true;
                if (isAccReg(dec->a, 1)) mB = true;
            }
            if (!isRead) {
                const uint32_t v = rdReg(dec->a);
                if (isY) wrY(addr, v);
                if (!isY) wrX(addr, v);
            }
            if (wA && !mA) rA = aOut;
            if (wB && !mB) rB = bOut;
            V56_END_OP();
        }
        L_FastPm8NoAlu: {
            const uint32_t a1 = dualEaFast(dec->c);
            const uint32_t a2 = dualEaFast(dec->d & 0x3Fu);
            const uint8_t dir = dec->d & 0xC0u;
            if (__builtin_expect(dir == 0xC0u && dec->a <= REG_Y1 && dec->b <= REG_Y1, 1)) {
                xyP[dec->a - REG_X0] = rdX(a1) & kMask24;
                xyP[dec->b - REG_X0] = rdY(a2) & kMask24;
                V56_END_OP();
            }
            const bool rx = (dir & 0x40u) != 0;
            const bool ry = (dir & 0x80u) != 0;
            const uint32_t vx = rx ? rdX(a1) : rdPm8Reg(dec->a);
            const uint32_t vy = ry ? rdY(a2) : rdPm8Reg(dec->b);
            if (rx) wrPm8Reg(dec->a, vx);
            if (!rx) wrX(a1, vx);
            if (ry) wrPm8Reg(dec->b, vy);
            if (!ry) wrY(a2, vy);
            V56_END_OP();
        }
        L_FastPm8Mpy: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluMpyInline(dec->aluMeta, dec->needCcr != 0 || rPc == laPlus1, aOut, bOut, wA, wB);
            const uint32_t a1 = dualEaFast(dec->c);
            const uint32_t a2 = dualEaFast(dec->d & 0x3Fu);
            const uint8_t dir = dec->d & 0xC0u;
            if (__builtin_expect(dir == 0xC0u && dec->a <= REG_Y1 && dec->b <= REG_Y1, 1)) {
                xyP[dec->a - REG_X0] = rdX(a1) & kMask24;
                xyP[dec->b - REG_X0] = rdY(a2) & kMask24;
                if (wA) rA = aOut;
                if (wB) rB = bOut;
                V56_END_OP();
            }
            const bool rx = (dir & 0x40u) != 0;
            const bool ry = (dir & 0x80u) != 0;
            const uint32_t vx = rx ? rdX(a1) : rdPm8Reg(dec->a);
            const uint32_t vy = ry ? rdY(a2) : rdPm8Reg(dec->b);
            bool mA = false, mB = false;
            if (rx) { wrPm8Reg(dec->a, vx); if (dec->a == REG_A) mA = true; if (dec->a == REG_B) mB = true; }
            if (!rx) wrX(a1, vx);
            if (ry) { wrPm8Reg(dec->b, vy); if (dec->b == REG_A) mA = true; if (dec->b == REG_B) mB = true; }
            if (!ry) wrY(a2, vy);
            if (wA && !mA) rA = aOut;
            if (wB && !mB) rB = bOut;
            V56_END_OP();
        }
        L_FastPm2RegNoAlu: {
            wrReg(dec->b, rdReg(dec->a));
            V56_END_OP();
        }
        L_FastAluMpy: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluMpyInline(dec->aluMeta, dec->needCcr != 0 || rPc == laPlus1, aOut, bOut, wA, wB);
            if (wA) rA = aOut;
            if (wB) rB = bOut;
            V56_END_OP();
        }
        L_ParNone: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            if (wA) rA = aOut;
            if (wB) rB = bOut;
            V56_END_OP();
        }
        L_ParPm4Single: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            const bool isRead = (dec->c & 2u) != 0;
            const bool isY = (dec->c & 4u) != 0;
            bool mA = false, mB = false;
            if (isRead) {
                const uint32_t v = isImm ? addr : (isY ? rdY(addr) : rdX(addr));
                wrReg(dec->a, v);
                if (isAccReg(dec->a, 0)) mA = true;
                if (isAccReg(dec->a, 1)) mB = true;
            }
            if (!isRead) {
                const uint32_t v = rdReg(dec->a);
                if (isY) wrY(addr, v);
                if (!isY) wrX(addr, v);
            }
            if (wA && !mA) rA = aOut;
            if (wB && !mB) rB = bOut;
            V56_END_OP();
        }
        L_ParPm8Dual: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            const uint32_t a1 = dualEaFast(dec->c);
            const uint32_t a2 = dualEaFast(dec->d & 0x3Fu);
            const uint8_t dir = dec->d & 0xC0u;
            if (__builtin_expect(dir == 0xC0u && dec->a <= REG_Y1 && dec->b <= REG_Y1, 1)) {
                xyP[dec->a - REG_X0] = rdX(a1) & kMask24;
                xyP[dec->b - REG_X0] = rdY(a2) & kMask24;
                if (wA) rA = aOut;
                if (wB) rB = bOut;
                V56_END_OP();
            }
            const bool rx = (dir & 0x40u) != 0;
            const bool ry = (dir & 0x80u) != 0;
            const uint32_t vx = rx ? rdX(a1) : rdPm8Reg(dec->a);
            const uint32_t vy = ry ? rdY(a2) : rdPm8Reg(dec->b);
            bool mA = false, mB = false;
            if (rx) { wrPm8Reg(dec->a, vx); if (dec->a == REG_A) mA = true; if (dec->a == REG_B) mB = true; }
            if (!rx) wrX(a1, vx);
            if (ry) { wrPm8Reg(dec->b, vy); if (dec->b == REG_A) mA = true; if (dec->b == REG_B) mB = true; }
            if (!ry) wrY(a2, vy);
            if (wA && !mA) rA = aOut;
            if (wB && !mB) rB = bOut;
            V56_END_OP();
        }
        L_ParPm1: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            const uint32_t op = dec->raw;
            const uint8_t memspace = static_cast<uint8_t>((op >> 14) & 1u);
            const bool isRead = ((op >> 15) & 1u) != 0;
            const uint8_t eaMode = static_cast<uint8_t>((op >> 8) & 0x3Fu);
            bool isImm = false;
            const uint32_t addr = pm4Addr(true, eaMode, isImm);
            bool mA = false, mB = false;
            if (memspace == 1) {
                static constexpr uint8_t kD2[4] = { REG_Y0, REG_Y1, REG_A, REG_B };
                const uint8_t d2 = kD2[(op >> 16) & 3u];
                const uint8_t s1 = static_cast<uint8_t>(REG_A + ((op >> 19) & 1u));
                const uint8_t d1 = static_cast<uint8_t>(REG_X0 + ((op >> 18) & 1u));
                const uint32_t vS1 = rdReg(s1);
                if (isRead) {
                    const uint32_t vMem = isImm ? addr : rdY(addr);
                    wrReg(d1, vS1);
                    wrReg(d2, vMem);
                    if (d2 == REG_A) mA = true;
                    if (d2 == REG_B) mB = true;
                }
                if (!isRead) {
                    const uint32_t vD2 = rdReg(d2);
                    wrReg(d1, vS1);
                    wrY(addr, vD2);
                }
            }
            if (memspace == 0) {
                static constexpr uint8_t kD1[4] = { REG_X0, REG_X1, REG_A, REG_B };
                const uint8_t d1 = kD1[(op >> 18) & 3u];
                const uint8_t s2 = static_cast<uint8_t>(REG_A + ((op >> 17) & 1u));
                const uint8_t d2 = static_cast<uint8_t>(REG_Y0 + ((op >> 16) & 1u));
                const uint32_t vS2 = rdReg(s2);
                if (isRead) {
                    const uint32_t vMem = isImm ? addr : rdX(addr);
                    wrReg(d1, vMem);
                    wrReg(d2, vS2);
                    if (d1 == REG_A) mA = true;
                    if (d1 == REG_B) mB = true;
                }
                if (!isRead) {
                    const uint32_t vD1 = rdReg(d1);
                    wrX(addr, vD1);
                    wrReg(d2, vS2);
                }
            }
            if (wA && !mA) rA = aOut;
            if (wB && !mB) rB = bOut;
            V56_END_OP();
        }
        L_ParPm2Reg: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            wrReg(dec->b, rdReg(dec->a));
            if (wA && !isAccReg(dec->b, 0)) rA = aOut;
            if (wB && !isAccReg(dec->b, 1)) rB = bOut;
            V56_END_OP();
        }
        L_ParPm2Imm: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            const bool shiftLeft = (dec->a >= REG_X0 && dec->a <= REG_Y1) ||
                                   dec->a == REG_A || dec->a == REG_B;
            wrReg(dec->a, shiftLeft ? (uint32_t(dec->b) << 16) : uint32_t(dec->b));
            if (wA && !isAccReg(dec->a, 0)) rA = aOut;
            if (wB && !isAccReg(dec->a, 1)) rB = bOut;
            V56_END_OP();
        }
        L_ParPm2Ea: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            (void)eaFast(dec->a);
            if (wA) rA = aOut;
            if (wB) rB = bOut;
            V56_END_OP();
        }
        L_ParIfcc: {
            if (evalCondFast(dec->a)) {
                int64_t aOut = rA, bOut = rB;
                bool wA = false, wB = false;
                const uint32_t savedSr = rSr;
                aluInline(*dec, aOut, bOut, wA, wB);
                if (!dec->b) rSr = savedSr;
                if (wA) rA = aOut;
                if (wB) rB = bOut;
            }
            V56_END_OP();
        }
        L_ParLMove: {
            int64_t aOut = rA, bOut = rB;
            bool wA = false, wB = false;
            aluInline(*dec, aOut, bOut, wA, wB);
            bool isImm = false;
            const uint32_t addr = pm4Addr(dec->c & 1u, dec->b, isImm);
            bool mA = false, mB = false;
            if (dec->c & 2u) {
                const uint32_t vx = rdX(addr), vy = rdY(addr);
                switch (dec->a) {
                    case 0: rA = signExt56((rA & 0xFF000000000000LL) | (int64_t(vx) << 24) | int64_t(vy)); mA = true; break;
                    case 1: rB = signExt56((rB & 0xFF000000000000LL) | (int64_t(vx) << 24) | int64_t(vy)); mB = true; break;
                    case 2: xyP[1] = vx; xyP[0] = vy; break;
                    case 3: xyP[3] = vx; xyP[2] = vy; break;
                    case 4: rA = signExt56(signExt24To56(vx) | int64_t(vy)); mA = true; break;
                    case 5: rB = signExt56(signExt24To56(vx) | int64_t(vy)); mB = true; break;
                    case 6: rA = signExt24To56(vx); rB = signExt24To56(vy); mA = mB = true; break;
                    default: rB = signExt24To56(vx); rA = signExt24To56(vy); mA = mB = true; break;
                }
            } else {
                uint32_t vx = 0, vy = 0;
                switch (dec->a) {
                    case 0: vx = static_cast<uint32_t>((rA >> 24) & kMask24); vy = static_cast<uint32_t>(rA & kMask24); break;
                    case 1: vx = static_cast<uint32_t>((rB >> 24) & kMask24); vy = static_cast<uint32_t>(rB & kMask24); break;
                    case 2: vx = xyP[1]; vy = xyP[0]; break;
                    case 3: vx = xyP[3]; vy = xyP[2]; break;
                    case 4: sr = rSr; fastReadAcc48Limited(rA, vx, vy); rSr = sr; break;
                    case 5: sr = rSr; fastReadAcc48Limited(rB, vx, vy); rSr = sr; break;
                    case 6: vx = limAcc(rA); vy = limAcc(rB); break;
                    default: vx = limAcc(rB); vy = limAcc(rA); break;
                }
                wrX(addr, vx); wrY(addr, vy);
            }
            if (wA && !mA) rA = aOut;
            if (wB && !mB) rB = bOut;
            V56_END_OP();
        }
        L_ParGeneric: {
            syncTimers(); syncOut(); execParallel(dec->raw, dec->a); syncIn();
            V56_BRANCH_END();
        }
        L_Rts: {
            uint32_t retPc = 0, d = 0;
            popStack(retPc, d);
            rPc = retPc;
            V56_BRANCH_END();
        }
        L_Rti: {
            uint32_t retPc = 0, retSr = 0;
            popStack(retPc, retSr);
            rPc = retPc;
            rSr = retSr & 0xFBEFFFu;
            laPlus1 = (rSr & SR_LF) ? ((la + 1u) & kMask24) : 0xFFFFFFFFu;
            irqReady = hasServiceableIrq(rSr);
            V56_BRANCH_END();
        }
        L_Jmp12:
            rPc = dec->raw & 0xFFFu;
            V56_BRANCH_END();
        L_Jsr12:
            pushStack(rPc, rSr);
            rPc = dec->raw & 0xFFFu;
            V56_BRANCH_END();
        L_Jcc12:
            if (evalCondFast(dec->a)) rPc = dec->raw & 0xFFFu;
            V56_BRANCH_END();
        L_BraShort: {
            int32_t rel = static_cast<int32_t>(((dec->raw >> 1) & 0x1E0u) | (dec->raw & 0x1Fu));
            if (rel & 0x100) rel |= ~0x1FF;
            rPc = static_cast<uint32_t>((rPc - 1u) + rel) & kMask24;
            V56_BRANCH_END();
        }
        L_BccShort: {
            if (evalCondFast(dec->a)) {
                int32_t rel = static_cast<int32_t>(((dec->raw >> 1) & 0x1E0u) | (dec->raw & 0x1Fu));
                if (rel & 0x100) rel |= ~0x1FF;
                rPc = static_cast<uint32_t>((rPc - 1u) + rel) & kMask24;
            }
            V56_BRANCH_END();
        }
        L_LuaOff7: {
            int32_t off7 = static_cast<int32_t>(dec->c);
            if (off7 & 0x40) off7 -= 128;
            const uint8_t rn = dec->a;
            const uint32_t res = modStep(rn, rP[rn], mP[rn], off7);
            if (dec->b & 8u) nP[dec->b & 7u] = res;
            if ((dec->b & 8u) == 0) rP[dec->b & 7u] = res;
            V56_END_OP();
        }
        L_MulShift: {
            const uint8_t shift = dec->a;
            const int64_t sVal = signExt24(xyP[dec->b & 3u]);
            int64_t prod = (shift <= 24) ? shl64(sVal, 24u - shift) : (sVal >> (shift - 24));
            if (dec->c & 4u) prod = -prod;
            const int dIdx = (dec->c >> 3) & 1;
            const uint8_t kind = dec->c & 3u;
            int64_t res = (kind >= 2) ? ((dIdx == 0 ? rA : rB) + prod) : prod;
            if (kind == 1 || kind == 3) res = roundAcc56(res, rSr);
            const int64_t res56 = signExt56(res);
            if (dIdx == 0) rA = res56;
            if (dIdx != 0) rB = res56;
            ccrFast(res56);
            if (res != res56) rSr |= (SR_V | SR_L);
            V56_END_OP();
        }
        L_Tcc: {
            if (evalCondFast(dec->a)) {
                if ((dec->c & 2u) == 0) {
                    const uint8_t s1 = kTccPairs[dec->b][0];
                    const uint8_t d1 = kTccPairs[dec->b][1];
                    if (s1 && d1) {
                        if (s1 == REG_A && d1 == REG_B) rB = rA;
                        if (s1 == REG_B && d1 == REG_A) rA = rB;
                        if (!(s1 == REG_A && d1 == REG_B) && !(s1 == REG_B && d1 == REG_A))
                            wrReg(d1, rdReg(s1));
                    }
                }
                if (dec->c != 0)
                    rP[dec->raw & 7u] = rP[(dec->raw >> 8) & 7u];
            }
            V56_END_OP();
        }
        L_AslAsrImm: {
            const uint8_t sh = dec->a;
            const bool isRight = (dec->b & 1u) == 0;
            const int sIdx = (dec->b >> 1) & 1;
            const int dIdx = (dec->b >> 2) & 1;
            const int64_t val = (sIdx == 0) ? rA : rB;
            int64_t res = val;
            bool carry = false, ovf = false;
            if (sh > 0 && !isRight) {
                if (sh >= 56) { carry = (sh == 56) && ((val & 1LL) != 0); ovf = (val != 0); res = 0; }
                if (sh < 56) {
                    carry = ((val >> (56 - sh)) & 1LL) != 0;
                    const int64_t sb = val >> (55 - sh);
                    ovf = (sb != 0 && sb != -1);
                    res = signExt56(shl64(val, sh));
                }
            }
            if (sh > 0 && isRight) {
                if (sh >= 56) { carry = (val < 0); res = (val < 0) ? -1LL : 0LL; }
                if (sh < 56) { carry = ((val >> (sh - 1)) & 1LL) != 0; res = val >> sh; }
            }
            if (dIdx == 0) rA = res;
            if (dIdx != 0) rB = res;
            ccrFast(res);
            rSr = carry ? (rSr | SR_C) : (rSr & ~SR_C);
            if (ovf) rSr |= (SR_V | SR_L);
            V56_END_OP();
        }
        L_MoveRnDisp: {
            int32_t off7 = static_cast<int32_t>(dec->c);
            if (off7 & 0x40) off7 -= 128;
            const uint8_t rn = dec->a;
            const uint32_t addr = modStep(rn, rP[rn], mP[rn], off7);
            if (dec->d & 1u) {
                wrReg(dec->b, (dec->d & 2u) ? rdY(addr) : rdX(addr));
            }
            if ((dec->d & 1u) == 0) {
                const uint32_t v = rdReg(dec->b);
                if (dec->d & 2u) wrY(addr, v);
                if ((dec->d & 2u) == 0) wrX(addr, v);
            }
            V56_END_OP();
        }
        L_BitOpReg: {
            const uint32_t bitMask = 1u << dec->b;
            const uint8_t reg = dec->a;
            const uint32_t v = (reg == REG_SR) ? (rSr & 0xFBEFFFu) : rdReg(reg);
            const bool oldBit = (v & bitMask) != 0u;
            rSr = oldBit ? (rSr | SR_C) : (rSr & ~SR_C);
            if (dec->c != 3u) {
                const uint32_t base = (reg == REG_SR) ? rSr : v;
                const uint32_t nv = applyBitOp(base, bitMask, dec->c);
                if (reg == REG_SR) {
                    const uint32_t prevLa = laPlus1;
                    rSr = nv & 0xFBEFFFu;
                    laPlus1 = (rSr & SR_LF) ? ((la + 1u) & kMask24) : 0xFFFFFFFFu;
                    irqReady = hasServiceableIrq(rSr);
                    if (irqReady || laPlus1 != prevLa) stopPc = rPc;
                    V56_END_OP();
                }
                wrReg(reg, nv);
            }
            V56_END_OP();
        }
        L_JBitReg: {
            const uint32_t target = (rPc < kIntPSize) ? pIntP[rPc]
                                  : (((rPc - kExtBase) < kExtSize) ? extP[rPc - kExtBase] : 0u);
            rPc = (rPc + 1u) & kMask24;
            const uint32_t v = (dec->a == REG_SR) ? rSr : rdReg(dec->a);
            const bool isSet = (dec->c & 1u) != 0;
            if (((v & (1u << dec->b)) != 0) == isSet) {
                if (dec->c & 2u) pushStack(rPc, rSr);
                rPc = target & kMask24;
            }
            V56_BRANCH_END();
        }
        L_JmpJsrLong: {
            const uint32_t target = (rPc < kIntPSize) ? pIntP[rPc]
                                  : (((rPc - kExtBase) < kExtSize) ? extP[rPc - kExtBase] : 0u);
            rPc = (rPc + 1u) & kMask24;
            const bool isCond = (dec->b & 2u) != 0;
            if (!isCond || evalCondFast(dec->a)) {
                if (dec->b & 1u) pushStack(rPc, rSr);
                rPc = target & kMask24;
            }
            V56_BRANCH_END();
        }
        L_MoveRnLongDisp: {
            const uint32_t rawDisp = (rPc < kIntPSize) ? pIntP[rPc]
                                   : (((rPc - kExtBase) < kExtSize) ? extP[rPc - kExtBase] : 0u);
            rPc = (rPc + 1u) & kMask24;
            ++pcPtr;
            const int32_t disp = signExt24(rawDisp);
            const uint8_t rn = dec->a;
            const uint32_t addr = modStep(rn, rP[rn], mP[rn], disp);
            const bool isRead = (dec->c & 1u) != 0;
            const bool isY = (dec->c & 2u) != 0;
            if (isRead) {
                wrReg(dec->b, isY ? rdY(addr) : rdX(addr));
            }
            if (!isRead) {
                const uint32_t v = rdReg(dec->b);
                if (isY) wrY(addr, v);
                if (!isY) wrX(addr, v);
            }
            V56_END_OP();
        }
        L_Fallback: {
            syncTimers();
            syncOut();
            execNonParallel(dec->raw);
            syncIn();
            if (inRep) goto L_RepStep;
            V56_BRANCH_END();
        }
        L_BatchEnd:
#undef V56_BRANCH_END
#undef V56_END_OP
#undef V56_DISPATCH
#else
        syncOut();
        while (ran < batch) {
            if (inRep) {
                const DecodedOp& rDec = getDecoded(pc);
                ++ran;
                syncTimers();
                execDecoded(rDec);
                timerRegWritten_ = false;
                if (lc > 1) { --lc; continue; }
                lc = savedLc;
                inRep = false;
                pc = (pc + 1u) & kMask24;
                if ((sr & SR_LF) != 0 && pc == ((la + 1u) & kMask24))
                    checkLoopEnd();
                if (hasServiceableIrq(sr)) break;
                continue;
            }
            const uint32_t curPc = pc;
            const DecodedOp& dOp = (curPc < kIntPSize && cInt[curPc].kind != DecKind::Uncompiled)
                                 ? cInt[curPc]
                                 : ((curPc >= kExtBase && curPc < kExtBase + kExtSize &&
                                     cExt[curPc - kExtBase].kind != DecKind::Uncompiled)
                                        ? cExt[curPc - kExtBase]
                                        : getDecoded(curPc));
            pc = (curPc + 1u) & kMask24;
            ++ran;
            syncTimers();
            execDecoded(dOp);
            timerRegWritten_ = false;
            if (!inRep && (sr & SR_LF) != 0 && pc == ((la + 1u) & kMask24))
                checkLoopEnd();
            if (halted || hasServiceableIrq(sr))
                break;
        }
        syncIn();
#endif

        totalInsns += static_cast<uint64_t>(ran);
        syncTimers();
        executed += ran;
        remaining -= ran;
    }

    syncOut();
    return executed;
}

} // namespace virusa
