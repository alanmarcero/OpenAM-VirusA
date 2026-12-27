/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include <array>
#include <cstdint>
#include <vector>

#if defined(__clang__) && (defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64)) && defined(__has_attribute)
#if __has_attribute(preserve_most)
#define VA_COLD_ABI __attribute__((noinline, cold, preserve_most))
#endif
#endif
#ifndef VA_COLD_ABI
#if defined(__GNUC__) || defined(__clang__)
#define VA_COLD_ABI __attribute__((noinline, cold))
#else
#define VA_COLD_ABI
#endif
#endif
#ifndef VA_ALWAYS_INLINE
#if defined(__GNUC__) || defined(__clang__)
#define VA_ALWAYS_INLINE __attribute__((always_inline)) inline
#elif defined(_MSC_VER)
#define VA_ALWAYS_INLINE __forceinline
#else
#define VA_ALWAYS_INLINE inline
#endif
#endif
#ifndef VA_UNLIKELY
#if defined(__GNUC__) || defined(__clang__)
#define VA_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define VA_UNLIKELY(x) (x)
#endif
#endif

namespace virusa {

// Clean-room Motorola DSP56303 (66 MHz) 24-bit fixed-point DSP core.
// Supports 4K internal P-RAM, 2K internal X/Y-RAM, 256-word Y Sine ROM & X A/mu-law ROM,
// 128K unified external P/X/Y SRAM ($020000..$03FFFF) with write-invalidated instruction cache,
// real IPRC/IPRP interrupt controller, HI08 host port, ESSI0 6-out/2-in audio + ESSI1,
// and Triple Timer (TCSR/TLR/TCPR/TCR 0..2 with 10-bit PWM duty capture for LFO LEDs).
class Dsp56303 {
public:
    static constexpr uint32_t kIntPSize   = 0x1000u;   // 4K internal P-RAM ($000000..$000FFF)
    static constexpr uint32_t kIntXYSize  = 0x0800u;   // 2K internal X/Y-RAM ($000000..$0007FF)
    static constexpr uint32_t kExtBase    = 0x020000u; // External unified 128K SRAM start
    static constexpr uint32_t kExtSize    = 0x020000u; // 128K x 24-bit words ($020000..$03FFFF)
    static constexpr uint32_t kMask24     = 0x00FFFFFFu;

    enum Reg : uint8_t {
        REG_X0  = 0x04, REG_X1  = 0x05, REG_Y0  = 0x06, REG_Y1  = 0x07,
        REG_A0  = 0x08, REG_B0  = 0x09, REG_A2  = 0x0A, REG_B2  = 0x0B,
        REG_A1  = 0x0C, REG_B1  = 0x0D, REG_A   = 0x0E, REG_B   = 0x0F,
        REG_R0  = 0x10, REG_R1  = 0x11, REG_R2  = 0x12, REG_R3  = 0x13,
        REG_R4  = 0x14, REG_R5  = 0x15, REG_R6  = 0x16, REG_R7  = 0x17,
        REG_N0  = 0x18, REG_N1  = 0x19, REG_N2  = 0x1A, REG_N3  = 0x1B,
        REG_N4  = 0x1C, REG_N5  = 0x1D, REG_N6  = 0x1E, REG_N7  = 0x1F,
        REG_M0  = 0x20, REG_M1  = 0x21, REG_M2  = 0x22, REG_M3  = 0x23,
        REG_M4  = 0x24, REG_M5  = 0x25, REG_M6  = 0x26, REG_M7  = 0x27,
        REG_EP  = 0x2A,
        REG_VBA = 0x30, REG_SC  = 0x31,
        REG_SZ  = 0x38, REG_SR  = 0x39, REG_OMR = 0x3A, REG_SP  = 0x3B,
        REG_SSH = 0x3C, REG_SSL = 0x3D, REG_LA  = 0x3E, REG_LC  = 0x3F
    };

    static constexpr uint32_t SR_C  = 1u << 0;
    static constexpr uint32_t SR_V  = 1u << 1;
    static constexpr uint32_t SR_Z  = 1u << 2;
    static constexpr uint32_t SR_N  = 1u << 3;
    static constexpr uint32_t SR_U  = 1u << 4;
    static constexpr uint32_t SR_E  = 1u << 5;
    static constexpr uint32_t SR_L  = 1u << 6;
    static constexpr uint32_t SR_S  = 1u << 7;
    static constexpr uint32_t SR_S0 = 1u << 10;
    static constexpr uint32_t SR_S1 = 1u << 11;
    static constexpr uint32_t SR_LF = 1u << 15;
    static constexpr uint32_t SR_FV = 1u << 16;
    static constexpr uint32_t SR_RM = 1u << 21;

    // 56-bit signed accumulators (sign-extended in int64_t)
    int64_t a = 0;
    int64_t b = 0;

    union {
        struct { uint32_t x0, x1, y0, y1; };
        uint32_t xy[4];
    };

    std::array<uint32_t, 8> r{};
    std::array<uint32_t, 8> n{};
    std::array<uint32_t, 8> m{};

    uint32_t pc  = 0;
    uint32_t sr  = 0x000300u; // IPL mask = 3 on reset
    uint32_t omr = 0x000000u;
    uint32_t la  = 0;
    uint32_t lc  = 0;
    uint32_t vba = 0;
    uint32_t ep  = 0;
    uint32_t sz  = 0;
    uint8_t  sp  = 0;
    std::array<uint32_t, 16> stackH{};
    std::array<uint32_t, 16> stackL{};

    bool     inRep   = false;
    uint32_t savedLc = 0;
    bool     halted  = false; // WAIT state until interrupt

    // Memory spaces
    std::array<uint32_t, kIntPSize> pInt{};
    std::array<uint32_t, kIntXYSize> xInt{};
    std::array<uint32_t, kIntXYSize> yInt{};
    std::vector<uint32_t> extRam; // Unified 128K external SRAM ($020000..$03FFFF)
    std::array<uint32_t, 256> sineRom{};   // Y:$0100..$01FF when OMR.DE=1
    std::array<uint32_t, 256> compandRom{}; // X:$0100..$01FF (mu-law + A-law) when OMR.DE=1

    // Pre-decoded instruction cache (covers both internal P-RAM and external unified SRAM)
    enum class DecKind : uint8_t {
        Uncompiled = 0,
        FastPm4RdX,
        FastPm4WrX,
        FastPm4RdY,
        FastPm4WrY,
        FastPm4Mpy,
        FastPm8NoAlu,
        FastPm8Mpy,
        FastPm2RegNoAlu,
        FastAluMpy,
        ParNone,
        ParPm4Single,
        ParPm8Dual,
        ParPm1,
        ParPm2Reg,
        ParPm2Imm,
        ParPm2Ea,
        ParIfcc,
        ParLMove,
        ParGeneric,
        Nop,
        Rts,
        Rti,
        Jmp12,
        Jsr12,
        Jcc12,
        BraShort,
        BccShort,
        LuaOff7,
        MulShift,
        Tcc,
        AslAsrImm,
        Normf,
        MoveRnDisp,
        DoImm,
        Mpyi,
        Extractu,
        BitOpReg,
        JBitReg,
        JmpJsrLong,
        MoveRnLongDisp,
        NonParFallback
    };

    enum class AluKind : uint8_t {
        Nop = 0,
        Mpy,
        AddSubAcc,
        AddSubXy,
        TfrAcc,
        TfrXy,
        Clr,
        Shift1,
        Tst,
        Rnd,
        Generic
    };

    struct DecodedOp {
        void*    handler = nullptr;
        uint32_t raw     = 0;
        DecKind  kind    = DecKind::Uncompiled;
        AluKind  aluKind = AluKind::Nop;
        uint8_t  aluByte = 0;
        uint8_t  aluMeta = 0;
        uint8_t  a       = 0;
        uint8_t  b       = 0;
        uint8_t  c       = 0;
        uint8_t  d       = 0;
        uint8_t  needCcr = 1;
    };

    std::vector<DecodedOp> pCacheInt;
    std::vector<DecodedOp> pCacheExt;
    std::array<uint8_t, kExtSize / 256> extCodePage{};
    void* compileHandler = nullptr;

    // HI08 Host Interface ($FFFFC0..$FFFFC7)
    struct Hi08 {
        uint8_t  icr = 0;
        uint8_t  cvr = 0x12;
        uint8_t  ivr = 0x0F;
        uint32_t hrxLatch = 0;
        uint32_t hrx = 0;
        uint32_t htx = 0;
        bool     hrxFull = false;
        bool     htxFull = false;
        bool     hcPending = false;
        uint32_t hcr = 0;
        uint32_t hpcr = 0;
        uint32_t hdrm = 0;
        uint32_t hbar = 0;

        // Built-in Motorola DSP56303 HI08 Bootstrap ROM state
        bool     booting = true;
        uint8_t  bootStage = 0; // 0=count, 1=addr, 2=words
        uint32_t bootCount = 0;
        uint32_t bootAddr = 0;
        uint32_t bootLoaded = 0;
        uint32_t wordsFromHost = 0;
        uint32_t wordsToHost = 0;
    } hi08;

    // ESSI0 ($FFFFB5..$FFFFBF) 6-channel audio TX + 2-channel RX
    struct Essi0 {
        uint32_t cra = 0;
        uint32_t crb = 0;
        uint32_t ssisr = 0x000040u; // TDE=1 on reset
        uint32_t tsr = 0;
        uint32_t rx0 = 0;
        uint32_t tx0 = 0;
        uint32_t tx1 = 0;
        uint32_t tx2 = 0;
        uint32_t pdrc = 0;
        uint32_t prrc = 0;
        uint32_t pcrc = 0;
        bool     rdf = false;
        bool     tde = true;
        bool     tfs = false;
        bool     rfs = false;
        bool     rxIrqPending = false;
        bool     txIrqPending = false;
        bool     isLastSlot = false;
        uint8_t  txWrittenMask = 0; // Bits 0/1/2 for TX0/TX1/TX2 written since last TDE assert
        uint32_t txWriteCount = 0;

        // Captured stereo samples (slot 0 = L, slot 1 = R) for OUT 1/2/3
        int32_t out1[2]{};
        int32_t out2[2]{};
        int32_t out3[2]{};
    } essi0;

    std::array<uint32_t, 16> essi1Regs{};

    // Triple Timer ($FFFF82..$FFFF8F)
    struct TimerUnit {
        uint32_t tcsr = 0;
        uint32_t tlr = 0;
        uint32_t tcpr = 0;
        uint32_t tcr = 0;
        bool     cmpIrqPending = false;
        bool     ovfIrqPending = false;
    };
    std::array<TimerUnit, 3> timers{};
    uint32_t tplr = 0;
    uint32_t tpcr = 0;
    uint64_t timerHalfTick = 0;

    // System & Interrupt Controller registers ($FFFFF0..$FFFFFF)
    uint32_t iprc = 0;
    uint32_t iprp = 0;
    uint32_t pctl = 0;
    uint32_t bcr  = 0;
    uint32_t dcr  = 0;
    std::array<uint32_t, 4> aar{};

    // Diagnostics / Telemetry
    uint64_t totalInsns = 0;
    uint32_t unknownOpCount = 0;
    uint32_t lastUnknownPc = 0;
    uint32_t lastUnknownOp = 0;
    uint32_t irqServicedCount = 0;
    uint32_t essi0FrameCount = 0;

    Dsp56303();
    void reset();

    // Host (SAB 80C535) HI08 8-bit bus access (regOffset = 0..7)
    uint8_t hostRead8(uint8_t regOffset);
    void hostWrite8(uint8_t regOffset, uint8_t val);
    bool hostHreqActive() const;

    // Audio clocking: call clockEssi0Slot before running the slot's DSP cycles (RX + slot flags/IRQs),
    // then captureEssi0Tx after running them so out1..out3 latch the samples written for that slot.
    void clockEssi0Slot(bool isLeft, int32_t extInSample);
    void captureEssi0Tx(bool isLeft);

    // Execute up to maxInsns instructions (stops early if halted waiting for IRQ or booting).
    int runInstructions(int maxInsns);
    bool step();

    // Normalized 0..1 PWM duty cycle for Timer 0/1/2 (LFO 1 & LFO 2 Rate LEDs).
    float getTimerPwmDuty(int timerIdx) const;

    // Direct memory access
    uint32_t readP(uint32_t addr) const;
    void writeP(uint32_t addr, uint32_t val);
    uint32_t readX(uint32_t addr);
    void writeX(uint32_t addr, uint32_t val);
    uint32_t readY(uint32_t addr);
    void writeY(uint32_t addr, uint32_t val);

private:
    static inline int64_t shl64(int64_t v, unsigned shift) noexcept {
        return static_cast<int64_t>(static_cast<uint64_t>(v) << shift);
    }
    static inline int64_t signExt56(int64_t v) noexcept {
        return static_cast<int64_t>(static_cast<uint64_t>(v) << 8) >> 8;
    }
    static inline int32_t signExt24(uint32_t v) noexcept {
        return static_cast<int32_t>((v & kMask24) << 8) >> 8;
    }
    static inline int64_t signExt24To56(uint32_t v) noexcept {
        return shl64(signExt24(v), 24u);
    }

    static VA_ALWAYS_INLINE void invalidateExtCacheAt(const uint8_t* extPage, DecodedOp* cache,
                                                      void* compileFn, uint32_t idx) noexcept {
        const uint32_t page = idx >> 8;
        if (VA_UNLIKELY(extPage[page] != 0)) {
            if (cache[idx].kind != DecKind::Uncompiled) {
                cache[idx].kind = DecKind::Uncompiled;
                cache[idx].handler = compileFn;
            }
            if ((idx & 0xFFu) != 0 && cache[idx - 1u].kind != DecKind::Uncompiled) {
                cache[idx - 1u].kind = DecKind::Uncompiled;
                cache[idx - 1u].handler = compileFn;
            }
        }
        if (VA_UNLIKELY((idx & 0xFFu) == 0 && page > 0 && extPage[page - 1u] != 0 &&
                        cache[idx - 1u].kind != DecKind::Uncompiled)) {
            cache[idx - 1u].kind = DecKind::Uncompiled;
            cache[idx - 1u].handler = compileFn;
        }
    }

    inline void invalidateExtCache(uint32_t idx) noexcept {
        invalidateExtCacheAt(extCodePage.data(), pCacheExt.data(), compileHandler, idx);
    }

    inline uint32_t fastReadX(uint32_t addr) {
        addr &= kMask24;
        if (addr < kIntXYSize)
            return xInt[addr];
        if (addr >= kExtBase && addr < kExtBase + kExtSize)
            return extRam[addr - kExtBase];
        if (addr >= 0xFFFF80u)
            return readPeriph(addr);
        return 0;
    }

    inline void fastWriteX(uint32_t addr, uint32_t val) {
        addr &= kMask24;
        val &= kMask24;
        if (addr < kIntXYSize) {
            if (VA_UNLIKELY(dataRomMapped_ && (addr - 0x0100u) < 0x0100u)) {
                xLowShadow_[addr - 0x0100u] = val;
                return;
            }
            xInt[addr] = val;
            return;
        }
        if (addr >= kExtBase && addr < kExtBase + kExtSize) {
            const uint32_t idx = addr - kExtBase;
            extRam[idx] = val;
            invalidateExtCache(idx);
            return;
        }
        if (addr >= 0xFFFF80u)
            writePeriph(addr, val);
    }

    inline uint32_t fastReadY(uint32_t addr) {
        addr &= kMask24;
        if (addr < kIntXYSize)
            return yInt[addr];
        if (addr >= kExtBase && addr < kExtBase + kExtSize)
            return extRam[addr - kExtBase];
        if (addr >= 0xFFFF80u)
            return readPeriph(addr);
        return 0;
    }

    inline void fastWriteY(uint32_t addr, uint32_t val) {
        addr &= kMask24;
        val &= kMask24;
        if (addr < kIntXYSize) {
            if (VA_UNLIKELY(dataRomMapped_ && (addr - 0x0100u) < 0x0100u)) {
                yLowShadow_[addr - 0x0100u] = val;
                return;
            }
            yInt[addr] = val;
            return;
        }
        if (addr >= kExtBase && addr < kExtBase + kExtSize) {
            const uint32_t idx = addr - kExtBase;
            extRam[idx] = val;
            invalidateExtCache(idx);
            return;
        }
        if (addr >= 0xFFFF80u)
            writePeriph(addr, val);
    }

    inline uint32_t fastReadReg(uint8_t idx) {
        if (idx >= REG_X0 && idx <= REG_Y1) return xy[idx - REG_X0];
        if (idx >= REG_R0 && idx <= REG_R7) return r[idx - REG_R0];
        if (idx == REG_A)  return fastReadAccLimited(a);
        if (idx == REG_B)  return fastReadAccLimited(b);
        if (idx == REG_A1) return static_cast<uint32_t>((a >> 24) & kMask24);
        if (idx == REG_B1) return static_cast<uint32_t>((b >> 24) & kMask24);
        if (idx == REG_A0) return static_cast<uint32_t>(a & kMask24);
        if (idx == REG_B0) return static_cast<uint32_t>(b & kMask24);
        return readReg(idx);
    }

    inline void fastWriteReg(uint8_t idx, uint32_t val) {
        val &= kMask24;
        if (idx >= REG_X0 && idx <= REG_Y1) { xy[idx - REG_X0] = val; return; }
        if (idx >= REG_R0 && idx <= REG_R7) { r[idx - REG_R0] = val; return; }
        if (idx == REG_A)  { a = signExt24To56(val); return; }
        if (idx == REG_B)  { b = signExt24To56(val); return; }
        if (idx == REG_A1) { a = signExt56((a & ~0x0000FFFFFF000000LL) | (int64_t(val) << 24)); return; }
        if (idx == REG_B1) { b = signExt56((b & ~0x0000FFFFFF000000LL) | (int64_t(val) << 24)); return; }
        if (idx == REG_A0) { a = signExt56((a & ~int64_t(kMask24)) | int64_t(val)); return; }
        if (idx == REG_B0) { b = signExt56((b & ~int64_t(kMask24)) | int64_t(val)); return; }
        writeReg(idx, val);
    }

    inline uint32_t fastReadAccLimited(int64_t acc) {
        if (sr & (SR_S0 | SR_S1))
            return readAccLimited(acc);
        const int64_t ext = acc >> 47;
        if (ext != 0 && ext != -1) {
            sr |= SR_L;
            return (acc >= 0) ? 0x7FFFFFu : 0x800000u;
        }
        return static_cast<uint32_t>((acc >> 24) & kMask24);
    }

    inline void fastReadAcc48Limited(int64_t acc, uint32_t& hi, uint32_t& lo) {
        if ((sr & (SR_S0 | SR_S1)) != 0)
            acc = (sr & SR_S1) ? shl64(acc, 1u) : (acc >> 1);
        const int64_t ext = acc >> 47;
        if (ext != 0 && ext != -1) {
            sr |= SR_L;
            if (acc >= 0) { hi = 0x7FFFFFu; lo = 0xFFFFFFu; }
            else          { hi = 0x800000u; lo = 0x000000u; }
            return;
        }
        hi = static_cast<uint32_t>((acc >> 24) & kMask24);
        lo = static_cast<uint32_t>(acc & kMask24);
    }

    inline void fastUpdateCcr(int64_t res56) {
        uint32_t s = sr & ~(SR_N | SR_Z | SR_E | SR_U | SR_V);
        if (res56 == 0) s |= SR_Z;
        if (res56 < 0)  s |= SR_N;
        int64_t v = res56;
        if ((s & (SR_S0 | SR_S1)) != 0) v = (s & SR_S1) ? shl64(v, 1u) : (v >> 1);
        const int64_t ext = v >> 47;
        if (ext != 0 && ext != -1) s |= SR_E;
        const uint64_t uv = static_cast<uint64_t>(v);
        if (((uv ^ (uv << 1)) & (1ULL << 47)) == 0) s |= SR_U;
        sr = s;
    }

    inline void fastUpdateAddrReg(uint8_t regIdx, int32_t delta) {
        if ((m[regIdx] & 0xFFFFu) == 0xFFFFu) {
            r[regIdx] = (r[regIdx] + static_cast<uint32_t>(delta)) & kMask24;
            return;
        }
        updateAddrReg(regIdx, delta);
    }

    std::array<uint32_t, 256> xLowShadow_{};
    std::array<uint32_t, 256> yLowShadow_{};
    bool dataRomMapped_ = false;
    VA_COLD_ABI void syncDataRomOverlay() noexcept;
    VA_COLD_ABI uint8_t computeLinearMask() const noexcept;

    inline uint32_t fastCalcEaNoExt(uint8_t eaMode) {
        const uint8_t mode = (eaMode >> 3) & 7u;
        const uint8_t reg  = eaMode & 7u;
        const uint32_t addr = r[reg];
        if (mode == 4) return addr;
        if (mode == 3) { fastUpdateAddrReg(reg, +1); return addr; }
        if (mode == 2) { fastUpdateAddrReg(reg, -1); return addr; }
        if (mode == 1) { fastUpdateAddrReg(reg, signExt24(n[reg])); return addr; }
        if (mode == 0) { fastUpdateAddrReg(reg, -signExt24(n[reg])); return addr; }
        if (mode == 7) { fastUpdateAddrReg(reg, -1); return r[reg]; }
        bool isImm = false;
        bool usedExt = false;
        uint32_t extW = 0;
        return calcEa(eaMode, isImm, extW, usedExt, false);
    }

    VA_COLD_ABI const DecodedOp& getDecoded(uint32_t addr);
    VA_COLD_ABI void decodeWord(uint32_t op, DecodedOp& dec) const;
    VA_COLD_ABI void execDecoded(const DecodedOp& dec);
    void execAluFast(const DecodedOp& dec, int64_t& aOut, int64_t& bOut, bool& wA, bool& wB);
    void execInstruction(uint32_t op);

    VA_COLD_ABI uint32_t readReg(uint8_t regIdx);
    VA_COLD_ABI void writeReg(uint8_t regIdx, uint32_t val);
    uint32_t readAccLimited(int64_t acc);
    int64_t readAcc56(int idx) const { return (idx == 0) ? a : b; }
    void writeAcc56(int idx, int64_t v) { if (idx == 0) a = signExt56(v); if (idx != 0) b = signExt56(v); }

    void updateCcrFromAcc(int64_t res56, bool updateC = false, bool carry = false,
                          bool updateV = false, bool overflow = false);
    bool evalCond(uint8_t cc) const;
    uint32_t calcEa(uint8_t eaMode, bool& isImm, uint32_t& extWord, bool& usedExt, bool fetchExt = true);
    VA_COLD_ABI void updateAddrReg(uint8_t regIdx, int32_t delta);

    inline void pushStack(uint32_t hi, uint32_t lo) {
        stackH[sp & 15] = hi & kMask24;
        stackL[sp & 15] = lo & kMask24;
        sp = static_cast<uint8_t>((sp + 1) & 15);
    }
    inline void popStack(uint32_t& hi, uint32_t& lo) {
        sp = static_cast<uint8_t>((sp - 1) & 15);
        hi = stackH[sp & 15];
        lo = stackL[sp & 15];
    }
    VA_COLD_ABI void checkLoopEnd();

    VA_COLD_ABI void execParallel(uint32_t op, uint8_t moveType);
    VA_COLD_ABI void execParallelAlu(uint8_t aluByte, int64_t& aOut, int64_t& bOut,
                                     bool& writeA, bool& writeB, bool updateCcr = true);
    VA_COLD_ABI void execNonParallel(uint32_t op);

    inline bool hasServiceableIrq(uint32_t curSr) const {
        if (inRep)
            return false;
        const uint32_t mask = (curSr >> 8) & 3u;
        if (mask >= 3u)
            return false;
        const uint32_t s0l = (iprp >> 2) & 3u;
        if (s0l > mask) {
            if (essi0.rxIrqPending && (essi0.crb & (1u << 19))) return true;
            if (essi0.txIrqPending && (essi0.crb & (1u << 18))) return true;
        }
        const uint32_t hpl = iprp & 3u;
        if (hpl > mask) {
            if (hi08.hcPending && (hi08.hcr & 0x04u)) return true;
            if (hi08.hrxFull && (hi08.hcr & 0x01u)) return true;
            if (!hi08.htxFull && (hi08.hcr & 0x02u)) return true;
        }
        const uint32_t t0l = (iprp >> 8) & 3u;
        if (t0l > mask) {
            if (timers[0].cmpIrqPending || timers[0].ovfIrqPending) return true;
            if (timers[1].cmpIrqPending || timers[1].ovfIrqPending) return true;
            if (timers[2].cmpIrqPending || timers[2].ovfIrqPending) return true;
        }
        return false;
    }

    uint32_t cyclesToNextTimerEvent() const;
    VA_COLD_ABI void advanceTimersBy(uint32_t dspCycles);
    void advanceTimers();
    bool timerRegWritten_ = false;
    VA_COLD_ABI bool serviceInterrupts();
    void dispatchInterruptVector(uint32_t vecOffset, uint32_t ipl);
    void resetPeripherals();

    VA_COLD_ABI uint32_t readPeriph(uint32_t addr);
    VA_COLD_ABI void writePeriph(uint32_t addr, uint32_t val);
    void initDataRoms();
};

} // namespace virusa
