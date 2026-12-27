/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/VirusABoard.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstring>
#include <mutex>
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define VA_HAS_SSE2 1
#endif

namespace virusa {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kKaiserBeta = 8.0;          // ~85-100 dB stopband attenuation
constexpr double kCs4390PassRatio = 0.4535;  // 21,258 Hz @ 46,875 Hz native Fs
constexpr int kHighRateOutTaps = 64;         // hostSR >= 46,875 Hz
constexpr int kLowRateOutTaps = 96;          // hostSR < 46,875 Hz (tighter transition for 44.1 kHz)
constexpr int kMinExtTaps = 64;
constexpr int kMaxExtTaps = 256;

double besselI0(double x) noexcept {
    double sum = 1.0;
    double term = 1.0;
    const double half = 0.5 * x;
    for (int k = 1; k < 40; ++k) {
        const double r = half / static_cast<double>(k);
        term *= r * r;
        sum += term;
        if (term < 1e-16 * sum)
            break;
    }
    return sum;
}

double sincPi(double x) noexcept {
    if (std::abs(x) < 1e-12)
        return 1.0;
    const double px = kPi * x;
    return std::sin(px) / px;
}

inline float sanitizeExt(float x) noexcept {
    return std::isfinite(x) ? x : 0.0f;
}

inline int32_t floatToInt24(float s) noexcept {
    if (!std::isfinite(s))
        return 0;
    const float clamped = std::clamp(s, -1.0f, 0.99999988f);
    return static_cast<int32_t>(clamped * 8388607.0f);
}

inline void copyLcdLine(const VirusABoard::LcdState& state, int row, char out[17]) noexcept {
    const size_t base = (row == 0) ? 0x00u : 0x40u;
    for (size_t i = 0; i < 16; ++i) {
        const uint8_t ch = state.ddram[base + i];
        out[i] = (ch >= 0x20u && ch <= 0x7Eu) ? static_cast<char>(ch) : ' ';
    }
    out[16] = '\0';
}

inline bool isBankChar(char c) noexcept {
    return (c >= 'A' && c <= 'D') || (c >= 'a' && c <= 'd') || c == 'M' || c == 'm';
}

inline bool isAsciiDigit(char c) noexcept {
    return c >= '0' && c <= '9';
}

struct BundledTemplateStore {
    std::mutex mutex;
    std::atomic<bool> ready{ false };
    VirusARomImage registeredRom;
    VirusABoard booted;
};

BundledTemplateStore& templateStore() {
    static BundledTemplateStore store;
    return store;
}

inline float flushDenormal(float x) noexcept {
    return (std::abs(x) < 1e-24f) ? 0.0f : x;
}

} // namespace

void VirusABoard::PolyphaseFir::configure(int numTaps, double fcNorm, double beta, double fracSign) {
    taps = std::max(0, numTaps);
    if (taps <= 0) {
        table.clear();
        return;
    }
    const int rows = kPhases + 1; // Extra endpoint row eliminates wrap branch during linear phase interp
    table.assign(static_cast<size_t>(rows) * static_cast<size_t>(taps), 0.0f);
    const double denom = besselI0(beta);
    const double mid = 0.5 * static_cast<double>(taps - 1);
    const double invSpan = (taps > 1) ? (2.0 / static_cast<double>(taps - 1)) : 0.0;
    const double twoFc = 2.0 * fcNorm;
    std::vector<double> row(static_cast<size_t>(taps), 0.0);

    for (int p = 0; p < rows; ++p) {
        const double frac = static_cast<double>(p) / static_cast<double>(kPhases);
        double sum = 0.0;
        for (int k = 0; k < taps; ++k) {
            const double d = (mid - static_cast<double>(k)) + fracSign * frac;
            const double u = (static_cast<double>(k) - fracSign * frac) * invSpan - 1.0;
            const double w = (std::abs(u) >= 1.0) ? 0.0 : (besselI0(beta * std::sqrt(1.0 - u * u)) / denom);
            const double c = twoFc * sincPi(twoFc * d) * w;
            row[static_cast<size_t>(k)] = c;
            sum += c;
        }
        const double invSum = (std::abs(sum) > 1e-12) ? (1.0 / sum) : 1.0;
        float* dst = table.data() + static_cast<size_t>(p) * static_cast<size_t>(taps);
        for (int k = 0; k < taps; ++k)
            dst[k] = static_cast<float>(row[static_cast<size_t>(k)] * invSum);
    }
}

float VirusABoard::PolyphaseFir::eval(const float* histAtPos, float frac01) const noexcept {
    if (histAtPos == nullptr || taps <= 0 || table.empty())
        return 0.0f;
    const float f = std::clamp(frac01, 0.0f, 1.0f) * static_cast<float>(kPhases);
    const int p0 = std::min(kPhases - 1, static_cast<int>(f));
    const float alpha = f - static_cast<float>(p0);
    const float* __restrict const r0 = table.data() + static_cast<size_t>(p0) * static_cast<size_t>(taps);
    const float* __restrict const r1 = r0 + static_cast<size_t>(taps);
    float acc0 = 0.0f;
    float acc1 = 0.0f;
    int k = 0;
#if defined(VA_HAS_SSE2)
    __m128 v0a = _mm_setzero_ps();
    __m128 v0b = _mm_setzero_ps();
    __m128 v1a = _mm_setzero_ps();
    __m128 v1b = _mm_setzero_ps();
    for (; k + 8 <= taps; k += 8) {
        const __m128 sA = _mm_loadu_ps(histAtPos + k);
        const __m128 sB = _mm_loadu_ps(histAtPos + k + 4);
        v0a = _mm_add_ps(v0a, _mm_mul_ps(_mm_loadu_ps(r0 + k), sA));
        v0b = _mm_add_ps(v0b, _mm_mul_ps(_mm_loadu_ps(r0 + k + 4), sB));
        v1a = _mm_add_ps(v1a, _mm_mul_ps(_mm_loadu_ps(r1 + k), sA));
        v1b = _mm_add_ps(v1b, _mm_mul_ps(_mm_loadu_ps(r1 + k + 4), sB));
    }
    const __m128 s0 = _mm_add_ps(v0a, v0b);
    const __m128 s1 = _mm_add_ps(v1a, v1b);
    const __m128 sh0 = _mm_add_ps(s0, _mm_movehl_ps(s0, s0));
    const __m128 sh1 = _mm_add_ps(s1, _mm_movehl_ps(s1, s1));
    acc0 = _mm_cvtss_f32(_mm_add_ss(sh0, _mm_shuffle_ps(sh0, sh0, 1)));
    acc1 = _mm_cvtss_f32(_mm_add_ss(sh1, _mm_shuffle_ps(sh1, sh1, 1)));
#endif
    for (; k < taps; ++k) {
        const float s = histAtPos[k];
        acc0 += r0[k] * s;
        acc1 += r1[k] * s;
    }
    return acc0 + (acc1 - acc0) * alpha;
}

void VirusABoard::FirHistory::configure(int numChannels, int numTaps) {
    channels = std::max(0, numChannels);
    taps = std::max(0, numTaps);
    pos = 0;
    data.assign(static_cast<size_t>(channels) * static_cast<size_t>(taps) * 2u, 0.0f);
}

void VirusABoard::FirHistory::clear() noexcept {
    pos = 0;
    std::fill(data.begin(), data.end(), 0.0f);
}

void VirusABoard::FirHistory::advance() noexcept {
    if (taps <= 0)
        return;
    pos = (pos == 0) ? (taps - 1) : (pos - 1);
}

void VirusABoard::FirHistory::writeNewest(int ch, float value) noexcept {
    const size_t base = static_cast<size_t>(ch) * static_cast<size_t>(taps) * 2u;
    data[base + static_cast<size_t>(pos)] = value;
    data[base + static_cast<size_t>(pos + taps)] = value;
}

const float* VirusABoard::FirHistory::readPtr(int ch) const noexcept {
    const size_t base = static_cast<size_t>(ch) * static_cast<size_t>(taps) * 2u;
    return data.data() + base + static_cast<size_t>(pos);
}

std::string VirusABoard::LcdState::line(int row) const {
    char buf[17]{};
    copyLcdLine(*this, row, buf);
    return std::string(buf, 16);
}

VirusABoard::VirusABoard()
    : sysRam(kSysRamSize, 0xFF),
      nvram(kNvramSize, 0xFF) {
    pots_.fill(128);
    wireCallbacks();
    setHostSampleRate(hostSampleRate_);
    reset(false);
}

void VirusABoard::wireCallbacks() {
    mcu.setCodeBus([this](uint16_t addr) -> uint8_t {
        if (!rom.valid || rom.flash.size() != VirusARomImage::kFlashSize)
            return 0xFF;
        if (addr < 0x8000u)
            return rom.flash[addr];
        const uint32_t sector = (mcu.P5 >> 4) & 0x0Fu;
        return rom.flash[sector * VirusARomImage::kSectorSize + (addr & 0x7FFFu)];
    });

    mcu.setXDataBus(
        [this](uint16_t addr) -> uint8_t {
            // HI08 host port is mapped at 0x0400..0x0407 gated active-low by P3.3.
            if ((addr & 0xFFF8u) == 0x0400u && (mcu.P3 & 0x08u) == 0) {
                const uint8_t v = dsp.hostRead8(static_cast<uint8_t>(addr & 7u));
                hi08Touched_ = true;
                mcu.setInt0Level(dsp.hostHreqActive());
                return v;
            }
            if (addr < 0x8000u)
                return sysRam[addr];
            const uint32_t bank = (mcu.P5 >> 4) & 3u;
            return nvram[bank * 0x8000u + (addr & 0x7FFFu)];
        },
        [this](uint16_t addr, uint8_t val) {
            if ((addr & 0xFFF8u) == 0x0400u && (mcu.P3 & 0x08u) == 0) {
                dsp.hostWrite8(static_cast<uint8_t>(addr & 7u), val);
                hi08Touched_ = true;
                mcu.setInt0Level(dsp.hostHreqActive());
                return;
            }
            if (addr < 0x8000u) {
                sysRam[addr] = val;
                return;
            }
            const uint32_t bank = (mcu.P5 >> 4) & 3u;
            nvram[bank * 0x8000u + (addr & 0x7FFFu)] = val;
        });

    mcu.setPort1Callbacks(
        [this]() -> uint8_t {
            // HD44780 busy flag on P1.4 (D7) is 0 (ready) when RW=1 (P1.6) and E=1 (P1.5).
            if ((mcu.P1 & 0x60u) == 0x60u)
                return 0xEFu;
            return 0xFFu;
        },
        [this](uint8_t val) { handleLcdPortWrite(val); });

    mcu.setPort4Callbacks(
        [this]() -> uint8_t {
            const uint8_t row = mcu.P5 & 0x07u;
            return static_cast<uint8_t>(~switchRows_[row]);
        },
        [this](uint8_t val) {
            if (mcu.P5 & 0x08u)
                ledLatch_ = val;
        });

    mcu.setPort5Write([this](uint8_t val) { handleLedLatchPort5(val); });

    mcu.setAdcCallback([this](uint8_t ch) -> uint8_t {
        // 80C535 scans 4 analog mux banks via P3.5 (bit 0) and P3.4 (bit 1).
        const uint8_t mux = static_cast<uint8_t>(((mcu.P3 >> 5) & 1u) | (((mcu.P3 >> 4) & 1u) << 1));
        const size_t idx = (size_t(mux) << 3) | (ch & 7u);
        return pots_[idx & 31u];
    });

    mcu.setUartTxCallback([this](uint8_t byte) {
        if (midiOutFn_)
            midiOutFn_(byte);
    });
    const uint8_t* flashPtr = nullptr;
    if (rom.valid && rom.flash.size() == VirusARomImage::kFlashSize)
        flashPtr = rom.flash.data();
    uint8_t* sysPtr = nullptr;
    if (sysRam.size() >= kSysRamSize)
        sysPtr = sysRam.data();
    uint8_t* nvPtr = nullptr;
    if (nvram.size() >= kNvramSize)
        nvPtr = nvram.data();
    mcu.setFastMemory(flashPtr, sysPtr, nvPtr);
}

void VirusABoard::handleLcdPortWrite(uint8_t val) {
    const bool prevE = (lcd.prevP1 & 0x20u) != 0;
    const bool curE  = (val & 0x20u) != 0;
    lcd.prevP1 = val;
    if (!(prevE && !curE))
        return; // Latch on falling edge of E (P1.5).
    if ((val & 0x40u) != 0)
        return; // Ignore read cycles (RW = P1.6 = 1).

    const bool isData = (val & 0x80u) != 0;
    const uint8_t nib = static_cast<uint8_t>((val >> 1) & 0x0Fu);

    if (!lcd.fourBitMode) {
        if (!isData && nib == 0x02u) {
            lcd.fourBitMode = true;
            lcd.highNibblePending = false;
            return;
        }
        if (!isData && nib == 0x03u)
            return;
        // Virus A OS assumes the LCD is already in 4-bit mode right from 0x2EAA clear command.
        lcd.fourBitMode = true;
    }

    if (!lcd.highNibblePending) {
        lcd.highNibble = nib;
        lcd.highNibblePending = true;
        return;
    }
    lcd.highNibblePending = false;
    const uint8_t full = static_cast<uint8_t>((lcd.highNibble << 4) | nib);
    execLcdByte(full, isData);
}

void VirusABoard::execLcdByte(uint8_t byte, bool isData) {
    if (isData) {
        if (lcd.inCgram) {
            lcd.cgram[lcd.cgramAddr & 0x3Fu] = byte;
            lcd.cgramAddr = static_cast<uint8_t>((lcd.cgramAddr + 1) & 0x3Fu);
            return;
        }
        lcd.ddram[lcd.ddramAddr & 0x7Fu] = byte;
        lcd.ddramAddr = static_cast<uint8_t>((lcd.ddramAddr + (lcd.increment ? 1 : 0x7F)) & 0x7Fu);
        return;
    }

    if (byte == 0x01u) {
        lcd.ddram.fill(0x20);
        lcd.ddramAddr = 0;
        lcd.inCgram = false;
        return;
    }
    if ((byte & 0xFEu) == 0x02u) {
        lcd.ddramAddr = 0;
        lcd.inCgram = false;
        return;
    }
    if ((byte & 0xFCu) == 0x04u) {
        lcd.increment = (byte & 0x02u) != 0;
        return;
    }
    if ((byte & 0xF8u) == 0x08u) {
        lcd.displayOn = (byte & 0x04u) != 0;
        lcd.cursorOn = (byte & 0x02u) != 0;
        lcd.blinkOn = (byte & 0x01u) != 0;
        return;
    }
    if ((byte & 0xC0u) == 0x40u) {
        lcd.cgramAddr = byte & 0x3Fu;
        lcd.inCgram = true;
        return;
    }
    if ((byte & 0x80u) != 0) {
        lcd.ddramAddr = byte & 0x7Fu;
        lcd.inCgram = false;
    }
}

void VirusABoard::handleLedLatchPort5(uint8_t val) {
    const bool prevLatch = (prevP5_ & 0x08u) != 0;
    const bool curLatch  = (val & 0x08u) != 0;
    if (curLatch)
        ledLatch_ = mcu.P4;
    if (prevLatch && !curLatch)
        ledLatchFresh_ = true;
    const uint8_t col = val & 0x07u;
    if (!curLatch && ledLatchFresh_ && col < 7) {
        ledCols_[col] = ledLatch_;
        ledLatchFresh_ = false;
    }
    prevP5_ = val;
}

void VirusABoard::refreshLedMatrixFromRam() {
    // TF0 ISR reads 7 column bytes from sysRam[0x7F52 + col * 10].
    for (int col = 0; col < 7; ++col) {
        const size_t addr = 0x7F52u + size_t(col) * 10u;
        if (addr < sysRam.size())
            ledCols_[static_cast<size_t>(col)] = sysRam[addr];
    }
}

bool VirusABoard::loadRom(const VirusARomImage& image) {
    if (!image.valid || image.flash.size() != VirusARomImage::kFlashSize)
        return false;
    rom = image;
    reset(false);
    return true;
}

void VirusABoard::reset(bool preserveNvram) {
    mcu.reset();
    dsp.reset();
    lcd = LcdState{};
    lcd.ddram.fill(0x20);
    if (!preserveNvram) {
        // Leave edit buffers (0x0000..0x23FF) as 0xFF so 8051 boot (0x09FF -> 0x0355) loads A000 Overture K
        // into the active edit buffer and sends it to the DSP, while pre-seeding factory globals (0x2400..0x24FF)
        // and battery-backed SRAM Banks A/B/Multi so cold boot skips interactive factory-reset prompts.
        sysRam.assign(kSysRamSize, 0xFF);
        nvram.assign(kNvramSize, 0x00);
        if (rom.valid && rom.flash.size() == VirusARomImage::kFlashSize) {
            std::memcpy(nvram.data() + 0x08000u, rom.flash.data() + 0x48000u, 0x8000u);
            std::memcpy(nvram.data() + 0x10000u, rom.flash.data() + 0x50000u, 0x8000u);
            std::memcpy(nvram.data() + 0x18000u, rom.flash.data() + 0x58000u, 0x8000u);
            std::memcpy(sysRam.data() + 0x2400u, rom.flash.data() + 0x0CBC1u, 0x0100u);
            sysRam[0x7F02u] = 0x00u;
            sysRam[0x7F03u] = 0x00u;
            sysRam[0x7F04u] = 0x01u;
            sysRam[0x7F05u] = 0x01u;
            sysRam[0x7F12u] = 0x00u;
            sysRam[0x7F13u] = 0x00u;
            sysRam[0x7F14u] = 0x00u;
            sysRam[0x7F15u] = 0x00u;
        }
    }
    switchRows_.fill(0);
    ledCols_.fill(0);
    prevP5_ = 0xFF;
    ledLatch_ = 0;
    ledLatchFresh_ = false;
    resamplePhase_ = 0.0;
    mcuFracRem_ = 0;
    mcuOvershoot_ = 0;
    hi08Touched_ = false;
    outHist_.clear();
    extHist_.clear();
    booted_ = false;
    const uint8_t* flashPtr = nullptr;
    if (rom.valid && rom.flash.size() == VirusARomImage::kFlashSize)
        flashPtr = rom.flash.data();
    uint8_t* sysPtr = nullptr;
    if (sysRam.size() >= kSysRamSize)
        sysPtr = sysRam.data();
    uint8_t* nvPtr = nullptr;
    if (nvram.size() >= kNvramSize)
        nvPtr = nvram.data();
    mcu.setFastMemory(flashPtr, sysPtr, nvPtr);
}

void VirusABoard::setHostSampleRate(double sampleRate) {
    hostSampleRate_ = (sampleRate > 8000.0 && std::isfinite(sampleRate)) ? sampleRate : 48000.0;
    resampleStep_ = kNativeSampleRate / hostSampleRate_;
    unityRate_ = (std::abs(hostSampleRate_ - kNativeSampleRate) <= 1.0);
    extDecimEnabled_ = (hostSampleRate_ > kNativeSampleRate + 1.0);
    if (unityRate_) {
        outFir_.configure(0, 0.0, kKaiserBeta, -1.0);
        outHist_.configure(0, 0);
        extFir_.configure(0, 0.0, kKaiserBeta, 1.0);
        extHist_.configure(0, 0);
        outLatencySamples_ = 0;
        return;
    }

    const int outTaps = (hostSampleRate_ < kNativeSampleRate) ? kLowRateOutTaps : kHighRateOutTaps;
    const double maxPassHz = kCs4390PassRatio * kNativeSampleRate;
    // Below native Fs, place stopband edge at host Nyquist using 96-tap Kaiser half-transition (~1.3 kHz).
    const double outFcHz = (hostSampleRate_ < kNativeSampleRate)
                               ? std::clamp(std::min(maxPassHz, 0.5 * hostSampleRate_ - 0.0277 * kNativeSampleRate),
                                            1000.0, maxPassHz)
                               : maxPassHz;
    outFir_.configure(outTaps, outFcHz / kNativeSampleRate, kKaiserBeta, -1.0);
    outHist_.configure(6, outTaps);
    outLatencySamples_ = static_cast<int>(std::lround(0.5 * static_cast<double>(outTaps - 1) *
                                                      hostSampleRate_ / kNativeSampleRate));

    if (extDecimEnabled_) {
        const double ratio = hostSampleRate_ / kNativeSampleRate;
        const int extTaps = std::clamp(static_cast<int>(std::ceil(32.0 * ratio)) * 2, kMinExtTaps, kMaxExtTaps);
        extFir_.configure(extTaps, maxPassHz / hostSampleRate_, kKaiserBeta, 1.0);
        extHist_.configure(2, extTaps);
        return;
    }
    extFir_.configure(0, 0.0, kKaiserBeta, 1.0);
    extHist_.configure(0, 0);
}

void VirusABoard::setPotRaw(int potIdx, uint8_t value0to255) {
    if (potIdx >= 0 && potIdx < 32)
        pots_[static_cast<size_t>(potIdx)] = value0to255;
}

uint8_t VirusABoard::getPotRaw(int potIdx) const {
    if (potIdx >= 0 && potIdx < 32)
        return pots_[static_cast<size_t>(potIdx)];
    return 0;
}

void VirusABoard::setSwitch(int switchIdx0to63, bool pressed) {
    if (switchIdx0to63 < 0 || switchIdx0to63 >= 64)
        return;
    const size_t row = static_cast<size_t>((switchIdx0to63 >> 3) & 7);
    const uint8_t mask = static_cast<uint8_t>(1u << (switchIdx0to63 & 7));
    switchRows_[row] = pressed ? static_cast<uint8_t>(switchRows_[row] | mask)
                               : static_cast<uint8_t>(switchRows_[row] & ~mask);
}

bool VirusABoard::getSwitch(int switchIdx0to63) const {
    if (switchIdx0to63 < 0 || switchIdx0to63 >= 64)
        return false;
    const size_t row = static_cast<size_t>((switchIdx0to63 >> 3) & 7);
    const uint8_t mask = static_cast<uint8_t>(1u << (switchIdx0to63 & 7));
    return (switchRows_[row] & mask) != 0;
}

void VirusABoard::pushMidiByte(uint8_t byte) {
    (void)mcu.queueUartRx(byte);
}

void VirusABoard::pushMidiMessage(const uint8_t* bytes, size_t len) {
    (void)mcu.queueUartRxMessage(bytes, len);
}

void VirusABoard::stepOneNativeFrame(int32_t extInL, int32_t extInR, float out6[6]) {
    // 1 native audio frame at 46,875 Hz = 21.3333 SAB 80C535 machine cycles (64/3)
    // and 1,408 DSP56303 cycles (2 ESSI0 stereo slots x 704 DSP cycles).
    const uint32_t totalMcu = 21u + ((mcuFracRem_ + 1u >= 3u) ? 1u : 0u);
    mcuFracRem_ = (mcuFracRem_ + 1u) % 3u;

    const uint32_t halfMcu = totalMcu >> 1;
    const uint32_t remMcu  = totalMcu - halfMcu;

    auto runInterleavedHalf = [&](uint32_t mcuBudget, bool isLeft, int32_t extSample) {
        dsp.clockEssi0Slot(isLeft, extSample);
        uint32_t mcuDone = mcuOvershoot_;
        int dspDone = 0;
        constexpr int kDspPerHalf = 704;
        while (mcuDone < mcuBudget) {
            hi08Touched_ = false;
            mcuDone += static_cast<uint32_t>(mcu.step());
            if (hi08Touched_ && !dsp.hi08.booting && dspDone < kDspPerHalf) {
                const int slice = std::min(64, kDspPerHalf - dspDone);
                dsp.runInstructions(slice);
                dspDone += slice;
                mcu.setInt0Level(dsp.hostHreqActive());
            }
        }
        mcuOvershoot_ = mcuDone - mcuBudget;
        if (!dsp.hi08.booting && dspDone < kDspPerHalf) {
            dsp.runInstructions(kDspPerHalf - dspDone);
            mcu.setInt0Level(dsp.hostHreqActive());
        }
        dsp.captureEssi0Tx(isLeft);
    };

    runInterleavedHalf(halfMcu, true, extInL);
    runInterleavedHalf(remMcu, false, extInR);

    constexpr float kScale = 1.0f / 8388608.0f;
    out6[0] = static_cast<float>(dsp.essi0.out1[0]) * kScale;
    out6[1] = static_cast<float>(dsp.essi0.out1[1]) * kScale;
    out6[2] = static_cast<float>(dsp.essi0.out2[0]) * kScale;
    out6[3] = static_cast<float>(dsp.essi0.out2[1]) * kScale;
    out6[4] = static_cast<float>(dsp.essi0.out3[0]) * kScale;
    out6[5] = static_cast<float>(dsp.essi0.out3[1]) * kScale;
}

bool VirusABoard::boot(int maxMs) {
    if (!rom.valid)
        return false;

    const int framesPerMs = 47;
    float scratch[6]{};
    // Run fast tight boot interleaving until DSP exits HI08 boot and LCD shows active patch (e.g., A000).
    for (int ms = 0; ms < maxMs; ++ms) {
        for (int f = 0; f < framesPerMs; ++f)
            stepOneNativeFrame(0, 0, scratch);

        char l0[17]{};
        char l1[17]{};
        copyLcdLine(lcd, 0, l0);
        copyLcdLine(lcd, 1, l1);
        const bool hasPatchTitle = (std::strstr(l0, "Overture") != nullptr) ||
                                   (std::strstr(l1, "Overture") != nullptr) ||
                                   (isBankChar(l0[2]) && isAsciiDigit(l0[3])) ||
                                   (isBankChar(l0[0]) && isAsciiDigit(l0[1]) && isAsciiDigit(l0[2]));
        if (!dsp.hi08.booting && dsp.essi0.txWriteCount > 64 && hasPatchTitle) {
            // Settle 80 ms so initial LCD/LED matrix and DSP voices stabilize cleanly.
            runMs(80);
            booted_ = true;
            return true;
        }
    }
    booted_ = (!dsp.hi08.booting && dsp.essi0.txWriteCount > 0);
    return booted_;
}

void VirusABoard::copyStateFrom(const VirusABoard& src) {
    if (&src == this)
        return;
    rom = src.rom;
    mcu = src.mcu;
    dsp = src.dsp;
    lcd = src.lcd;
    sysRam = src.sysRam;
    nvram = src.nvram;
    setHostSampleRate(src.hostSampleRate_);
    resamplePhase_ = src.resamplePhase_;
    mcuFracRem_ = src.mcuFracRem_;
    mcuOvershoot_ = src.mcuOvershoot_;
    outHist_ = src.outHist_;
    extHist_ = src.extHist_;
    booted_ = src.booted_;
    pots_ = src.pots_;
    switchRows_ = src.switchRows_;
    ledCols_ = src.ledCols_;
    prevP5_ = src.prevP5_;
    ledLatch_ = src.ledLatch_;
    ledLatchFresh_ = src.ledLatchFresh_;
    hi08Touched_ = false;
    wireCallbacks();
}

void VirusABoard::registerBundledRom(const VirusARomImage& image) {
    if (!image.valid || image.flash.size() != VirusARomImage::kFlashSize)
        return;
    auto& store = templateStore();
    std::lock_guard<std::mutex> lk(store.mutex);
    if (!store.ready.load(std::memory_order_relaxed) && !store.registeredRom.valid)
        store.registeredRom = image;
}

const VirusABoard& VirusABoard::bundledBootedTemplate() {
    auto& store = templateStore();
    if (store.ready.load(std::memory_order_acquire))
        return store.booted;
    std::lock_guard<std::mutex> lk(store.mutex);
    if (store.ready.load(std::memory_order_relaxed))
        return store.booted;
    VirusARomImage img;
    if (store.registeredRom.valid)
        img = store.registeredRom;
    if (!img.valid) {
        const std::string path = VirusARomLoader::findDefaultRomPath();
        if (!path.empty())
            (void)VirusARomLoader::loadFromFile(path, img);
    }
    if (!img.valid || !store.booted.loadRom(img) || !store.booted.boot(12000)) {
        static const VirusABoard kEmpty;
        return kEmpty;
    }
    store.registeredRom = VirusARomImage{};
    store.ready.store(true, std::memory_order_release);
    return store.booted;
}

void VirusABoard::runMs(int ms) {
    if (!rom.valid || ms <= 0)
        return;
    const int frames = static_cast<int>(std::llround(double(ms) * kNativeSampleRate / 1000.0));
    float scratch[6]{};
    for (int i = 0; i < frames; ++i)
        stepOneNativeFrame(0, 0, scratch);
}

void VirusABoard::renderHostBlock(float* out1L, float* out1R,
                                  float* out2L, float* out2R,
                                  float* out3L, float* out3R,
                                  const float* extInL, const float* extInR,
                                  int numSamples) {
    if (numSamples <= 0)
        return;
    if (!rom.valid) {
        const size_t bytes = static_cast<size_t>(numSamples) * sizeof(float);
        if (out1L) std::memset(out1L, 0, bytes);
        if (out1R) std::memset(out1R, 0, bytes);
        if (out2L) std::memset(out2L, 0, bytes);
        if (out2R) std::memset(out2R, 0, bytes);
        if (out3L) std::memset(out3L, 0, bytes);
        if (out3R) std::memset(out3R, 0, bytes);
        return;
    }

    if (unityRate_) {
        for (int i = 0; i < numSamples; ++i) {
            const int32_t inL = extInL ? floatToInt24(extInL[i]) : 0;
            const int32_t inR = extInR ? floatToInt24(extInR[i]) : 0;
            float frame[6]{};
            stepOneNativeFrame(inL, inR, frame);
            if (out1L) out1L[i] = flushDenormal(frame[0]);
            if (out1R) out1R[i] = flushDenormal(frame[1]);
            if (out2L) out2L[i] = flushDenormal(frame[2]);
            if (out2R) out2R[i] = flushDenormal(frame[3]);
            if (out3L) out3L[i] = flushDenormal(frame[4]);
            if (out3R) out3R[i] = flushDenormal(frame[5]);
        }
        return;
    }

    float* const outs[6] = { out1L, out1R, out2L, out2R, out3L, out3R };
    const bool useExtDecim = extDecimEnabled_ && (extInL != nullptr || extInR != nullptr);
    for (int i = 0; i < numSamples; ++i) {
        if (useExtDecim) {
            extHist_.advance();
            extHist_.writeNewest(0, extInL ? sanitizeExt(extInL[i]) : 0.0f);
            extHist_.writeNewest(1, extInR ? sanitizeExt(extInR[i]) : 0.0f);
        }

        resamplePhase_ += resampleStep_;
        while (resamplePhase_ >= 1.0) {
            resamplePhase_ -= 1.0;
            int32_t inL = 0;
            int32_t inR = 0;
            if (useExtDecim) {
                const float extFrac = std::clamp(static_cast<float>(resamplePhase_ / resampleStep_), 0.0f, 1.0f);
                if (extInL) inL = floatToInt24(flushDenormal(extFir_.eval(extHist_.readPtr(0), extFrac)));
                if (extInR) inR = floatToInt24(flushDenormal(extFir_.eval(extHist_.readPtr(1), extFrac)));
            } else {
                inL = extInL ? floatToInt24(extInL[i]) : 0;
                inR = extInR ? floatToInt24(extInR[i]) : 0;
            }
            float frame[6]{};
            stepOneNativeFrame(inL, inR, frame);
            outHist_.advance();
            for (int c = 0; c < 6; ++c)
                outHist_.writeNewest(c, flushDenormal(frame[c]));
        }

        const float frac = static_cast<float>(resamplePhase_);
        for (int c = 0; c < 6; ++c) {
            if (outs[c] != nullptr)
                outs[c][i] = flushDenormal(outFir_.eval(outHist_.readPtr(c), frac));
        }
    }
}

std::vector<uint8_t> VirusABoard::captureNvramState() const {
    std::vector<uint8_t> blob(kNvramSize + kSysRamSize);
    std::memcpy(blob.data(), nvram.data(), kNvramSize);
    std::memcpy(blob.data() + kNvramSize, sysRam.data(), kSysRamSize);
    return blob;
}

bool VirusABoard::restoreNvramState(const uint8_t* data, size_t size) {
    if (!data)
        return false;
    if (size == kNvramSize) {
        std::memcpy(nvram.data(), data, kNvramSize);
        return true;
    }
    if (size == kNvramSize + kSysRamSize) {
        std::memcpy(nvram.data(), data, kNvramSize);
        std::memcpy(sysRam.data(), data + kNvramSize, kSysRamSize);
        return true;
    }
    return false;
}

VirusABoard::Telemetry VirusABoard::captureTelemetry() const {
    Telemetry t;
    copyLcdLine(lcd, 0, t.lcdLine0);
    copyLcdLine(lcd, 1, t.lcdLine1);

    uint64_t bits = 0;
    for (int col = 0; col < 7; ++col) {
        const size_t addr = 0x7F52u + size_t(col) * 10u;
        const uint8_t b = (addr < sysRam.size()) ? sysRam[addr] : ledCols_[static_cast<size_t>(col)];
        bits |= (uint64_t(b) << (col * 8));
    }
    t.ledBits = bits;
    // Verified from DSP P:$029e0e..$029e35 + Vec $2A/$26:
    // LFO 1 (X:$05ef) -> X:$05f1 -> Timer 1 (TCPR1); LFO 2 (Y:$05ef) -> Y:$05f1 -> Timer 0 (TCPR0).
    t.lfo1LedPwm = dsp.getTimerPwmDuty(1);
    t.lfo2LedPwm = dsp.getTimerPwmDuty(0);
    t.dspPc = dsp.pc;
    t.mcuPc = mcu.PC;
    t.dspInsns = dsp.totalInsns;
    t.mcuCycles = mcu.totalCycles;
    t.unknownOps = dsp.unknownOpCount;
    t.essiFrames = dsp.essi0FrameCount;
    t.romValid = rom.valid;
    t.booted = booted_;
    return t;
}

} // namespace virusa
