/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "hw/Dsp56303.h"
#include "hw/Sab80c535.h"
#include "hw/VirusARomLoader.h"

#include <array>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace virusa {

// Complete Access Virus A hardware board:
// Siemens SAB 80C535-N (12 MHz) + Motorola DSP56303 (66 MHz) + 512 KB AM29F040 Flash
// + 32 KB system RAM + 128 KB battery-backed SRAM (4 x 32 KB banks) + 4-bit HD44780 2x16 LCD
// + 4x8 switch matrix (27 buttons) + 7x8 LED matrix (50 LEDs) + 2 DSP PWM LFO Rate LEDs
// + 4x8 ADC knob mux (32 pots) + 46,875 Hz native audio -> host rate polyphase FIR resampler.
class VirusABoard {
public:
    static constexpr double kNativeSampleRate = 46875.0; // 12 MHz / 256
    static constexpr size_t kSysRamSize       = 32768;
    static constexpr size_t kNvramSize        = 131072;  // 4 x 32 KB SRAM banks

    // Kaiser-windowed sinc polyphase FIR kernel (shared by output resampler and EXT IN decimator).
    struct PolyphaseFir {
        static constexpr int kPhases = 64;
        int taps = 0;
        std::vector<float> table; // (kPhases + 1) rows x taps

        void configure(int numTaps, double fcNorm, double beta, double fracSign);
        float eval(const float* histAtPos, float frac01) const noexcept;
    };

    // Double-buffered circular sample history allowing contiguous branchless FIR reads.
    struct FirHistory {
        int channels = 0;
        int taps = 0;
        int pos = 0;
        std::vector<float> data; // channels * 2 * taps

        void configure(int numChannels, int numTaps);
        void clear() noexcept;
        void advance() noexcept;
        void writeNewest(int ch, float value) noexcept;
        const float* readPtr(int ch) const noexcept;
    };

    struct LcdState {
        std::array<uint8_t, 128> ddram{};
        std::array<uint8_t, 64>  cgram{};
        uint8_t ddramAddr = 0;
        uint8_t cgramAddr = 0;
        bool inCgram = false;
        bool fourBitMode = true;
        bool highNibblePending = false;
        uint8_t highNibble = 0;
        uint8_t prevP1 = 0xFF;
        bool displayOn = true;
        bool cursorOn = false;
        bool blinkOn = false;
        bool increment = true;

        std::string line(int row) const;
    };

    struct Telemetry {
        char lcdLine0[17]{};
        char lcdLine1[17]{};
        uint64_t ledBits = 0;       // 56 bits = 7 cols x 8 bits (50 steady yellow LEDs)
        float lfo1LedPwm = 0.0f;    // Continuous 10-bit DSP Timer PWM
        float lfo2LedPwm = 0.0f;
        uint32_t dspPc = 0;
        uint16_t mcuPc = 0;
        uint64_t dspInsns = 0;
        uint64_t mcuCycles = 0;
        uint32_t unknownOps = 0;
        uint32_t essiFrames = 0;
        bool romValid = false;
        bool booted = false;
    };

    using MidiOutFn = std::function<void(uint8_t byte)>;

    VirusABoard();

    bool loadRom(const VirusARomImage& image);
    void reset(bool preserveNvram = true);
    bool boot(int maxMs = 8000);
    // Copy complete booted silicon state from another instance and re-wire bus callbacks.
    void copyStateFrom(const VirusABoard& src);
    // Register the bundled OS 2.80 ROM image (used by bundledBootedTemplate before first boot).
    static void registerBundledRom(const VirusARomImage& image);
    // Lazy once-per-process cold-booted board on the bundled OS 2.80 ROM for fast plugin instantiation.
    static const VirusABoard& bundledBootedTemplate();

    void setHostSampleRate(double sampleRate);
    double getHostSampleRate() const { return hostSampleRate_; }
    int latencyHostSamples() const noexcept { return outLatencySamples_; }
    void setMidiOutCallback(MidiOutFn fn) { midiOutFn_ = std::move(fn); }
    void setTurboMidi(bool turbo) { mcu.setTurboMidi(turbo); }

    // Panel inputs (32 analog pots 0..255, 27 matrix buttons across rows 0..7 / bits 0..7)
    void setPotRaw(int potIdx, uint8_t value0to255);
    uint8_t getPotRaw(int potIdx) const;
    void setSwitch(int switchIdx0to63, bool pressed);
    bool getSwitch(int switchIdx0to63) const;

    // MIDI In (31,250 baud UART into SAB 80C535)
    void pushMidiByte(uint8_t byte);
    void pushMidiMessage(const uint8_t* bytes, size_t len);

    // Run native emulation for `ms` milliseconds (useful for tests & cold boot).
    void runMs(int ms);

    // Render `numSamples` stereo frames at host sample rate (OUT 1 main + optional OUT 2/3 & EXT IN).
    void renderHostBlock(float* out1L, float* out1R,
                         float* out2L, float* out2R,
                         float* out3L, float* out3R,
                         const float* extInL, const float* extInR,
                         int numSamples);

    // Battery-backed SRAM persistence (128 KB NVRAM + 32 KB system/global RAM).
    std::vector<uint8_t> captureNvramState() const;
    bool restoreNvramState(const uint8_t* data, size_t size);

    Telemetry captureTelemetry() const;
    bool isBooted() const { return booted_; }

    VirusARomImage rom;
    Sab80c535 mcu;
    Dsp56303 dsp;
    LcdState lcd;
    std::vector<uint8_t> sysRam; // 32 KB (0x0000..0x7FFF)
    std::vector<uint8_t> nvram;  // 128 KB (4 x 32 KB SRAM banks at 0x8000..0xFFFF)

private:
    void wireCallbacks();
    void handleLcdPortWrite(uint8_t val);
    void execLcdByte(uint8_t byte, bool isData);
    void handleLedLatchPort5(uint8_t val);
    void stepOneNativeFrame(int32_t extInL, int32_t extInR, float out6[6]);
    void refreshLedMatrixFromRam();

    double hostSampleRate_ = 48000.0;
    double resampleStep_ = kNativeSampleRate / 48000.0;
    double resamplePhase_ = 0.0;
    uint32_t mcuFracRem_ = 0;
    uint32_t mcuOvershoot_ = 0;

    // Kaiser-windowed sinc polyphase FIR resampler (6 output channels) and
    // matching EXT IN anti-aliasing decimator when hostSampleRate_ > kNativeSampleRate.
    PolyphaseFir outFir_;
    FirHistory outHist_;
    PolyphaseFir extFir_;
    FirHistory extHist_;
    bool extDecimEnabled_ = false;
    bool unityRate_ = false;
    int outLatencySamples_ = 0;
    bool booted_ = false;

    std::array<uint8_t, 32> pots_{};
    std::array<uint8_t, 8> switchRows_{};
    std::array<uint8_t, 7> ledCols_{};
    uint8_t prevP5_ = 0xFF;
    uint8_t ledLatch_ = 0;
    bool ledLatchFresh_ = false;
    bool hi08Touched_ = false;
    MidiOutFn midiOutFn_;
};

} // namespace virusa
