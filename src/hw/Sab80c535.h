/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include <array>
#include <cstdint>
#include <functional>

namespace virusa {

// Siemens SAB 80C535-N (12 MHz XTAL -> 1 MHz machine cycles) microcontroller core.
// Clean-room implementation supporting 256-byte IRAM (unmasked indirect/stack),
// Timer 0/1/2 (16-bit auto-reload via CRCL/CRCH + IRCON.6 TF2), 8-channel 8-bit ADC
// (ADCON/ADDAT/DAPR), Ports P0..P6, extended interrupts (IEN0/IEN1/IP0/IP1/IRCON),
// and zero-allocation 31,250 baud MIDI UART.
class Sab80c535 {
public:
    static constexpr double kMachineCycleHz = 1000000.0; // 12 MHz / 12
    static constexpr size_t kUartQueueCap = 65536;
    static_assert((kUartQueueCap & (kUartQueueCap - 1u)) == 0, "kUartQueueCap must be a power of two");

    using CodeReadFn   = std::function<uint8_t(uint16_t addr)>;
    using XDataReadFn  = std::function<uint8_t(uint16_t addr)>;
    using XDataWriteFn = std::function<void(uint16_t addr, uint8_t val)>;
    using PortReadFn   = std::function<uint8_t()>;
    using PortWriteFn  = std::function<void(uint8_t val)>;
    using AdcReadFn    = std::function<uint8_t(uint8_t channel)>;
    using UartTxFn     = std::function<void(uint8_t byte)>;

    Sab80c535();

    void setCodeBus(CodeReadFn r) { codeRead_ = std::move(r); }
    void setXDataBus(XDataReadFn r, XDataWriteFn w) { xRead_ = std::move(r); xWrite_ = std::move(w); }
    void setFastMemory(const uint8_t* flash512k, uint8_t* sysRam32k, uint8_t* nvram128k) noexcept {
        fastFlash_ = flash512k;
        fastSysRam_ = sysRam32k;
        fastNvram_ = nvram128k;
    }
    void setPort1Callbacks(PortReadFn r, PortWriteFn w) { p1Read_ = std::move(r); p1Write_ = std::move(w); }
    void setPort3Callbacks(PortReadFn r, PortWriteFn w) { p3Read_ = std::move(r); p3Write_ = std::move(w); }
    void setPort4Callbacks(PortReadFn r, PortWriteFn w) { p4Read_ = std::move(r); p4Write_ = std::move(w); }
    void setPort5Write(PortWriteFn w) { p5Write_ = std::move(w); }
    void setAdcCallback(AdcReadFn fn) { adcRead_ = std::move(fn); }
    void setUartTxCallback(UartTxFn fn) { uartTxFn_ = std::move(fn); }

    void reset();
    int step();

    // External interrupt pin /INT0 (level- or edge-triggered per TCON.0 IT0).
    void setInt0Level(bool lowActive);
    void setInt1Level(bool lowActive);

    // Zero-alloc fixed ring buffer for incoming MIDI bytes.
    bool queueUartRx(uint8_t byte);
    bool queueUartRxMessage(const uint8_t* bytes, size_t len);
    void clearUartRx();
    void setTurboMidi(bool turbo) { turboMidi_ = turbo; }
    size_t pendingRxCount() const;

    // CPU & SAB 80C535 SFR state
    uint16_t PC = 0;
    uint8_t SP = 0x07;
    uint8_t DPL = 0;
    uint8_t DPH = 0;
    uint8_t ACC = 0;
    uint8_t B = 0;
    uint8_t PSW = 0;
    uint8_t P0 = 0xFF;
    uint8_t P1 = 0xFF;
    uint8_t P2 = 0xFF;
    uint8_t P3 = 0xFF;
    uint8_t P4 = 0xFF;
    uint8_t P5 = 0xFF;
    uint8_t P6 = 0xFF;
    uint8_t PCON = 0;
    uint8_t TCON = 0;
    uint8_t TMOD = 0;
    uint8_t TL0 = 0;
    uint8_t TL1 = 0;
    uint8_t TH0 = 0;
    uint8_t TH1 = 0;
    uint8_t SCON = 0;
    uint8_t SBUF_rx = 0;
    uint8_t SBUF_tx = 0;
    uint8_t IEN0 = 0;
    uint8_t IP0 = 0;
    uint8_t IEN1 = 0;
    uint8_t IP1 = 0;
    uint8_t IRCON = 0;
    uint8_t T2CON = 0;
    uint8_t CRCL = 0;
    uint8_t CRCH = 0;
    uint8_t TL2 = 0;
    uint8_t TH2 = 0;
    uint8_t ADCON = 0;
    uint8_t ADDAT = 0;
    uint8_t DAPR = 0;
    uint8_t dbgUart9B = 0;
    uint8_t dbgUart9C = 0;
    uint8_t dbgUart9D = 0;

    // Full 256-byte internal RAM (direct 0x80..0xFF -> SFR, indirect/stack -> iram[0x80..0xFF]).
    std::array<uint8_t, 256> iram{};

    uint64_t totalCycles = 0;
    uint32_t illegalCount = 0;
    uint64_t uartRxDroppedCount = 0;

    uint16_t getDPTR() const { return static_cast<uint16_t>((uint16_t(DPH) << 8) | DPL); }

private:
    CodeReadFn codeRead_;
    XDataReadFn xRead_;
    XDataWriteFn xWrite_;
    const uint8_t* fastFlash_ = nullptr;
    uint8_t* fastSysRam_ = nullptr;
    uint8_t* fastNvram_ = nullptr;
    PortReadFn p1Read_;
    PortWriteFn p1Write_;
    PortReadFn p3Read_;
    PortWriteFn p3Write_;
    PortReadFn p4Read_;
    PortWriteFn p4Write_;
    PortWriteFn p5Write_;
    AdcReadFn adcRead_;
    UartTxFn uartTxFn_;

    int irqDepth_ = 0;
    int irqPrioStack_[8]{};
    bool int0Low_ = false;
    bool int1Low_ = false;
    int adcBusyCycles_ = 0;
    int txBusyCycles_ = 0;
    int rxPacingCycles_ = 0;
    int rxReadGuard_ = 0;
    bool rxUnread_ = false;
    bool turboMidi_ = false;
    uint8_t t2PrescaleRem_ = 0;
    bool t2PrevPinHigh_ = true;

    std::array<uint8_t, kUartQueueCap> rxRing_{};
    size_t rxHead_ = 0;
    size_t rxTail_ = 0;

    uint8_t codeByte(uint16_t addr) const {
        if (fastFlash_ != nullptr) {
            if (addr < 0x8000u)
                return fastFlash_[addr];
            const uint32_t sector = (P5 >> 4) & 0x0Fu;
            return fastFlash_[sector * 0x8000u + (addr & 0x7FFFu)];
        }
        return codeRead_ ? codeRead_(addr) : 0xFF;
    }
    uint8_t readXData(uint16_t addr) {
        if (fastSysRam_ != nullptr && !((addr & 0xFFF8u) == 0x0400u && (P3 & 0x08u) == 0u)) {
            if (addr < 0x8000u)
                return fastSysRam_[addr];
            const uint32_t bank = (P5 >> 4) & 3u;
            return fastNvram_[bank * 0x8000u + (addr & 0x7FFFu)];
        }
        return xRead_ ? xRead_(addr) : 0xFF;
    }
    void writeXData(uint16_t addr, uint8_t val) {
        if (fastSysRam_ != nullptr && !((addr & 0xFFF8u) == 0x0400u && (P3 & 0x08u) == 0u)) {
            if (addr < 0x8000u) {
                fastSysRam_[addr] = val;
                return;
            }
            const uint32_t bank = (P5 >> 4) & 3u;
            fastNvram_[bank * 0x8000u + (addr & 0x7FFFu)] = val;
            return;
        }
        if (xWrite_)
            xWrite_(addr, val);
    }
    uint8_t fetch() { return codeByte(PC++); }

    uint8_t regIdx(int r) const { return static_cast<uint8_t>((PSW & 0x18u) | (r & 7)); }
    uint8_t getR(int r) const { return iram[regIdx(r)]; }
    void setR(int r, uint8_t v) { iram[regIdx(r)] = v; }

    void updateParity();
    bool getCY() const { return (PSW & 0x80u) != 0; }
    void setCY(bool c) { PSW = c ? static_cast<uint8_t>(PSW | 0x80u) : static_cast<uint8_t>(PSW & 0x7Fu); }
    bool getAC() const { return (PSW & 0x40u) != 0; }
    void setAC(bool c) { PSW = c ? static_cast<uint8_t>(PSW | 0x40u) : static_cast<uint8_t>(PSW & 0xBFu); }
    void setOV(bool c) { PSW = c ? static_cast<uint8_t>(PSW | 0x04u) : static_cast<uint8_t>(PSW & 0xFBu); }

    uint8_t readDirect(uint8_t addr, bool rmw = false);
    void writeDirect(uint8_t addr, uint8_t val);
    bool readBit(uint8_t bitAddr, bool rmw = false);
    void writeBit(uint8_t bitAddr, bool val);

    void push8(uint8_t v) { SP = static_cast<uint8_t>(SP + 1); iram[SP] = v; }
    uint8_t pop8() { const uint8_t v = iram[SP]; SP = static_cast<uint8_t>(SP - 1); return v; }

    void opAdd(uint8_t val, bool withCarry);
    void opSubb(uint8_t val);
    void startAdcConversion();
    inline uint8_t enabledPendingIrqMask() const noexcept {
        if ((IEN0 & 0x80u) == 0)
            return 0;
        const uint8_t tcon = static_cast<uint8_t>(((TCON >> 1) & 0x05u) | ((TCON >> 4) & 0x0Au));
        const uint8_t en0 = static_cast<uint8_t>(
            IEN0 & (tcon | ((SCON & 0x03u) ? 0x10u : 0u) | ((IRCON & 0xC0u) ? 0x20u : 0u)));
        const uint8_t en1 = static_cast<uint8_t>((IEN1 & IRCON & 0x01u) << 6);
        return static_cast<uint8_t>(en0 | en1);
    }
    bool sampleT2PinHigh() const {
        const uint8_t pin = p1Read_ ? static_cast<uint8_t>(P1 & p1Read_()) : P1;
        return (pin & 0x80u) != 0u;
    }
    void advancePeripherals(int cycles);
    bool checkInterrupts(int& cyclesOut);
};

} // namespace virusa
