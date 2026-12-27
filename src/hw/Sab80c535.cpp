/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/Sab80c535.h"

namespace virusa {

Sab80c535::Sab80c535() {
    reset();
}

void Sab80c535::reset() {
    PC = 0;
    SP = 0x07;
    DPL = 0;
    DPH = 0;
    ACC = 0;
    B = 0;
    PSW = 0;
    P0 = P1 = P2 = P3 = P4 = P5 = P6 = 0xFF;
    PCON = 0;
    TCON = TMOD = TL0 = TL1 = TH0 = TH1 = 0;
    SCON = SBUF_rx = SBUF_tx = 0;
    IEN0 = IP0 = IEN1 = IP1 = 0;
    IRCON = 0;
    T2CON = CRCL = CRCH = TL2 = TH2 = 0;
    ADCON = 0;
    ADDAT = 0;
    DAPR = 0;
    dbgUart9B = dbgUart9C = dbgUart9D = 0;
    iram.fill(0);

    totalCycles = 0;
    illegalCount = 0;
    uartRxDroppedCount = 0;
    irqDepth_ = 0;
    int0Low_ = false;
    int1Low_ = false;
    adcBusyCycles_ = 0;
    txBusyCycles_ = 0;
    rxPacingCycles_ = 0;
    rxReadGuard_ = 0;
    rxUnread_ = false;
    t2PrescaleRem_ = 0;
    t2PrevPinHigh_ = true;
    rxHead_ = 0;
    rxTail_ = 0;
}

void Sab80c535::setInt0Level(bool lowActive) {
    const bool fallingEdge = (!int0Low_ && lowActive);
    int0Low_ = lowActive;
    if ((TCON & 0x01u) == 0) {
        TCON = lowActive ? static_cast<uint8_t>(TCON | 0x02u)
                         : static_cast<uint8_t>(TCON & ~0x02u);
        return;
    }
    if (fallingEdge)
        TCON |= 0x02u;
}

void Sab80c535::setInt1Level(bool lowActive) {
    const bool fallingEdge = (!int1Low_ && lowActive);
    int1Low_ = lowActive;
    if ((TCON & 0x04u) == 0) {
        TCON = lowActive ? static_cast<uint8_t>(TCON | 0x08u)
                         : static_cast<uint8_t>(TCON & ~0x08u);
        return;
    }
    if (fallingEdge)
        TCON |= 0x08u;
}

bool Sab80c535::queueUartRx(uint8_t byte) {
    const size_t next = (rxHead_ + 1u) & (kUartQueueCap - 1u);
    if (next == rxTail_) {
        ++uartRxDroppedCount;
        return false;
    }
    rxRing_[rxHead_] = byte;
    rxHead_ = next;
    return true;
}

bool Sab80c535::queueUartRxMessage(const uint8_t* bytes, size_t len) {
    if (len == 0)
        return true;
    if (!bytes)
        return false;
    // Reject the whole message when it cannot fit so partial SysEx/channel bytes never corrupt framing.
    const size_t freeSlots = (kUartQueueCap - 1u) - pendingRxCount();
    if (len > freeSlots) {
        uartRxDroppedCount += static_cast<uint64_t>(len);
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        rxRing_[rxHead_] = bytes[i];
        rxHead_ = (rxHead_ + 1u) & (kUartQueueCap - 1u);
    }
    return true;
}

void Sab80c535::clearUartRx() {
    rxHead_ = 0;
    rxTail_ = 0;
    rxUnread_ = false;
    rxReadGuard_ = 0;
}

size_t Sab80c535::pendingRxCount() const {
    return (rxHead_ + kUartQueueCap - rxTail_) & (kUartQueueCap - 1u);
}

void Sab80c535::updateParity() {
    uint8_t v = ACC;
    v ^= static_cast<uint8_t>(v >> 4);
    v ^= static_cast<uint8_t>(v >> 2);
    v ^= static_cast<uint8_t>(v >> 1);
    PSW = (v & 1u) ? static_cast<uint8_t>(PSW | 0x01u) : static_cast<uint8_t>(PSW & 0xFEu);
}

void Sab80c535::startAdcConversion() {
    const uint8_t ch = ADCON & 0x07u;
    ADDAT = adcRead_ ? adcRead_(ch) : 0x00;
    ADCON |= 0x10u; // BSY = 1
    // Complete swiftly (2 machine cycles) so polling loops finish cleanly without stalling.
    adcBusyCycles_ = 2;
}

uint8_t Sab80c535::readDirect(uint8_t addr, bool rmw) {
    if (addr < 0x80)
        return iram[addr];
    switch (addr) {
        case 0x80: return P0;
        case 0x81: return SP;
        case 0x82: return DPL;
        case 0x83: return DPH;
        case 0x87: return PCON;
        case 0x88: return TCON;
        case 0x89: return TMOD;
        case 0x8A: return TL0;
        case 0x8B: return TL1;
        case 0x8C: return TH0;
        case 0x8D: return TH1;
        case 0x90: return (rmw || !p1Read_) ? P1 : static_cast<uint8_t>(P1 & p1Read_());
        case 0x98: return SCON;
        case 0x99:
            rxUnread_ = false;
            rxReadGuard_ = 0;
            return SBUF_rx;
        case 0x9B: return dbgUart9B;
        case 0x9C: return dbgUart9C;
        case 0x9D: return dbgUart9D;
        case 0xA0: return P2;
        case 0xA8: return IEN0;
        case 0xA9: return IP0;
        case 0xB0: return (rmw || !p3Read_) ? P3 : static_cast<uint8_t>(P3 & p3Read_());
        case 0xB8: return IEN1;
        case 0xB9: return IP1;
        case 0xC0: return IRCON;
        case 0xC8: return T2CON;
        case 0xCA: return CRCL;
        case 0xCB: return CRCH;
        case 0xCC: return TL2;
        case 0xCD: return TH2;
        case 0xD0: return PSW;
        case 0xD8: return ADCON;
        case 0xD9: return ADDAT;
        case 0xDA: return DAPR;
        case 0xE0: return ACC;
        case 0xE8: return (rmw || !p4Read_) ? P4 : static_cast<uint8_t>(P4 & p4Read_());
        case 0xF0: return B;
        case 0xF8: return P5;
        case 0xFA: return P6;
        default:   return 0xFF;
    }
}

void Sab80c535::writeDirect(uint8_t addr, uint8_t val) {
    if (addr < 0x80) {
        iram[addr] = val;
        return;
    }
    switch (addr) {
        case 0x80: P0 = val; return;
        case 0x81: SP = val; return;
        case 0x82: DPL = val; return;
        case 0x83: DPH = val; return;
        case 0x87: PCON = val; return;
        case 0x88: TCON = val; return;
        case 0x89: TMOD = val; return;
        case 0x8A: TL0 = val; return;
        case 0x8B: TL1 = val; return;
        case 0x8C: TH0 = val; return;
        case 0x8D: TH1 = val; return;
        case 0x90:
            P1 = val;
            if (p1Write_) p1Write_(P1);
            return;
        case 0x98:
            // Preserve unread SBUF_rx across JBC RI -> MOV A, SBUF even when pacing expired.
            if ((SCON & 0x01u) && !(val & 0x01u) && rxUnread_)
                rxReadGuard_ = 16;
            if (!(val & 0x10u)) {
                rxUnread_ = false;
                rxReadGuard_ = 0;
            }
            SCON = val;
            return;
        case 0x99:
            SBUF_tx = val;
            txBusyCycles_ = turboMidi_ ? 16 : 320;
            if (uartTxFn_) uartTxFn_(val);
            return;
        case 0x9B: dbgUart9B = val; return;
        case 0x9C: dbgUart9C = val; return;
        case 0x9D: dbgUart9D = val; return;
        case 0xA0: P2 = val; return;
        case 0xA8: IEN0 = val; return;
        case 0xA9: IP0 = val; return;
        case 0xB0:
            P3 = val;
            if (p3Write_) p3Write_(P3);
            return;
        case 0xB8: IEN1 = val; return;
        case 0xB9: IP1 = val; return;
        case 0xC0: IRCON = val; return;
        case 0xC8:
            // Avoid a phantom falling edge when entering counter mode while P1.7/T2 is already low.
            if ((val & 0x03u) == 2u && (T2CON & 0x03u) != 2u)
                t2PrevPinHigh_ = sampleT2PinHigh();
            T2CON = val;
            if ((val & 0x03u) == 0u || (val & 0x80u) == 0u)
                t2PrescaleRem_ = 0;
            return;
        case 0xCA: CRCL = val; return;
        case 0xCB: CRCH = val; return;
        case 0xCC: TL2 = val; return;
        case 0xCD: TH2 = val; return;
        case 0xD0: PSW = val; updateParity(); return;
        case 0xD8:
            // Preserve read-only BSY bit (bit 4) on writes to ADCON.
            ADCON = static_cast<uint8_t>((val & ~0x10u) | (ADCON & 0x10u));
            return;
        case 0xD9: ADDAT = val; return;
        case 0xDA:
            DAPR = val;
            startAdcConversion();
            return;
        case 0xE0: ACC = val; updateParity(); return;
        case 0xE8:
            P4 = val;
            if (p4Write_) p4Write_(P4);
            return;
        case 0xF0: B = val; return;
        case 0xF8:
            P5 = val;
            if (p5Write_) p5Write_(P5);
            return;
        case 0xFA: P6 = val; return;
        default: return;
    }
}

bool Sab80c535::readBit(uint8_t bitAddr, bool rmw) {
    if (bitAddr < 0x80) {
        const uint8_t byteAddr = static_cast<uint8_t>(0x20 + (bitAddr >> 3));
        return ((iram[byteAddr] >> (bitAddr & 7)) & 1u) != 0;
    }
    const uint8_t sfr = static_cast<uint8_t>(bitAddr & 0xF8u);
    const uint8_t v = readDirect(sfr, rmw);
    return ((v >> (bitAddr & 7)) & 1u) != 0;
}

void Sab80c535::writeBit(uint8_t bitAddr, bool val) {
    const uint8_t mask = static_cast<uint8_t>(1u << (bitAddr & 7));
    if (bitAddr < 0x80) {
        const uint8_t byteAddr = static_cast<uint8_t>(0x20 + (bitAddr >> 3));
        iram[byteAddr] = val ? static_cast<uint8_t>(iram[byteAddr] | mask)
                             : static_cast<uint8_t>(iram[byteAddr] & ~mask);
        return;
    }
    const uint8_t sfr = static_cast<uint8_t>(bitAddr & 0xF8u);
    uint8_t v = readDirect(sfr, true);
    v = val ? static_cast<uint8_t>(v | mask) : static_cast<uint8_t>(v & ~mask);
    writeDirect(sfr, v);
}

void Sab80c535::opAdd(uint8_t val, bool withCarry) {
    const uint8_t c = (withCarry && getCY()) ? 1 : 0;
    const uint16_t res = uint16_t(ACC) + uint16_t(val) + uint16_t(c);
    setAC(((ACC & 0x0Fu) + (val & 0x0Fu) + c) > 0x0Fu);
    setCY(res > 0xFFu);
    setOV(((~(ACC ^ val) & (ACC ^ uint8_t(res))) & 0x80u) != 0);
    ACC = static_cast<uint8_t>(res);
    updateParity();
}

void Sab80c535::opSubb(uint8_t val) {
    const uint8_t c = getCY() ? 1 : 0;
    const int res = int(ACC) - int(val) - int(c);
    setAC((int(ACC & 0x0Fu) - int(val & 0x0Fu) - int(c)) < 0);
    setCY(res < 0);
    setOV((((ACC ^ val) & (ACC ^ uint8_t(res))) & 0x80u) != 0);
    ACC = static_cast<uint8_t>(res);
    updateParity();
}

void Sab80c535::advancePeripherals(int cycles) {
    // Timer 0 (TR0 = TCON.4)
    if (TCON & 0x10u) {
        const uint8_t m0 = TMOD & 0x03u;
        if (m0 == 0) {
            uint32_t t = (uint32_t(TH0) << 5) | (TL0 & 0x1Fu);
            t += static_cast<uint32_t>(cycles);
            if (t >= 0x2000u) {
                TCON |= 0x20u;
                t &= 0x1FFFu;
            }
            TH0 = static_cast<uint8_t>(t >> 5);
            TL0 = static_cast<uint8_t>(t & 0x1Fu);
        }
        if (m0 == 1) {
            uint32_t t = (uint32_t(TH0) << 8) | TL0;
            t += static_cast<uint32_t>(cycles);
            if (t >= 0x10000u) {
                TCON |= 0x20u;
                t &= 0xFFFFu;
            }
            TH0 = static_cast<uint8_t>(t >> 8);
            TL0 = static_cast<uint8_t>(t & 0xFFu);
        }
        if (m0 == 2) {
            uint32_t t = uint32_t(TL0) + static_cast<uint32_t>(cycles);
            while (t >= 0x100u) {
                TCON |= 0x20u;
                t = t - 0x100u + TH0;
            }
            TL0 = static_cast<uint8_t>(t);
        }
    }

    // Timer 1 (TR1 = TCON.6)
    if (TCON & 0x40u) {
        const uint8_t m1 = (TMOD >> 4) & 0x03u;
        if (m1 == 1) {
            uint32_t t = (uint32_t(TH1) << 8) | TL1;
            t += static_cast<uint32_t>(cycles);
            if (t >= 0x10000u) {
                TCON |= 0x80u;
                t &= 0xFFFFu;
            }
            TH1 = static_cast<uint8_t>(t >> 8);
            TL1 = static_cast<uint8_t>(t & 0xFFu);
        }
        if (m1 == 2) {
            uint32_t reload = 256u - uint32_t(TH1);
            if (reload == 0) reload = 256u;
            const uint32_t t = uint32_t(TL1) + static_cast<uint32_t>(cycles);
            if (t >= 0x100u) {
                TCON |= 0x80u;
                TL1 = static_cast<uint8_t>(TH1 + ((t - 0x100u) % reload));
            }
            if (t < 0x100u)
                TL1 = static_cast<uint8_t>(t);
        }
    }

    // SAB 80C535 Timer 2 (T2CON.7 = T2PS: 0 = fosc/12, 1 = fosc/24;
    // T2CON.1:0 = T2I: 0 = stopped, 1 = timer, 2 = counter on P1.7/T2 1->0 edge, 3 = gated timer while P1.7/T2 high).
    const uint8_t t2i = T2CON & 0x03u;
    if (t2i != 0u) {
        uint32_t stepT2 = 0u;
        bool t2PinHigh = true;
        if (t2i >= 2u) {
            t2PinHigh = sampleT2PinHigh();
            const bool t2FallingEdge = t2PrevPinHigh_ && !t2PinHigh;
            t2PrevPinHigh_ = t2PinHigh;
            if (t2i == 2u)
                stepT2 = t2FallingEdge ? 1u : 0u;
        }
        if (t2i == 1u || (t2i == 3u && t2PinHigh)) {
            const uint32_t uCyc = static_cast<uint32_t>(cycles);
            if ((T2CON & 0x80u) != 0u) {
                const uint32_t acc = uint32_t(t2PrescaleRem_) + uCyc;
                stepT2 = acc >> 1;
                t2PrescaleRem_ = static_cast<uint8_t>(acc & 1u);
            }
            if ((T2CON & 0x80u) == 0u)
                stepT2 = uCyc;
        }
        if (stepT2 != 0u) {
            uint32_t t2 = (uint32_t(TH2) << 8) | TL2;
            t2 += stepT2;
            if (t2 >= 0x10000u) {
                IRCON |= 0x40u; // TF2 = IRCON.6 on SAB 80C535
                const bool autoReload = ((T2CON & 0x18u) != 0);
                const uint32_t reload = (uint32_t(CRCH) << 8) | CRCL;
                const uint32_t period = 0x10000u - reload;
                t2 = autoReload ? (reload + ((t2 - 0x10000u) % period)) : (t2 & 0xFFFFu);
            }
            TH2 = static_cast<uint8_t>(t2 >> 8);
            TL2 = static_cast<uint8_t>(t2 & 0xFFu);
        }
    }

    // 8-channel ADC completion
    if (adcBusyCycles_ > 0) {
        adcBusyCycles_ -= cycles;
        if (adcBusyCycles_ <= 0) {
            adcBusyCycles_ = 0;
            ADCON &= static_cast<uint8_t>(~0x10u); // Clear BSY
            IRCON |= 0x01u;                        // IADC = IRCON.0
        }
    }

    // UART TX completion
    if (txBusyCycles_ > 0) {
        txBusyCycles_ -= cycles;
        if (txBusyCycles_ <= 0) {
            txBusyCycles_ = 0;
            SCON |= 0x02u; // TI
        }
    }

    // UART RX delivery (31,250 baud = 320 us = 320 machine cycles per byte)
    if (rxPacingCycles_ > 0) {
        rxPacingCycles_ -= cycles;
        if (rxPacingCycles_ < 0)
            rxPacingCycles_ = 0;
    }
    if (rxReadGuard_ > 0) {
        rxReadGuard_ -= cycles;
        if (rxReadGuard_ < 0)
            rxReadGuard_ = 0;
    }
    if ((SCON & 0x10u) && rxHead_ != rxTail_ && rxPacingCycles_ == 0 &&
        (SCON & 0x01u) == 0 && (!rxUnread_ || rxReadGuard_ == 0)) {
        SBUF_rx = rxRing_[rxTail_];
        rxTail_ = (rxTail_ + 1u) & (kUartQueueCap - 1u);
        rxUnread_ = true;
        rxReadGuard_ = 0;
        SCON |= 0x01u; // RI
        rxPacingCycles_ = turboMidi_ ? 32 : 320;
    }
}

bool Sab80c535::checkInterrupts(int& cyclesOut) {
    const uint8_t pendingMask = enabledPendingIrqMask();
    if (pendingMask == 0)
        return false;
    const int curPrio = (irqDepth_ > 0) ? irqPrioStack_[irqDepth_ - 1] : -1;
    if (curPrio >= 3)
        return false;

    auto prioOf = [&](int bit) -> int {
        const int lo = (IP0 >> bit) & 1;
        const int hi = (IP1 >> bit) & 1;
        return (hi << 1) | lo;
    };

    // SAB 80C535 interrupt priority groups (bits 0..5 of IP0/IP1).
    struct IrqSrc {
        uint16_t vec;
        bool pending;
        int prio;
        uint8_t clearKind; // 0=none, 1=IE0(edge), 2=TF0, 3=IE1(edge), 4=TF1, 5=IADC
    };
    const IrqSrc srcs[7] = {
        { 0x0003, (pendingMask & 0x01u) != 0, prioOf(0), 1 },
        { 0x0043, (pendingMask & 0x40u) != 0, prioOf(0), 5 },
        { 0x000B, (pendingMask & 0x02u) != 0, prioOf(1), 2 },
        { 0x0013, (pendingMask & 0x04u) != 0, prioOf(2), 3 },
        { 0x001B, (pendingMask & 0x08u) != 0, prioOf(3), 4 },
        { 0x0023, (pendingMask & 0x10u) != 0, prioOf(4), 0 },
        { 0x002B, (pendingMask & 0x20u) != 0, prioOf(5), 0 },
    };

    int best = -1;
    int bestPrio = curPrio;
    for (int i = 0; i < 7; ++i) {
        if (srcs[i].pending && srcs[i].prio > bestPrio) {
            bestPrio = srcs[i].prio;
            best = i;
        }
    }
    if (best < 0)
        return false;

    const uint8_t ck = srcs[best].clearKind;
    if (ck == 1 && (TCON & 0x01u)) TCON &= static_cast<uint8_t>(~0x02u);
    if (ck == 2) TCON &= static_cast<uint8_t>(~0x20u);
    if (ck == 3 && (TCON & 0x04u)) TCON &= static_cast<uint8_t>(~0x08u);
    if (ck == 4) TCON &= static_cast<uint8_t>(~0x80u);
    if (ck == 5) IRCON &= static_cast<uint8_t>(~0x01u);

    if (irqDepth_ < 8)
        irqPrioStack_[irqDepth_++] = srcs[best].prio;

    push8(static_cast<uint8_t>(PC & 0xFFu));
    push8(static_cast<uint8_t>(PC >> 8));
    PC = srcs[best].vec;
    cyclesOut = 2;
    return true;
}

int Sab80c535::step() {
    int irqCyc = 0;
    if (enabledPendingIrqMask() != 0 && checkInterrupts(irqCyc)) {
        totalCycles += static_cast<uint64_t>(irqCyc);
        advancePeripherals(irqCyc);
        return irqCyc;
    }

    const uint8_t op = fetch();
    int cyc = 1;

    switch (op) {
        case 0x00: break; // NOP

        // AJMP / ACALL
        case 0x01: case 0x21: case 0x41: case 0x61:
        case 0x81: case 0xA1: case 0xC1: case 0xE1: {
            const uint8_t lo = fetch();
            PC = static_cast<uint16_t>((PC & 0xF800u) | (uint16_t(op & 0xE0u) << 3) | lo);
            cyc = 2;
            break;
        }
        case 0x11: case 0x31: case 0x51: case 0x71:
        case 0x91: case 0xB1: case 0xD1: case 0xF1: {
            const uint8_t lo = fetch();
            push8(static_cast<uint8_t>(PC & 0xFFu));
            push8(static_cast<uint8_t>(PC >> 8));
            PC = static_cast<uint16_t>((PC & 0xF800u) | (uint16_t(op & 0xE0u) << 3) | lo);
            cyc = 2;
            break;
        }

        case 0x02: {
            const uint8_t hi = fetch();
            const uint8_t lo = fetch();
            PC = static_cast<uint16_t>((uint16_t(hi) << 8) | lo);
            cyc = 2;
            break;
        }
        case 0x12: {
            const uint8_t hi = fetch();
            const uint8_t lo = fetch();
            push8(static_cast<uint8_t>(PC & 0xFFu));
            push8(static_cast<uint8_t>(PC >> 8));
            PC = static_cast<uint16_t>((uint16_t(hi) << 8) | lo);
            cyc = 2;
            break;
        }
        case 0x22: {
            const uint8_t hi = pop8();
            const uint8_t lo = pop8();
            PC = static_cast<uint16_t>((uint16_t(hi) << 8) | lo);
            cyc = 2;
            break;
        }
        case 0x32: {
            const uint8_t hi = pop8();
            const uint8_t lo = pop8();
            PC = static_cast<uint16_t>((uint16_t(hi) << 8) | lo);
            if (irqDepth_ > 0) --irqDepth_;
            cyc = 2;
            break;
        }

        // Rotates
        case 0x03: ACC = static_cast<uint8_t>((ACC >> 1) | (ACC << 7)); updateParity(); break;
        case 0x13: {
            const bool c = (ACC & 1u) != 0;
            ACC = static_cast<uint8_t>((ACC >> 1) | (getCY() ? 0x80u : 0u));
            setCY(c);
            updateParity();
            break;
        }
        case 0x23: ACC = static_cast<uint8_t>((ACC << 1) | (ACC >> 7)); updateParity(); break;
        case 0x33: {
            const bool c = (ACC & 0x80u) != 0;
            ACC = static_cast<uint8_t>((ACC << 1) | (getCY() ? 1u : 0u));
            setCY(c);
            updateParity();
            break;
        }

        // INC (unmasked 256-byte IRAM for @R0/@R1)
        case 0x04: ACC = static_cast<uint8_t>(ACC + 1); updateParity(); break;
        case 0x05: { const uint8_t a = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) + 1)); break; }
        case 0x06: case 0x07: { const uint8_t a = getR(op & 1); iram[a] = static_cast<uint8_t>(iram[a] + 1); break; }
        case 0x08: case 0x09: case 0x0A: case 0x0B:
        case 0x0C: case 0x0D: case 0x0E: case 0x0F:
            setR(op & 7, static_cast<uint8_t>(getR(op & 7) + 1));
            break;
        case 0xA3: {
            const uint16_t d = static_cast<uint16_t>(getDPTR() + 1);
            DPH = static_cast<uint8_t>(d >> 8);
            DPL = static_cast<uint8_t>(d & 0xFFu);
            cyc = 2;
            break;
        }

        // DEC
        case 0x14: ACC = static_cast<uint8_t>(ACC - 1); updateParity(); break;
        case 0x15: { const uint8_t a = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) - 1)); break; }
        case 0x16: case 0x17: { const uint8_t a = getR(op & 1); iram[a] = static_cast<uint8_t>(iram[a] - 1); break; }
        case 0x18: case 0x19: case 0x1A: case 0x1B:
        case 0x1C: case 0x1D: case 0x1E: case 0x1F:
            setR(op & 7, static_cast<uint8_t>(getR(op & 7) - 1));
            break;

        // Bit branches
        case 0x10: {
            const uint8_t b = fetch();
            const int8_t r = static_cast<int8_t>(fetch());
            if (readBit(b, true)) {
                writeBit(b, false);
                PC = static_cast<uint16_t>(PC + r);
            }
            cyc = 2;
            break;
        }
        case 0x20: {
            const uint8_t b = fetch();
            const int8_t r = static_cast<int8_t>(fetch());
            if (readBit(b)) PC = static_cast<uint16_t>(PC + r);
            cyc = 2;
            break;
        }
        case 0x30: {
            const uint8_t b = fetch();
            const int8_t r = static_cast<int8_t>(fetch());
            if (!readBit(b)) PC = static_cast<uint16_t>(PC + r);
            cyc = 2;
            break;
        }

        // Conditional & short jumps
        case 0x40: { const int8_t r = static_cast<int8_t>(fetch()); if (getCY()) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0x50: { const int8_t r = static_cast<int8_t>(fetch()); if (!getCY()) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0x60: { const int8_t r = static_cast<int8_t>(fetch()); if (ACC == 0) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0x70: { const int8_t r = static_cast<int8_t>(fetch()); if (ACC != 0) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0x80: { const int8_t r = static_cast<int8_t>(fetch()); PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0x73: PC = static_cast<uint16_t>(getDPTR() + ACC); cyc = 2; break; // JMP @A+DPTR

        // ADD
        case 0x24: opAdd(fetch(), false); break;
        case 0x25: opAdd(readDirect(fetch()), false); break;
        case 0x26: case 0x27: opAdd(iram[getR(op & 1)], false); break;
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x2C: case 0x2D: case 0x2E: case 0x2F: opAdd(getR(op & 7), false); break;

        // ADDC
        case 0x34: opAdd(fetch(), true); break;
        case 0x35: opAdd(readDirect(fetch()), true); break;
        case 0x36: case 0x37: opAdd(iram[getR(op & 1)], true); break;
        case 0x38: case 0x39: case 0x3A: case 0x3B:
        case 0x3C: case 0x3D: case 0x3E: case 0x3F: opAdd(getR(op & 7), true); break;

        // SUBB
        case 0x94: opSubb(fetch()); break;
        case 0x95: opSubb(readDirect(fetch())); break;
        case 0x96: case 0x97: opSubb(iram[getR(op & 1)]); break;
        case 0x98: case 0x99: case 0x9A: case 0x9B:
        case 0x9C: case 0x9D: case 0x9E: case 0x9F: opSubb(getR(op & 7)); break;

        // ORL
        case 0x42: { const uint8_t a = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) | ACC)); break; }
        case 0x43: { const uint8_t a = fetch(); const uint8_t im = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) | im)); cyc = 2; break; }
        case 0x44: ACC |= fetch(); updateParity(); break;
        case 0x45: ACC |= readDirect(fetch()); updateParity(); break;
        case 0x46: case 0x47: ACC |= iram[getR(op & 1)]; updateParity(); break;
        case 0x48: case 0x49: case 0x4A: case 0x4B:
        case 0x4C: case 0x4D: case 0x4E: case 0x4F: ACC |= getR(op & 7); updateParity(); break;
        case 0x72: { const bool b = readBit(fetch()); setCY(getCY() || b); cyc = 2; break; }
        case 0xA0: { const bool b = readBit(fetch()); setCY(getCY() || !b); cyc = 2; break; }

        // ANL
        case 0x52: { const uint8_t a = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) & ACC)); break; }
        case 0x53: { const uint8_t a = fetch(); const uint8_t im = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) & im)); cyc = 2; break; }
        case 0x54: ACC &= fetch(); updateParity(); break;
        case 0x55: ACC &= readDirect(fetch()); updateParity(); break;
        case 0x56: case 0x57: ACC &= iram[getR(op & 1)]; updateParity(); break;
        case 0x58: case 0x59: case 0x5A: case 0x5B:
        case 0x5C: case 0x5D: case 0x5E: case 0x5F: ACC &= getR(op & 7); updateParity(); break;
        case 0x82: { const bool b = readBit(fetch()); setCY(getCY() && b); cyc = 2; break; }
        case 0xB0: { const bool b = readBit(fetch()); setCY(getCY() && !b); cyc = 2; break; }

        // XRL
        case 0x62: { const uint8_t a = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) ^ ACC)); break; }
        case 0x63: { const uint8_t a = fetch(); const uint8_t im = fetch(); writeDirect(a, static_cast<uint8_t>(readDirect(a, true) ^ im)); cyc = 2; break; }
        case 0x64: ACC ^= fetch(); updateParity(); break;
        case 0x65: ACC ^= readDirect(fetch()); updateParity(); break;
        case 0x66: case 0x67: ACC ^= iram[getR(op & 1)]; updateParity(); break;
        case 0x68: case 0x69: case 0x6A: case 0x6B:
        case 0x6C: case 0x6D: case 0x6E: case 0x6F: ACC ^= getR(op & 7); updateParity(); break;

        // MOV
        case 0x74: ACC = fetch(); updateParity(); break;
        case 0x75: { const uint8_t a = fetch(); writeDirect(a, fetch()); cyc = 2; break; }
        case 0x76: case 0x77: iram[getR(op & 1)] = fetch(); break;
        case 0x78: case 0x79: case 0x7A: case 0x7B:
        case 0x7C: case 0x7D: case 0x7E: case 0x7F: setR(op & 7, fetch()); break;
        case 0x85: { const uint8_t src = fetch(); const uint8_t dst = fetch(); writeDirect(dst, readDirect(src)); cyc = 2; break; }
        case 0x86: case 0x87: writeDirect(fetch(), iram[getR(op & 1)]); cyc = 2; break;
        case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F: writeDirect(fetch(), getR(op & 7)); cyc = 2; break;
        case 0x90: DPH = fetch(); DPL = fetch(); cyc = 2; break;
        case 0xA6: case 0xA7: iram[getR(op & 1)] = readDirect(fetch()); cyc = 2; break;
        case 0xA8: case 0xA9: case 0xAA: case 0xAB:
        case 0xAC: case 0xAD: case 0xAE: case 0xAF: setR(op & 7, readDirect(fetch())); cyc = 2; break;
        case 0xE5: ACC = readDirect(fetch()); updateParity(); break;
        case 0xE6: case 0xE7: ACC = iram[getR(op & 1)]; updateParity(); break;
        case 0xE8: case 0xE9: case 0xEA: case 0xEB:
        case 0xEC: case 0xED: case 0xEE: case 0xEF: ACC = getR(op & 7); updateParity(); break;
        case 0xF5: writeDirect(fetch(), ACC); break;
        case 0xF6: case 0xF7: iram[getR(op & 1)] = ACC; break;
        case 0xF8: case 0xF9: case 0xFA: case 0xFB:
        case 0xFC: case 0xFD: case 0xFE: case 0xFF: setR(op & 7, ACC); break;

        // MOVC / MOVX
        case 0x83: ACC = codeByte(static_cast<uint16_t>(PC + ACC)); updateParity(); cyc = 2; break;
        case 0x93: ACC = codeByte(static_cast<uint16_t>(getDPTR() + ACC)); updateParity(); cyc = 2; break;
        case 0xE0: ACC = readXData(getDPTR()); updateParity(); cyc = 2; break;
        case 0xE2: case 0xE3: {
            const uint16_t ea = static_cast<uint16_t>((uint16_t(P2) << 8) | getR(op & 1));
            ACC = readXData(ea);
            updateParity();
            cyc = 2;
            break;
        }
        case 0xF0: writeXData(getDPTR(), ACC); cyc = 2; break;
        case 0xF2: case 0xF3: {
            const uint16_t ea = static_cast<uint16_t>((uint16_t(P2) << 8) | getR(op & 1));
            writeXData(ea, ACC);
            cyc = 2;
            break;
        }

        // MUL / DIV / DA / SWAP / CLR A / CPL A
        case 0xA4: {
            const uint16_t p = uint16_t(ACC) * uint16_t(B);
            ACC = static_cast<uint8_t>(p & 0xFFu);
            B = static_cast<uint8_t>(p >> 8);
            setCY(false);
            setOV(B != 0);
            updateParity();
            cyc = 4;
            break;
        }
        case 0x84: {
            setCY(false);
            if (B == 0) {
                setOV(true);
                cyc = 4;
                break;
            }
            const uint8_t q = ACC / B;
            const uint8_t r = ACC % B;
            ACC = q;
            B = r;
            setOV(false);
            updateParity();
            cyc = 4;
            break;
        }
        case 0xC4: ACC = static_cast<uint8_t>((ACC << 4) | (ACC >> 4)); updateParity(); break;
        case 0xD4: {
            uint16_t a = ACC;
            if ((a & 0x0Fu) > 9 || getAC()) a += 6;
            if (a > 0xFFu) setCY(true);
            if (((a >> 4) & 0x0Fu) > 9 || getCY()) {
                a += 0x60;
                setCY(true);
            }
            ACC = static_cast<uint8_t>(a);
            updateParity();
            break;
        }
        case 0xE4: ACC = 0; updateParity(); break;
        case 0xF4: ACC = static_cast<uint8_t>(~ACC); updateParity(); break;

        // Bit ops
        case 0x92: writeBit(fetch(), getCY()); cyc = 2; break;
        case 0xA2: setCY(readBit(fetch())); break;
        case 0xB2: { const uint8_t b = fetch(); writeBit(b, !readBit(b, true)); break; }
        case 0xB3: setCY(!getCY()); break;
        case 0xC2: writeBit(fetch(), false); break;
        case 0xC3: setCY(false); break;
        case 0xD2: writeBit(fetch(), true); break;
        case 0xD3: setCY(true); break;

        // PUSH / POP
        case 0xC0: push8(readDirect(fetch())); cyc = 2; break;
        case 0xD0: writeDirect(fetch(), pop8()); cyc = 2; break;

        // XCH / XCHD
        case 0xC5: { const uint8_t a = fetch(); const uint8_t t = readDirect(a); writeDirect(a, ACC); ACC = t; updateParity(); break; }
        case 0xC6: case 0xC7: { const uint8_t a = getR(op & 1); const uint8_t t = iram[a]; iram[a] = ACC; ACC = t; updateParity(); break; }
        case 0xC8: case 0xC9: case 0xCA: case 0xCB:
        case 0xCC: case 0xCD: case 0xCE: case 0xCF: { const uint8_t t = getR(op & 7); setR(op & 7, ACC); ACC = t; updateParity(); break; }
        case 0xD6: case 0xD7: {
            const uint8_t a = getR(op & 1);
            const uint8_t t = iram[a];
            iram[a] = static_cast<uint8_t>((t & 0xF0u) | (ACC & 0x0Fu));
            ACC = static_cast<uint8_t>((ACC & 0xF0u) | (t & 0x0Fu));
            updateParity();
            break;
        }

        // CJNE
        case 0xB4: { const uint8_t im = fetch(); const int8_t r = static_cast<int8_t>(fetch()); setCY(ACC < im); if (ACC != im) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0xB5: { const uint8_t v = readDirect(fetch()); const int8_t r = static_cast<int8_t>(fetch()); setCY(ACC < v); if (ACC != v) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0xB6: case 0xB7: { const uint8_t v = iram[getR(op & 1)]; const uint8_t im = fetch(); const int8_t r = static_cast<int8_t>(fetch()); setCY(v < im); if (v != im) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF: { const uint8_t v = getR(op & 7); const uint8_t im = fetch(); const int8_t r = static_cast<int8_t>(fetch()); setCY(v < im); if (v != im) PC = static_cast<uint16_t>(PC + r); cyc = 2; break; }

        // DJNZ
        case 0xD5: {
            const uint8_t a = fetch();
            const int8_t r = static_cast<int8_t>(fetch());
            const uint8_t v = static_cast<uint8_t>(readDirect(a, true) - 1);
            writeDirect(a, v);
            if (v != 0) PC = static_cast<uint16_t>(PC + r);
            cyc = 2;
            break;
        }
        case 0xD8: case 0xD9: case 0xDA: case 0xDB:
        case 0xDC: case 0xDD: case 0xDE: case 0xDF: {
            const int8_t r = static_cast<int8_t>(fetch());
            const uint8_t v = static_cast<uint8_t>(getR(op & 7) - 1);
            setR(op & 7, v);
            if (v != 0) PC = static_cast<uint16_t>(PC + r);
            cyc = 2;
            break;
        }

        default:
            ++illegalCount;
            break;
    }

    totalCycles += static_cast<uint64_t>(cyc);
    advancePeripherals(cyc);
    return cyc;
}

} // namespace virusa
