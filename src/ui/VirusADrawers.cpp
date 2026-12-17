/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "ui/VirusADrawers.h"
#include "ui/VirusAPanel.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace virusa::ui {

namespace {

constexpr std::array<const char*, 7> kTabNames = {{
    "OSC & MIX", "FILTERS+", "LFO & MOD", "ARP & CLK", "FX & VOC", "CONTROL", "16-PART MULTI"
}};

constexpr std::array<const char*, 6> kSectionKeys = {{
    "Osc & Mix", "Filters+", "LFO & Mod", "Arp & Clk", "FX & Voc", "Control"
}};

void drawMeterBar(juce::Graphics& g, juce::Rectangle<float> r, float level01, juce::Colour hiCol) {
    const float v = std::clamp(level01, 0.0f, 1.0f);
    g.setColour(juce::Colour(0xff0b0c0f));
    g.fillRoundedRectangle(r, 2.0f);
    if (v > 0.005f) {
        auto fill = r.reduced(1.0f).withWidth((r.getWidth() - 2.0f) * v);
        juce::ColourGradient grad(juce::Colour(0xff67c92a), r.getX(), 0.0f,
                                  hiCol, r.getRight(), 0.0f, false);
        grad.addColour(0.75, col::ledAura);
        g.setGradientFill(grad);
        g.fillRoundedRectangle(fill, 1.5f);
    }
    g.setColour(juce::Colour(0xff2b2f3a));
    g.drawRoundedRectangle(r, 2.0f, 0.8f);
}

} // namespace

VirusADeepDrawer::VirusADeepDrawer(OpenVirusAProcessor& proc, VirusALook& look)
    : proc_(proc), look_(look) {
    multiVol_.fill(100);
    multiPan_.fill(64);
    setInterceptsMouseClicks(true, true);
}

VirusADeepDrawer::~VirusADeepDrawer() {
    juce::PopupMenu::dismissAllActiveMenus();
    if (dragCell_ >= 0 && dragCell_ < static_cast<int>(cells_.size()) &&
        cells_[static_cast<size_t>(dragCell_)].def != nullptr) {
        proc_.uiEndParamGesture(cells_[static_cast<size_t>(dragCell_)].def->id);
    }
}

void VirusADeepDrawer::setActiveTab(int tabIdx) {
    const int clamped = std::clamp(tabIdx, 0, static_cast<int>(kTabNames.size()) - 1);
    if (clamped == activeTab_)
        return;
    activeTab_ = clamped;
    rebuildCells();
    repaint();
}

void VirusADeepDrawer::resized() {
    rebuildCells();
}

void VirusADeepDrawer::rebuildCells() {
    cells_.clear();
    const float w = static_cast<float>(getWidth());
    const float h = static_cast<float>(getHeight());
    if (w < 80.0f || h < 80.0f)
        return;

    const float padX = 48.0f;
    const float tabY = 10.0f;
    const float tabH = 24.0f;
    const float tabGap = 6.0f;
    const float tabW = std::min(156.0f, (w - padX * 2.0f - tabGap * 6.0f) / 7.0f);
    for (size_t i = 0; i < tabRects_.size(); ++i)
        tabRects_[i] = { padX + static_cast<float>(i) * (tabW + tabGap), tabY, tabW, tabH };

    const float gridX = padX;
    const float gridY = 44.0f;
    const float gridW = w - padX * 2.0f;
    const float gridH = h - gridY - 12.0f;

    if (activeTab_ == 6) {
        const float colW = gridW / 16.0f;
        for (int p = 0; p < 16; ++p) {
            const float cx = gridX + static_cast<float>(p) * colW;
            cells_.push_back({ { cx + 3.0f, gridY + 20.0f, colW - 6.0f, gridH * 0.44f }, nullptr, p, false });
            cells_.push_back({ { cx + 3.0f, gridY + 24.0f + gridH * 0.48f, colW - 6.0f, gridH * 0.34f }, nullptr, p, true });
        }
        return;
    }

    const char* key = kSectionKeys[static_cast<size_t>(activeTab_)];
    std::vector<const params::DeepParamDef*> list;
    for (const auto& d : params::kDeepParams) {
        if (std::strcmp(d.section, key) == 0)
            list.push_back(&d);
    }
    for (const auto& c : params::kControlParams) {
        if (std::strcmp(c.section, key) == 0)
            list.push_back(&c);
    }
    if (list.empty())
        return;

    const int cols = (list.size() <= 8) ? 8 : std::min(8, static_cast<int>((list.size() + 1) / 2));
    const int rows = static_cast<int>((list.size() + static_cast<size_t>(cols) - 1) / static_cast<size_t>(cols));
    const float gap = 8.0f;
    const float cw = (gridW - gap * static_cast<float>(cols - 1)) / static_cast<float>(cols);
    const float ch = (gridH - gap * static_cast<float>(std::max(1, rows) - 1)) / static_cast<float>(std::max(1, rows));
    for (size_t i = 0; i < list.size(); ++i) {
        const int r = static_cast<int>(i) / cols;
        const int c = static_cast<int>(i) % cols;
        cells_.push_back({
            { gridX + static_cast<float>(c) * (cw + gap),
              gridY + static_cast<float>(r) * (ch + gap), cw, ch },
            list[i], -1, false
        });
    }
}

juce::String VirusADeepDrawer::formatParamValue(const params::DeepParamDef& d, int val) const {
    if (std::strcmp(d.id, "saturation_curve") == 0 && val >= 0 && val < 7)
        return params::kSaturationNames[val];
    if (std::strcmp(d.id, "arp_mode") == 0 && val >= 0 && val < 7)
        return params::kArpModeNames[val];
    if (std::strcmp(d.id, "key_mode") == 0 && val >= 0 && val < 6)
        return params::kKeyModeNames[val];
    if (std::strcmp(d.id, "vocoder_mode") == 0 && val >= 0 && val < 13)
        return params::kVocoderModeNames[val];
    if (std::strstr(d.id, "assign_dest") != nullptr && val == 0)
        return "Off";
    if (std::strcmp(d.id, "global_led_mode") == 0) {
        static constexpr const char* kLed[3] = { "LFO", "Input", "Auto" };
        if (val >= 0 && val < 3)
            return kLed[val];
    }
    if (std::strcmp(d.id, "lfo3_shape") == 0) {
        static constexpr const char* kShp[6] = { "Sine", "Tri", "Saw", "Square", "S&H", "S&G" };
        if (val >= 0 && val < 6)
            return kShp[val];
    }
    if (std::strcmp(d.id, "lfo3_dest") == 0) {
        static constexpr const char* kDst[6] = { "Osc 1+2", "Osc 1", "Osc 2", "PW 1+2", "Reso", "Sync" };
        if (val >= 0 && val < 6)
            return kDst[val];
    }
    if (std::strstr(d.id, "_clock") != nullptr) {
        static constexpr const char* kClk[17] = {
            "Off", "1/64", "1/32", "1/16", "1/8", "1/4", "1/2", "3/64",
            "3/32", "3/16", "3/8", "1/24", "1/12", "1/6", "1/3", "2/3", "1/1"
        };
        if (val >= 0 && val < 17)
            return kClk[val];
    }
    if (d.bipolar)
        return juce::String((val - 64 >= 0 ? "+" : "")) + juce::String(val - 64);
    if (d.maxVal == 1)
        return (val != 0) ? "ON" : "OFF";
    return juce::String(val);
}

void VirusADeepDrawer::paint(juce::Graphics& g) {
    const auto b = getLocalBounds().toFloat();
    g.setColour(juce::Colour(0xff121318));
    g.fillRect(b);
    g.setColour(col::crimsonMid);
    g.fillRect(0.0f, 0.0f, b.getWidth(), 2.0f);

    // Side mahogany cheek continuity across drawer height.
    const float sx = b.getWidth() / static_cast<float>(kCanvasW);
    VirusALook::drawWoodSurface(g, { 0.0f, 0.0f, 38.0f * sx, b.getHeight() }, false, 0x4C43484BULL, 0.0f);
    VirusALook::drawWoodSurface(g, { b.getWidth() - 38.0f * sx, 0.0f, 38.0f * sx, b.getHeight() }, false, 0x5243484BULL, 0.0f);

    // Drawer header title & category tabs.
    for (size_t i = 0; i < tabRects_.size(); ++i) {
        const bool act = (static_cast<int>(i) == activeTab_);
        g.setColour(act ? col::crimsonMid : juce::Colour(0xff1c1f26));
        g.fillRoundedRectangle(tabRects_[i], 4.0f);
        g.setColour(act ? col::crimsonRim : juce::Colour(0xff303440));
        g.drawRoundedRectangle(tabRects_[i], 4.0f, 1.0f);
        g.setColour(act ? col::inkWhite : col::inkSilver);
        g.setFont(look_.fontSemi(10.8f, 0.05f));
        g.drawText(kTabNames[i], tabRects_[i].toNearestInt(), juce::Justification::centred, false);
    }

    g.setColour(col::inkMuted);
    g.setFont(look_.fontCond(10.0f, 0.08f));
    g.drawText("OS 2.80 PAGE A / B / C DEEP EDITOR  |  RIGHT-CLICK OR ALT-CLICK ANY DIAL",
               juce::Rectangle<int>(static_cast<int>(b.getWidth() - 480.0f), 14, 430, 16),
               juce::Justification::centredRight, false);

    if (activeTab_ == 6) {
        const float gridX = 48.0f;
        const float colW = (b.getWidth() - 96.0f) / 16.0f;
        for (int p = 0; p < 16; ++p) {
            const float x = gridX + static_cast<float>(p) * colW;
            g.setColour(juce::Colour(0xff181a20));
            g.fillRoundedRectangle(x + 2.0f, 44.0f, colW - 4.0f, b.getHeight() - 56.0f, 4.0f);
            g.setColour(col::crimsonMid);
            g.fillRect(x + 2.0f, 44.0f, colW - 4.0f, 2.0f);
            g.setColour(col::inkWhite);
            g.setFont(look_.fontMono(10.0f));
            g.drawText("P" + juce::String(p + 1), juce::Rectangle<int>(static_cast<int>(x), 47, static_cast<int>(colW), 14),
                       juce::Justification::centred, false);
        }
    }

    for (size_t i = 0; i < cells_.size(); ++i) {
        const auto& cell = cells_[i];
        const bool drag = (static_cast<int>(i) == dragCell_);
        if (cell.multiPart >= 0) {
            const float norm = cell.isPan
                ? (static_cast<float>(multiPan_[static_cast<size_t>(cell.multiPart)]) / 127.0f)
                : (static_cast<float>(multiVol_[static_cast<size_t>(cell.multiPart)]) / 127.0f);
            const float d = std::min(34.0f, std::min(cell.bounds.getWidth(), cell.bounds.getHeight()) * 0.62f);
            VirusALook::drawVirusKnobBody(g, cell.bounds.getCentreX(), cell.bounds.getCentreY() - 5.0f,
                                          d, norm, false, drag);
            g.setColour(col::inkSilver);
            g.setFont(look_.fontCond(8.8f, 0.04f));
            g.drawText(cell.isPan ? "PAN" : "VOL",
                       cell.bounds.withTop(cell.bounds.getBottom() - 14.0f).toNearestInt(),
                       juce::Justification::centred, false);
            continue;
        }

        g.setColour(juce::Colour(0xff191b22));
        g.fillRoundedRectangle(cell.bounds, 5.0f);
        g.setColour(col::crimsonMid.withAlpha(0.75f));
        g.fillRect(cell.bounds.getX() + 4.0f, cell.bounds.getY(), cell.bounds.getWidth() - 8.0f, 1.8f);
        g.setColour(juce::Colour(0xff2c303b));
        g.drawRoundedRectangle(cell.bounds, 5.0f, 0.9f);

        float norm = 0.0f;
        int val = 0;
        if (auto* p = proc_.apvts().getParameter(cell.def->id)) {
            norm = p->getValue();
            val = juce::roundToInt(p->convertFrom0to1(norm));
        }

        const float d = std::clamp(cell.bounds.getHeight() * 0.44f, 30.0f, 40.0f);
        const float kcx = cell.bounds.getCentreX();
        const float kcy = cell.bounds.getY() + cell.bounds.getHeight() * 0.39f;
        look_.drawKnobScale(g, kcx, kcy, d, params::ScaleStyle::Discrete, false, true);
        VirusALook::drawVirusKnobBody(g, kcx, kcy, d, norm, false, drag);

        g.setColour(col::inkWhite);
        g.setFont(look_.fontCond(10.6f, 0.04f));
        g.drawFittedText(juce::String(cell.def->name).toUpperCase(),
                         cell.bounds.withTrimmedTop(cell.bounds.getHeight() * 0.67f).withHeight(14.0f).reduced(5.0f, 0.0f).toNearestInt(),
                         juce::Justification::centred, 1);

        g.setColour(col::lcdCenter);
        g.setFont(look_.fontMono(10.6f));
        g.drawText(formatParamValue(*cell.def, val),
                   cell.bounds.withTop(cell.bounds.getBottom() - 19.0f).withHeight(14.0f).toNearestInt(),
                   juce::Justification::centred, false);
    }
}

int VirusADeepDrawer::hitTestTab(juce::Point<float> pt) const noexcept {
    for (size_t i = 0; i < tabRects_.size(); ++i) {
        if (tabRects_[i].contains(pt))
            return static_cast<int>(i);
    }
    return -1;
}

int VirusADeepDrawer::hitTestCell(juce::Point<float> pt) const noexcept {
    for (size_t i = 0; i < cells_.size(); ++i) {
        if (cells_[i].bounds.contains(pt))
            return static_cast<int>(i);
    }
    return -1;
}

void VirusADeepDrawer::mouseDown(const juce::MouseEvent& e) {
    menuSuppressed_ = false;
    const int tab = hitTestTab(e.position);
    if (tab >= 0 && !isParamMenuTrigger(e)) {
        setActiveTab(tab);
        return;
    }
    const int idx = hitTestCell(e.position);
    if (idx < 0)
        return;
    const auto& cell = cells_[static_cast<size_t>(idx)];
    if (isParamMenuTrigger(e)) {
        menuSuppressed_ = true;
        if (cell.def != nullptr) {
            showParamContextMenu(proc_, look_, *this,
                                 localAreaToGlobal(cell.bounds.toNearestInt()), cell.def->id);
        }
        return;
    }
    dragCell_ = idx;
    dragStartY_ = e.position.y;
    if (cell.multiPart >= 0) {
        dragStartNorm_ = cell.isPan
            ? (static_cast<float>(multiPan_[static_cast<size_t>(cell.multiPart)]) / 127.0f)
            : (static_cast<float>(multiVol_[static_cast<size_t>(cell.multiPart)]) / 127.0f);
        return;
    }
    if (auto* p = proc_.apvts().getParameter(cell.def->id)) {
        dragStartNorm_ = p->getValue();
        proc_.uiBeginParamGesture(cell.def->id);
    }
}

void VirusADeepDrawer::mouseDrag(const juce::MouseEvent& e) {
    if (menuSuppressed_ || isParamMenuTrigger(e) || dragCell_ < 0 || dragCell_ >= static_cast<int>(cells_.size()))
        return;
    const auto& cell = cells_[static_cast<size_t>(dragCell_)];
    const float sens = e.mods.isShiftDown() ? 0.0015f : 0.0065f;
    const float next = std::clamp(dragStartNorm_ + (dragStartY_ - e.position.y) * sens, 0.0f, 1.0f);
    if (cell.multiPart >= 0) {
        const int v = std::clamp(juce::roundToInt(next * 127.0f), 0, 127);
        if (cell.isPan) {
            multiPan_[static_cast<size_t>(cell.multiPart)] = v;
            proc_.uiSendMidi(juce::MidiMessage::controllerEvent(cell.multiPart + 1, 10, v));
            repaint();
            return;
        }
        multiVol_[static_cast<size_t>(cell.multiPart)] = v;
        proc_.uiSendMidi(juce::MidiMessage::controllerEvent(cell.multiPart + 1, 7, v));
        repaint();
        return;
    }
    proc_.uiSetParamNormalized(cell.def->id, next);
    repaint();
}

void VirusADeepDrawer::mouseUp(const juce::MouseEvent&) {
    if (dragCell_ >= 0 && dragCell_ < static_cast<int>(cells_.size()) &&
        cells_[static_cast<size_t>(dragCell_)].def != nullptr) {
        proc_.uiEndParamGesture(cells_[static_cast<size_t>(dragCell_)].def->id);
    }
    dragCell_ = -1;
    menuSuppressed_ = false;
    repaint();
}

void VirusADeepDrawer::mouseDoubleClick(const juce::MouseEvent& e) {
    if (isParamMenuTrigger(e))
        return;
    const int idx = hitTestCell(e.position);
    if (idx < 0)
        return;
    const auto& cell = cells_[static_cast<size_t>(idx)];
    if (cell.multiPart >= 0) {
        const int defV = cell.isPan ? 64 : 100;
        if (cell.isPan) multiPan_[static_cast<size_t>(cell.multiPart)] = defV;
        if (!cell.isPan) multiVol_[static_cast<size_t>(cell.multiPart)] = defV;
        proc_.uiSendMidi(juce::MidiMessage::controllerEvent(cell.multiPart + 1, cell.isPan ? 10 : 7, defV));
        repaint();
        return;
    }
    if (auto* p = proc_.apvts().getParameter(cell.def->id)) {
        proc_.uiBeginParamGesture(cell.def->id);
        proc_.uiSetParamNormalized(cell.def->id, p->getDefaultValue());
        proc_.uiEndParamGesture(cell.def->id);
        repaint();
    }
}

VirusASiliconDrawer::VirusASiliconDrawer(OpenVirusAProcessor& proc, VirusALook& look)
    : proc_(proc), look_(look) {}

void VirusASiliconDrawer::paint(juce::Graphics& g) {
    const auto b = getLocalBounds().toFloat();
    g.setColour(juce::Colour(0xff101116));
    g.fillRect(b);
    g.setColour(col::crimsonMid);
    g.fillRect(0.0f, 0.0f, b.getWidth(), 2.0f);

    const float sx = b.getWidth() / static_cast<float>(kCanvasW);
    VirusALook::drawWoodSurface(g, { 0.0f, 0.0f, 38.0f * sx, b.getHeight() }, false, 0x4C43484BULL, 0.0f);
    VirusALook::drawWoodSurface(g, { b.getWidth() - 38.0f * sx, 0.0f, 38.0f * sx, b.getHeight() }, false, 0x5243484BULL, 0.0f);

    const float pad = 52.0f;
    const float gap = 14.0f;
    const float cw = (b.getWidth() - pad * 2.0f - gap * 3.0f) / 4.0f;
    const float cy = 16.0f;
    const float ch = b.getHeight() - 30.0f;

    auto drawCard = [&](int idx, const char* title) {
        const auto r = juce::Rectangle<float>(pad + static_cast<float>(idx) * (cw + gap), cy, cw, ch);
        g.setColour(juce::Colour(0xff171920));
        g.fillRoundedRectangle(r, 6.0f);
        g.setColour(col::crimsonMid);
        g.fillRoundedRectangle(r.withHeight(22.0f), 6.0f);
        g.fillRect(r.getX(), r.getY() + 12.0f, r.getWidth(), 10.0f);
        g.setColour(juce::Colour(0xff2e323e));
        g.drawRoundedRectangle(r, 6.0f, 1.0f);
        g.setColour(col::inkWhite);
        g.setFont(look_.fontSemi(11.0f, 0.08f));
        g.drawText(title, r.withHeight(22.0f).reduced(10.0f, 0.0f).toNearestInt(),
                   juce::Justification::centredLeft, false);
        return r.withTrimmedTop(28.0f).reduced(12.0f, 6.0f);
    };

    auto drawRow = [&](juce::Rectangle<float> card, int row, const char* key, const juce::String& val,
                       juce::Colour valCol = col::inkWhite) {
        const float y = card.getY() + static_cast<float>(row) * 22.0f;
        g.setColour(col::inkMuted);
        g.setFont(look_.fontCond(10.2f, 0.06f));
        g.drawText(key, juce::Rectangle<int>(static_cast<int>(card.getX()), static_cast<int>(y), 140, 18),
                   juce::Justification::centredLeft, false);
        g.setColour(valCol);
        g.setFont(look_.fontMono(11.0f));
        g.drawText(val, juce::Rectangle<int>(static_cast<int>(card.getX() + 130), static_cast<int>(y),
                                             static_cast<int>(card.getWidth() - 130), 18),
                   juce::Justification::centredRight, false);
    };

    const auto romInfo = proc_.buildHardwareRomInfo();

    // Card 0: Motorola DSP56303 @ 66 MHz
    const auto c0 = drawCard(0, "MOTOROLA DSP56303 @ 66 MHZ");
    drawRow(c0, 0, "PROGRAM COUNTER", juce::String::formatted("$%06X", snap_.dspPc), col::lcdMid);
    drawRow(c0, 1, "NATIVE AUDIO RATE", "46,875 Hz");
    drawRow(c0, 2, "ESSI0 FRAMES", juce::String(snap_.essiFrames));
    drawRow(c0, 3, "INSTRUCTIONS", juce::String(snap_.dspInsns));
    drawRow(c0, 4, "UNKNOWN OPCODES", juce::String(snap_.unknownOps),
            snap_.unknownOps == 0 ? juce::Colour(0xff56d364) : col::crimsonRim);
    const float grDisp = (std::abs(snap_.limiterGrDb) < 0.05f) ? 0.0f : snap_.limiterGrDb;
    drawRow(c0, 5, "LIMITER GR", juce::String::formatted("%.1f dB", grDisp));
    drawRow(c0, 6, "DSP THREAD LOAD", juce::String::formatted("%.1f%%", snap_.cpuLoadPct));
    drawMeterBar(g, { c0.getX(), c0.getBottom() - 14.0f, c0.getWidth(), 10.0f },
                 snap_.cpuLoadPct / 100.0f, col::crimsonRim);

    // Card 1: Siemens SAB 80C535-N @ 12 MHz & Flash ROM
    const auto c1 = drawCard(1, "SIEMENS SAB 80C535-N @ 12 MHZ");
    drawRow(c1, 0, "PROGRAM COUNTER", juce::String::formatted("$%04X", snap_.mcuPc), col::lcdMid);
    drawRow(c1, 1, "MACHINE CYCLES", juce::String(snap_.mcuCycles));
    drawRow(c1, 2, "BOOT STATE", snap_.booted ? "READY" : "BOOTING",
            snap_.booted ? juce::Colour(0xff56d364) : col::ledAura);
    drawRow(c1, 3, "FLASH ROM CRC32", "0x" + romInfo.crc32Hex.fromFirstOccurrenceOf("0x", false, true).toUpperCase());
    drawRow(c1, 4, "FIRMWARE", snap_.romOfficial ? "OS 2.80 (v280g)" : "CUSTOM");
    drawRow(c1, 5, "LCD LINE 0", juce::String(snap_.lcdLine0).trim(), col::ledCore);
    drawRow(c1, 6, "LCD LINE 1", juce::String(snap_.lcdLine1).trim(), col::inkSilver);

    // Card 2: 6-Channel ESSI0 Outputs & 10-Bit DSP PWM LFO LEDs
    const auto c2 = drawCard(2, "ESSI0 OUTPUTS & TIMER PWM");
    const char* outNames[3] = { "OUT 1 (MAIN)", "OUT 2 (AUX)", "OUT 3 (AUX)" };
    const float outL[3] = { snap_.peakOut1L, snap_.peakOut2L, snap_.peakOut3L };
    const float outR[3] = { snap_.peakOut1R, snap_.peakOut2R, snap_.peakOut3R };
    for (int i = 0; i < 3; ++i) {
        const float y = c2.getY() + static_cast<float>(i) * 34.0f;
        g.setColour(col::inkSilver);
        g.setFont(look_.fontCond(9.6f, 0.06f));
        g.drawText(outNames[i], juce::Rectangle<int>(static_cast<int>(c2.getX()), static_cast<int>(y), 110, 12),
                   juce::Justification::centredLeft, false);
        drawMeterBar(g, { c2.getX(), y + 13.0f, c2.getWidth(), 7.0f }, outL[i], col::crimsonRim);
        drawMeterBar(g, { c2.getX(), y + 22.0f, c2.getWidth(), 7.0f }, outR[i], col::crimsonRim);
    }
    g.setColour(col::inkMuted);
    g.setFont(look_.fontCond(9.6f, 0.06f));
    g.drawText("LFO 1 PWM (TCPR1)", juce::Rectangle<int>(static_cast<int>(c2.getX()), static_cast<int>(c2.getY() + 108), 160, 12),
               juce::Justification::centredLeft, false);
    g.setColour(col::ledAura);
    g.setFont(look_.fontMono(9.8f));
    g.drawText(juce::String::formatted("%d%%", juce::roundToInt(snap_.lfo1LedPwm * 100.0f)),
               juce::Rectangle<int>(static_cast<int>(c2.getRight() - 48), static_cast<int>(c2.getY() + 107), 48, 13),
               juce::Justification::centredRight, false);
    drawMeterBar(g, { c2.getX(), c2.getY() + 122.0f, c2.getWidth(), 9.0f }, snap_.lfo1LedPwm, col::ledAura);

    g.setColour(col::inkMuted);
    g.setFont(look_.fontCond(9.6f, 0.06f));
    g.drawText("LFO 2 PWM (TCPR0)", juce::Rectangle<int>(static_cast<int>(c2.getX()), static_cast<int>(c2.getY() + 138), 160, 12),
               juce::Justification::centredLeft, false);
    g.setColour(col::ledAura);
    g.setFont(look_.fontMono(9.8f));
    g.drawText(juce::String::formatted("%d%%", juce::roundToInt(snap_.lfo2LedPwm * 100.0f)),
               juce::Rectangle<int>(static_cast<int>(c2.getRight() - 48), static_cast<int>(c2.getY() + 137), 48, 13),
               juce::Justification::centredRight, false);
    drawMeterBar(g, { c2.getX(), c2.getY() + 152.0f, c2.getWidth(), 9.0f }, snap_.lfo2LedPwm, col::ledAura);

    // Card 3: Output Oscilloscope (strictly frozen when snapshotFrozen is set).
    const auto c3 = drawCard(3, frozen_ ? "OSCILLOSCOPE (FROZEN)" : "OSCILLOSCOPE (OUT 1)");
    const auto scope = c3.reduced(0.0f, 4.0f);
    g.setColour(juce::Colour(0xff090d07));
    g.fillRoundedRectangle(scope, 4.0f);
    g.setColour(col::lcdMid.withAlpha(0.14f));
    for (int i = 1; i < 4; ++i) {
        const float gy = scope.getY() + scope.getHeight() * (static_cast<float>(i) / 4.0f);
        g.drawHorizontalLine(static_cast<int>(gy), scope.getX() + 2.0f, scope.getRight() - 2.0f);
    }
    for (int i = 1; i < 8; ++i) {
        const float gx = scope.getX() + scope.getWidth() * (static_cast<float>(i) / 8.0f);
        g.drawVerticalLine(static_cast<int>(gx), scope.getY() + 2.0f, scope.getBottom() - 2.0f);
    }
    juce::Path wave;
    const float midY = scope.getCentreY();
    const float amp = scope.getHeight() * 0.42f;
    for (int i = 0; i < 128; ++i) {
        const float t = static_cast<float>(i) / 127.0f;
        const float s = frozen_ ? (0.38f * std::sin(t * 18.8495559f) * (0.65f + 0.35f * std::cos(t * 6.283185f)))
                                : std::clamp(snap_.scopeWave[i], -1.0f, 1.0f);
        const float px = scope.getX() + t * scope.getWidth();
        const float py = midY - s * amp;
        if (i == 0) wave.startNewSubPath(px, py);
        if (i > 0) wave.lineTo(px, py);
    }
    g.setColour(col::lcdMid.withAlpha(0.28f));
    g.strokePath(wave, juce::PathStrokeType(3.6f, juce::PathStrokeType::curved, juce::PathStrokeType::rounded));
    g.setColour(col::lcdCenter);
    g.strokePath(wave, juce::PathStrokeType(1.6f, juce::PathStrokeType::curved, juce::PathStrokeType::rounded));
    g.setColour(juce::Colour(0xff2c3329));
    g.drawRoundedRectangle(scope, 4.0f, 1.0f);
}

} // namespace virusa::ui
