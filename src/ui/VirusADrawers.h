/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "PluginProcessor.h"
#include "VirusAParamText.h"
#include "ui/VirusALook.h"

#include <array>
#include <vector>

namespace virusa::ui {

// Collapsible Deep OS 2.80 Editor drawer exposing all menu-only Page A/B/C parameters
// plus a 16-part multitimbral mixer (CC 7 volume / CC 10 pan per MIDI channel).
class VirusADeepDrawer final : public juce::Component,
                               public juce::SettableTooltipClient {
public:
    VirusADeepDrawer(OpenVirusAProcessor& proc, VirusALook& look);
    ~VirusADeepDrawer() override;

    void setActiveTab(int tabIdx);
    int activeTab() const noexcept { return activeTab_; }
    void refreshValues();
    void syncMultiFromSnapshot(const OpenVirusAProcessor::UiSnapshotPod& snap) noexcept;
    void setScrollWheelEnabled(bool enabled) noexcept { scrollWheelEnabled_ = enabled; }
    int multiPartVolume(int part0to15) const noexcept;
    int multiPartPan(int part0to15) const noexcept;
    juce::PopupMenu buildMultiCellContextMenu(int part0to15, bool isPan, std::vector<int>& outValues) const;
    bool applyMultiCellContextMenuResult(int part0to15, bool isPan, int sel, const std::vector<int>& values);
    static juce::String formatParamValue(const params::DeepParamDef& d, int val) { return params::formatParamValue(d, val); }

    void paint(juce::Graphics& g) override;
    void resized() override;
    void mouseMove(const juce::MouseEvent& e) override;
    void mouseExit(const juce::MouseEvent& e) override;
    void mouseDown(const juce::MouseEvent& e) override;
    void mouseDrag(const juce::MouseEvent& e) override;
    void mouseUp(const juce::MouseEvent& e) override;
    void mouseDoubleClick(const juce::MouseEvent& e) override;
    void mouseWheelMove(const juce::MouseEvent& e, const juce::MouseWheelDetails& wheel) override;

private:
    struct Cell {
        juce::Rectangle<float> bounds;
        const params::DeepParamDef* def = nullptr;
        int multiPart = -1; // 0..15 for Multi Mixer tab
        bool isPan = false;
    };

    void rebuildCells();
    void endActiveDrag();
    void showMultiCellContextMenu(const Cell& cell);
    void promptMultiCellValueEntry(int part0to15, bool isPan);
    int hitTestCell(juce::Point<float> pt) const noexcept;
    int hitTestTab(juce::Point<float> pt) const noexcept;

    OpenVirusAProcessor& proc_;
    VirusALook& look_;
    int activeTab_ = 0; // 0=Osc&Mix, 1=Filters+, 2=LFO&Mod, 3=Arp&Clk, 4=FX&Voc, 5=Control, 6=Multi Mix
    std::array<juce::Rectangle<float>, 7> tabRects_{};
    std::vector<Cell> cells_;
    std::array<int, 16> multiVol_{};
    std::array<int, 16> multiPan_{};
    int dragCell_ = -1;
    int hoverCell_ = -1;
    float dragStartY_ = 0.0f;
    float dragStartNorm_ = 0.0f;
    bool scrollWheelEnabled_ = true;
    bool menuSuppressed_ = false;
};

// Collapsible Silicon Hardware Inspector drawer (DSP56303 + SAB 80C535 telemetry, OUT 1/2/3 meters,
// LFO PWM duty bars, and snapshot-freezable waveform scope).
class VirusASiliconDrawer final : public juce::Component {
public:
    explicit VirusASiliconDrawer(VirusALook& look);

    void setSnapshot(const OpenVirusAProcessor::UiSnapshotPod& snap);
    void setSnapshotFrozen(bool frozen) noexcept { frozen_ = frozen; }
    void paint(juce::Graphics& g) override;

private:
    VirusALook& look_;
    OpenVirusAProcessor::UiSnapshotPod snap_{};
    bool frozen_ = false;
};

} // namespace virusa::ui
