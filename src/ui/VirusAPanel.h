/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "PluginProcessor.h"
#include "ui/VirusALook.h"

#include <array>
#include <functional>
#include <vector>

namespace virusa::ui {

inline bool isParamMenuTrigger(const juce::MouseEvent& e) noexcept {
    return e.mods.isPopupMenu() || e.mods.isAltDown();
}

inline bool isTextEditorFocused() noexcept {
    if (juce::Component::getCurrentlyModalComponent() != nullptr)
        return true;
    return dynamic_cast<juce::TextEditor*>(juce::Component::getCurrentlyFocusedComponent()) != nullptr;
}

struct QwertyKeyBinding {
    int keyCode;
    int midiNote;
};

// Clean 1:1 25-key QWERTY layout (C3..C5, MIDI 48..72). Explicitly excludes ','.
inline constexpr std::array<QwertyKeyBinding, 25> kQwertyMap = {{
    { 'Z', 48 }, { 'S', 49 }, { 'X', 50 }, { 'D', 51 }, { 'C', 52 }, { 'V', 53 },
    { 'G', 54 }, { 'B', 55 }, { 'H', 56 }, { 'N', 57 }, { 'J', 58 }, { 'M', 59 },
    { 'Q', 60 }, { '2', 61 }, { 'W', 62 }, { '3', 63 }, { 'E', 64 }, { 'R', 65 },
    { '5', 66 }, { 'T', 67 }, { '6', 68 }, { 'Y', 69 }, { '7', 70 }, { 'U', 71 },
    { 'I', 72 },
}};

// Shared Right-click / Alt-click parameter menu builder (zero padlocks).
void buildParamContextMenu(MidiCcMapping& midiCc, VirusALook& look,
                           const juce::String& paramId,
                           juce::PopupMenu& outMenu,
                           std::vector<float>& outValues);

bool applyParamContextMenuResult(OpenVirusAProcessor& proc,
                                 const juce::String& paramId,
                                 const juce::String& secondaryId,
                                 int sel,
                                 const std::vector<float>& values,
                                 juce::Component* anchor = nullptr);

void showParamContextMenu(OpenVirusAProcessor& proc, VirusALook& look,
                          juce::Component& anchor, juce::Rectangle<int> screenArea,
                          const juce::String& paramId,
                          const juce::String& secondaryId = {});

class VirusAPanel final : public juce::Component,
                          public juce::TooltipClient {
public:
    VirusAPanel(OpenVirusAProcessor& proc, VirusALook& look);
    ~VirusAPanel() override;

    void setSnapshot(const OpenVirusAProcessor::UiSnapshotPod& snap);
    void refreshKnobVisuals();
    void setSnapshotOverride(const OpenVirusAProcessor::UiSnapshotPod& snap, bool active);
    void setQwertyEnabled(bool enabled) noexcept { qwertyEnabled_ = enabled; }
    void setScrollWheelEnabled(bool enabled) noexcept { scrollWheelEnabled_ = enabled; }
    void setReducedMotion(bool reduced);
    bool reducedMotion() const noexcept { return reducedMotion_; }
    static float effectiveLfoLed(float pwm, bool reduced) noexcept;
    void setSuppressNativePopup(bool suppress) noexcept { suppressNativePopup_ = suppress; }
    const juce::String& lastPopupParamId() const noexcept { return lastPopupParamId_; }
    void invalidateBackdrop() { backdropCache_ = juce::Image(); }

    // Testable seams for QWERTY handling, input release, and layout invariants.
    void syncQwertyKeys(const std::function<bool(int)>& isKeyDown, const juce::ModifierKeys& mods);
    void pollLiveQwerty();
    void releaseAllPerformanceInputs();
    juce::StringArray verifyUiInvariants() const;

    // Expose exact logical bounds (in 1840x726 panel space) for deterministic UI tests.
    juce::Rectangle<float> pitchWheelLogicalRect() const noexcept { return pitchWheelRect_; }
    juce::Rectangle<float> modWheelLogicalRect() const noexcept { return modWheelRect_; }
    juce::Rectangle<float> keybedLogicalRect() const noexcept { return keybedRect_; }
    juce::Point<float> knobLogicalCenter(size_t idx) const noexcept;
    int hitTestKnobLogical(juce::Point<float> pt) const noexcept;
    int hitTestSwitchLogical(juce::Point<float> pt) const noexcept;

    void paint(juce::Graphics& g) override;
    void resized() override;
    void mouseMove(const juce::MouseEvent& e) override;
    void mouseExit(const juce::MouseEvent& e) override;
    void mouseDown(const juce::MouseEvent& e) override;
    void mouseDrag(const juce::MouseEvent& e) override;
    void mouseUp(const juce::MouseEvent& e) override;
    void mouseDoubleClick(const juce::MouseEvent& e) override;
    void mouseWheelMove(const juce::MouseEvent& e, const juce::MouseWheelDetails& wheel) override;
    bool keyPressed(const juce::KeyPress& key) override;
    bool keyStateChanged(bool isKeyDown) override;
    void focusLost(FocusChangeType cause) override;
    juce::String getTooltip() override;
    // The ANALOG model menu and its result handler. The verify-ui check calls them.
    juce::PopupMenu buildUnisonModelMenu();
    void applyUnisonModelMenuResult(int res);

private:
    struct KnobLayout {
        float cx = 0.0f;
        float cy = 0.0f;
        float diameter = 52.0f;
        bool  onCrimson = true;
        const char* label = "";
        const char* badgeLeft = nullptr; // e.g. "WAVE SEL" inverted pill before "/ PW"
        bool  invertedLabel = false;     // White pill badge around full label (Filters row)
        bool  hideTopScaleText = false;  // Avoid colliding with LFO Rate PWM LED
    };

    struct SwitchLayout {
        float cx = 0.0f;
        float cy = 0.0f;
        float w = 34.0f;
        float h = 42.0f;
        int   hwSwitch = 0;
        int   ledBit = -1;
        bool  lightGrey = false;
        const char* labelLine1 = "";
        const char* labelLine2 = "";
        bool  onCrimson = true;
    };

    struct LedLayout {
        float cx = 0.0f;
        float cy = 0.0f;
        float r = 3.2f;
        int   ledBit = -1; // -1 for DSP PWM LFO Rate LEDs
        int   pwmChannel = 0; // 1 = LFO1, 2 = LFO2
        const char* label = "";
        int   labelAlign = 1; // 0=left, 1=right, 2=above, 3=none
        int   waveIcon = -1;  // -1=text, else WaveIcon cast
    };

    enum class DragKind : uint8_t {
        None,
        Knob,
        UnisonKnob,
        Switch,
        PitchWheel,
        ModWheel,
        Keybed,
    };

    void initLayout();
    void ensureBackdropCache(float physScale);
    void repaintLogicalRect(juce::Rectangle<float> r);
    void renderStaticBackdrop(juce::Graphics& g) const;
    void drawSilkscreenHeader(juce::Graphics& g) const;
    void drawSilkscreenBrackets(juce::Graphics& g) const;
    void drawZoneTitles(juce::Graphics& g) const;
    void drawKnobLabels(juce::Graphics& g) const;
    void drawSwitchLabels(juce::Graphics& g) const;
    void drawLedLabels(juce::Graphics& g) const;
    void drawAnalogUnisonModule(juce::Graphics& g) const;
    int hitTestUnisonKnobLogical(juce::Point<float> pt) const noexcept;
    static const char* unisonKnobParamId(int idx) noexcept;
    void openUnisonModelMenu();

    juce::Point<float> toLogical(juce::Point<float> pt) const noexcept;
    juce::Rectangle<int> logicalToScreen(juce::Rectangle<float> r) const;
    void resolveKnobTargets(size_t idx, const char*& primaryId, const char*& secondaryId) const noexcept;
    float paramNormalizedEffective(const char* paramId, float fallbackNorm) const noexcept;
    float knobNormalized(size_t idx) const noexcept;
    void setKnobNormalized(size_t idx, float norm01, const char* primaryId, const char* secondaryId);
    void endActiveKnobDrag();
    int velocityForKeyY(float logicalY) const noexcept;
    bool hasActiveKeyboardFocus() const;

    OpenVirusAProcessor& proc_;
    VirusALook& look_;

    OpenVirusAProcessor::UiSnapshotPod snap_{};
    OpenVirusAProcessor::UiSnapshotPod overrideSnap_{};
    bool hasOverride_ = false;
    bool qwertyEnabled_ = true;
    bool scrollWheelEnabled_ = true;
    bool reducedMotion_ = false;
    bool menuSuppressedDrag_ = false;
    bool suppressNativePopup_ = false;
    juce::String lastPopupParamId_;

    std::array<KnobLayout, 32> knobs_{};
    std::array<float, 32> lastKnobVisual_{};
    std::array<SwitchLayout, 27> switches_{};
    std::vector<LedLayout> leds_;

    juce::Rectangle<float> leftCheekRect_;
    juce::Rectangle<float> rightCheekRect_;
    juce::Rectangle<float> controlDeckRect_;
    juce::Rectangle<float> woodRailRect_;
    juce::Rectangle<float> perfDeckRect_;
    juce::Rectangle<float> wheelBayRect_;
    juce::Rectangle<float> pitchWheelRect_;
    juce::Rectangle<float> modWheelRect_;
    juce::Rectangle<float> keybedRect_;
    juce::Rectangle<float> lcdBezelRect_;
    juce::Rectangle<float> demoHitRect_;
    juce::Rectangle<float> unisonPlaqueRect_;
    juce::Rectangle<float> unisonZoneRect_;
    juce::Rectangle<float> unisonOnBtnRect_;
    juce::Rectangle<float> unisonModelBtnRect_;
    std::array<juce::Point<float>, 3> unisonKnobCenters_{};
    std::array<float, 3> lastUnisonKnobVisual_{ -1.0f, -1.0f, -1.0f };
    bool lastUnisonOnVisual_ = false;
    int lastUnisonModelVisual_ = -1;
    std::array<juce::Rectangle<float>, 7> zoneRects_{};

    juce::Image backdropCache_;
    int cachedPhysW_ = 0;
    int cachedPhysH_ = 0;

    DragKind dragKind_ = DragKind::None;
    int activeIndex_ = -1;
    const char* activePrimaryId_ = nullptr;
    const char* activeSecondaryId_ = nullptr;
    float dragStartY_ = 0.0f;
    float dragStartVal_ = 0.0f;
    int activeMouseNote_ = -1;
    float lastAftertouch_ = 0.0f;

    int hoverKnob_ = -1;
    int hoverUnisonKnob_ = -1;
    int hoverSwitch_ = -1;
    int hoverNote_ = -1;
    bool hoverPitch_ = false;
    bool hoverMod_ = false;
    bool hoverDemo_ = false;
    bool hoverUnisonOn_ = false;
    bool hoverUnisonModel_ = false;
    bool hoverLcd_ = false;

    std::array<bool, 25> qwertyHeld_{};
    std::array<bool, 27> localSwitchDown_{};
};

} // namespace virusa::ui
