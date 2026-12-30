/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "ui/VirusAPanel.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

namespace virusa::ui {

namespace {

constexpr bool kTrademarkFree =
#if defined(OPENAM_VIRUSA_DEBRAND) && !OPENAM_VIRUSA_DEBRAND
    false;
#else
    true;
#endif

constexpr float kKnobD = 50.0f;
constexpr float kUnisonKnobD = 28.0f;

void drawInvertedTextPill(juce::Graphics& g, juce::Rectangle<float> r, const juce::String& text,
                          const juce::Font& font, juce::Colour bg, juce::Colour fg) {
    g.setColour(bg);
    g.fillRoundedRectangle(r, 1.8f);
    g.setColour(fg);
    g.setFont(font);
    g.drawText(text, r.toNearestInt(), juce::Justification::centred, false);
}

} // namespace

void buildParamContextMenu(MidiCcMapping& midiCc, VirusALook& look,
                           const juce::String& paramId,
                           juce::PopupMenu& outMenu,
                           std::vector<float>& outValues) {
    outMenu.clear();
    outValues.clear();
    outMenu.setLookAndFeel(&look);

    midiCc.addLockMenuItem(outMenu, paramId, 1);

    const bool learning = midiCc.isLearning(paramId);
    const int assigned = midiCc.assignment(paramId);
    outMenu.addItem(6, learning ? "Cancel MIDI Learn" : "MIDI Learn", true, learning);
    if (assigned >= 0)
        outMenu.addItem(7, "MIDI Unlearn (CC " + juce::String(assigned) + ")");

    juce::PopupMenu ccSub;
    ccSub.setLookAndFeel(&look);
    midiCc.addMenuItems(ccSub, paramId, 10000);
    outMenu.addSubMenu("CC Assignment", ccSub);

    juce::PopupMenu valSub;
    valSub.setLookAndFeel(&look);
    midiCc.addValueMenuItems(valSub, paramId, outValues, 20000);
    outMenu.addSubMenu("Value", valSub);
}

bool applyParamContextMenuResult(OpenVirusAProcessor& proc,
                                 const juce::String& paramId,
                                 const juce::String& secondaryId,
                                 int sel,
                                 const std::vector<float>& values,
                                 juce::Component* anchor) {
    if (sel == 0)
        return false;
    auto& cc = proc.midiCc();
    if (cc.applyLockMenuItem(paramId, sel, 1))
        return true;
    if (sel == 6) {
        if (cc.isLearning(paramId)) {
            cc.cancelLearn();
            return true;
        }
        cc.startLearn(paramId, anchor);
        return true;
    }
    if (sel == 7) {
        if (cc.assignment(paramId) != -1) {
            cc.assignCc(paramId, -1);
            proc.updateHostDisplay(juce::AudioProcessor::ChangeDetails{}.withNonParameterStateChanged(true));
        }
        return true;
    }
    if (cc.applyMenuItem(paramId, sel, 10000, anchor))
        return true;
    if (!cc.applyValueMenuItem(paramId, sel, values, 20000))
        return false;
    if (secondaryId.isNotEmpty())
        (void)cc.applyValueMenuItem(secondaryId, sel, values, 20000);
    proc.pushUndoSnapshot(paramId);
    return true;
}

void showParamContextMenu(OpenVirusAProcessor& proc, VirusALook& look,
                          juce::Component& anchor, juce::Rectangle<int> screenArea,
                          const juce::String& paramId,
                          const juce::String& secondaryId) {
    if (paramId.isEmpty())
        return;
    juce::PopupMenu menu;
    std::vector<float> vals;
    buildParamContextMenu(proc.midiCc(), look, paramId, menu, vals);

    auto opts = juce::PopupMenu::Options()
                    .withTargetScreenArea(screenArea)
                    .withDeletionCheck(anchor)
                    .withPreferredPopupDirection(juce::PopupMenu::Options::PopupDirection::downwards);

    auto safe = juce::Component::SafePointer<juce::Component>(&anchor);
    menu.showMenuAsync(opts, [&proc, paramId, secondaryId, values = std::move(vals), safe](int sel) {
        if (safe == nullptr || sel == 0)
            return;
        (void)applyParamContextMenuResult(proc, paramId, secondaryId, sel, values, safe.getComponent());
    });
}

VirusAPanel::VirusAPanel(OpenVirusAProcessor& proc, VirusALook& look)
    : proc_(proc), look_(look) {
    setOpaque(true);
    setTitle("Virus A Control Panel");
    setDescription("Hardware front panel with 32 knobs, 27 switches, 2x16 LCD, pitch and mod wheels, and 49-key keyboard");
    setWantsKeyboardFocus(true);
    initLayout();
    snap_ = proc_.getUiSnapshot();
}

VirusAPanel::~VirusAPanel() {
    juce::PopupMenu::dismissAllActiveMenus();
    releaseAllPerformanceInputs();
}

void VirusAPanel::initLayout() {
    constexpr float kShift = static_cast<float>(kUnisonDeckH);
    leftCheekRect_   = { 0.0f, 0.0f, 38.0f, static_cast<float>(kPanelH) };
    rightCheekRect_  = { 1802.0f, 0.0f, 38.0f, static_cast<float>(kPanelH) };
    controlDeckRect_ = { 38.0f, 0.0f, 1764.0f, 494.0f + kShift };
    woodRailRect_    = { 38.0f, 494.0f + kShift, 1764.0f, 24.0f };
    perfDeckRect_    = { 38.0f, 518.0f + kShift, 1764.0f, 202.0f };
    wheelBayRect_    = { 46.0f, 526.0f + kShift, 234.0f, 186.0f };
    pitchWheelRect_  = { 86.0f, 548.0f + kShift, 50.0f, 132.0f };
    modWheelRect_    = { 178.0f, 548.0f + kShift, 50.0f, 132.0f };
    keybedRect_      = { 292.0f, 518.0f + kShift, 1498.0f, 196.0f };
    lcdBezelRect_    = { 468.0f, 266.0f, 298.0f, 86.0f };

    unisonPlaqueRect_   = { 184.0f, 492.0f, 892.0f, 32.0f };
    unisonZoneRect_     = { 1090.0f, 486.0f, 696.0f, 42.0f };
    unisonOnBtnRect_    = { 1236.0f, 495.0f, 74.0f, 24.0f };
    unisonModelBtnRect_ = { 1318.0f, 495.0f, 100.0f, 24.0f };
    unisonKnobCenters_  = {{
        { 1456.0f, 507.0f },
        { 1568.0f, 507.0f },
        { 1682.0f, 507.0f },
    }};

    // 7 plain rounded-rectangle 1997 Virus A crimson zones (strictly no Virus B notched tabs).
    zoneRects_ = {{
        { 184.0f, 34.0f, 266.0f, 216.0f },  // 0: LFO 1
        { 184.0f, 258.0f, 266.0f, 220.0f }, // 1: LFO 2
        { 464.0f, 34.0f, 122.0f, 216.0f },  // 2: OSC 1
        { 591.0f, 34.0f, 345.0f, 216.0f },  // 3: OSC 2
        { 950.0f, 34.0f, 126.0f, 324.0f },  // 4: MIXER
        { 1090.0f, 34.0f, 696.0f, 324.0f }, // 5: FILTERS
        { 1090.0f, 362.0f, 696.0f, 118.0f },// 6: AMPLIFIER
    }};

    // Unified 4-row vertical grid locked across the 1764 px control deck.
    constexpr float kR0 = 100.0f;
    constexpr float kR1 = 196.0f;
    constexpr float kR2 = 304.0f;
    constexpr float kR3 = 414.0f;
    constexpr float kRAmp = 410.0f;

    // Filter/Amp 5 equal columns (spacing = 137 px).
    constexpr float kF0 = 1164.0f;
    constexpr float kF1 = 1301.0f;
    constexpr float kF2 = 1438.0f;
    constexpr float kF3 = 1575.0f;
    constexpr float kF4 = 1712.0f;

    // 32 knobs ordered strictly matching virusa::params::kPanelKnobs[0..31].
    knobs_ = {{
        { 112.0f, kR0,   kKnobD, false, "MASTER VOLUME",  nullptr,    false, false }, // 0
        { 112.0f, kR1,   kKnobD, false, "DEFINABLE 1",    nullptr,    false, false }, // 1
        { 112.0f, kR2,   kKnobD, false, "DEFINABLE 2",    nullptr,    false, false }, // 2
        { 238.0f, 105.0f,kKnobD, true,  "RATE",           nullptr,    false, true  }, // 3 LFO 1
        { 238.0f, 330.0f,kKnobD, true,  "RATE",           nullptr,    false, true  }, // 4 LFO 2
        { 525.0f, kR0,   kKnobD, true,  "SHAPE",          nullptr,    false, false }, // 5 OSC 1
        { 525.0f, kR1,   kKnobD, true,  "/ PW",           "WAVE SEL", false, false }, // 6 OSC 1
        { 650.0f, kR0,   kKnobD, true,  "SHAPE",          nullptr,    false, false }, // 7 OSC 2
        { 764.0f, kR0,   kKnobD, true,  "SEMITONE",       nullptr,    false, false }, // 8 OSC 2
        { 878.0f, kR0,   kKnobD, true,  "DETUNE",         nullptr,    false, false }, // 9 OSC 2
        { 650.0f, kR1,   kKnobD, true,  "/ PW",           "WAVE SEL", false, false }, // 10 OSC 2
        { 878.0f, kR1,   kKnobD, true,  "FM AMOUNT",      nullptr,    false, false }, // 11 OSC 2
        { 1013.0f,kR0,   kKnobD, true,  "OSC BAL",        nullptr,    false, false }, // 12 MIXER
        { 1013.0f,kR1,   kKnobD, true,  "SUB OSC",        nullptr,    false, false }, // 13 MIXER
        { 1013.0f,kR2,   kKnobD, true,  "OSC VOL",        nullptr,    false, false }, // 14 MIXER
        { 1013.0f,kR3,   kKnobD, false, "",               nullptr,    false, false }, // 15 VALUE (bracketed with VALUE -/+)
        { kF0,    kR0,   kKnobD, true,  "CUTOFF",         nullptr,    false, false }, // 16
        { kF1,    kR0,   kKnobD, true,  "RESONANCE",      nullptr,    true,  false }, // 17
        { kF2,    kR0,   kKnobD, true,  "ENV AMOUNT",     nullptr,    true,  false }, // 18
        { kF3,    kR0,   kKnobD, true,  "KEYFOLLOW",      nullptr,    true,  false }, // 19
        { kF4,    kR0,   kKnobD, true,  "FILTER BALANCE", nullptr,    false, false }, // 20
        { kF0,    kR1,   kKnobD, true,  "CUTOFF 2",       nullptr,    false, false }, // 21
        { kF0,    kR2,   kKnobD, true,  "ATTACK",         nullptr,    false, false }, // 22
        { kF1,    kR2,   kKnobD, true,  "DECAY",          nullptr,    false, false }, // 23
        { kF2,    kR2,   kKnobD, true,  "SUSTAIN",        nullptr,    false, false }, // 24
        { kF3,    kR2,   kKnobD, true,  "TIME",           nullptr,    false, false }, // 25
        { kF4,    kR2,   kKnobD, true,  "RELEASE",        nullptr,    false, false }, // 26
        { kF0,    kRAmp,  kKnobD, true,  "ATTACK",         nullptr,    false, false }, // 27
        { kF1,    kRAmp,  kKnobD, true,  "DECAY",          nullptr,    false, false }, // 28
        { kF2,    kRAmp,  kKnobD, true,  "SUSTAIN",        nullptr,    false, false }, // 29
        { kF3,    kRAmp,  kKnobD, true,  "TIME",           nullptr,    false, false }, // 30
        { kF4,    kRAmp,  kKnobD, true,  "RELEASE",        nullptr,    false, false }, // 31
    }};

    using namespace virusa::hw;
    constexpr float kSwW = 34.0f;
    constexpr float kSwH = 42.0f;

    // All 27 front-panel Schadow tactile switches (13 with built-in yellow cap LEDs + 1 light-grey STORE).
    switches_ = {{
        { 93.0f,  kR3,    kSwW, kSwH, kSwTransposeDown, -1,                      false, "",           "",     false }, // 0
        { 131.0f, kR3,    kSwW, kSwH, kSwTransposeUp,   -1,                      false, "",           "",     false }, // 1
        { 312.0f, 102.0f, kSwW, kSwH, kSwLfo1Shape,     -1,                      false, "SHAPE",      "",     true  }, // 2
        { 222.0f, 198.0f, kSwW, kSwH, kSwLfo1KeyFollow, LedBit::kLfo1KeyFollow,  false, "KEY",        "FOLLOW",true }, // 3
        { 260.0f, 198.0f, kSwW, kSwH, kSwLfo1EnvMode,   LedBit::kLfo1EnvMode,    false, "ENV",        "MODE", true  }, // 4
        { 298.0f, 198.0f, kSwW, kSwH, kSwLfo1Amount,    -1,                      false, "AMOUNT",     "",     true  }, // 5
        { 312.0f, 328.0f, kSwW, kSwH, kSwLfo2Shape,     -1,                      false, "SHAPE",      "",     true  }, // 6
        { 222.0f, 424.0f, kSwW, kSwH, kSwLfo2KeyTrig,   LedBit::kLfo2KeyTrig,    false, "KEY",        "TRIGGER",true}, // 7
        { 260.0f, 424.0f, kSwW, kSwH, kSwLfo2EnvMode,   LedBit::kLfo2EnvMode,    false, "ENV",        "MODE", true  }, // 8
        { 298.0f, 424.0f, kSwW, kSwH, kSwLfo2Amount,    -1,                      false, "AMOUNT",     "",     true  }, // 9
        { 745.0f, kR1,    kSwW, kSwH, kSwSync,          LedBit::kSync,           false, "SYNC",       "",     true  }, // 10
        { 783.0f, kR1,    kSwW, kSwH, kSwFiltEnvMod,    LedBit::kFiltEnvMod,     false, "FILT ENV",   "MOD",  true  }, // 11
        { 485.0f, kR3,    kSwW, kSwH, kSwStore,         -1,                      true,  "STORE",      "",     false }, // 12 (light grey!)
        { 562.0f, kR3,    kSwW, kSwH, kSwCtrl,          LedBit::kCtrl,           false, "CTRL",       "",     false }, // 13
        { 600.0f, kR3,    kSwW, kSwH, kSwEdit,          LedBit::kEdit,           false, "EDIT",       "",     false }, // 14
        { 670.0f, kR3,    kSwW, kSwH, kSwMulti,         LedBit::kMulti,          false, "MULTI",      "",     false }, // 15
        { 708.0f, kR3,    kSwW, kSwH, kSwSingle,        LedBit::kSingle,         false, "SINGLE",     "",     false }, // 16
        { 836.0f, kR2+4,  kSwW, kSwH, kSwParamPrev,     -1,                      false, "<",          "",     false }, // 17
        { 874.0f, kR2+4,  kSwW, kSwH, kSwParamNext,     -1,                      false, ">",          "",     false }, // 18
        { 836.0f, kR3,    kSwW, kSwH, kSwValueDown,     -1,                      false, "-",          "",     false }, // 19
        { 874.0f, kR3,    kSwW, kSwH, kSwValueUp,       -1,                      false, "+",          "",     false }, // 20
        { 1256.0f,kR1,    kSwW, kSwH, kSwSaturation,    LedBit::kSaturation,     false, "SATURA-",    "TION", true  }, // 21
        { 1294.0f,kR1,    kSwW, kSwH, kSwFilt1Mode,     -1,                      false, "FILT 1",     "",     true  }, // 22
        { 1432.0f,kR1,    kSwW, kSwH, kSwFilt2Mode,     -1,                      false, "FILT 2",     "",     true  }, // 23
        { 1470.0f,kR1,    kSwW, kSwH, kSwFiltRouting,   -1,                      false, "FILTER",     "ROUTING",true}, // 24
        { 1682.0f,kR1,    kSwW, kSwH, kSwFilt1Select,   LedBit::kFilt1Select,    false, "",           "",     true  }, // 25
        { 1720.0f,kR1,    kSwW, kSwH, kSwFilt2Select,   LedBit::kFilt2Select,    false, "",           "",     true  }, // 26
    }};

    demoHitRect_ = { 542.0f, kR3 + 33.0f, 78.0f, 15.0f };

    // 39 standalone panel yellow LEDs (+ 13 switch-cap LEDs = 52 total yellow LEDs).
    leds_.clear();
    leds_.reserve(39);

    // 5 Transpose LEDs (-2, -1, 0, +1, +2)
    static constexpr int kTransBits[5] = {
        LedBit::kTransposeM2, LedBit::kTransposeM1, LedBit::kTranspose0, LedBit::kTransposeP1, LedBit::kTransposeP2
    };
    static constexpr const char* kTransLbl[5] = { "-2", "-1", "0", "+1", "+2" };
    for (int i = 0; i < 5; ++i)
        leds_.push_back({ 78.0f + static_cast<float>(i) * 17.0f, 376.0f, 3.3f, kTransBits[i], 0, kTransLbl[i], 2, -1 });

    // 2 continuous 10-bit DSP PWM LFO Rate LEDs
    leds_.push_back({ 238.0f, 58.0f, 3.8f, -1, 1, "", 3, -1 });  // LFO 1 Rate (TCPR1)
    leds_.push_back({ 238.0f, 284.0f, 3.8f, -1, 2, "", 3, -1 }); // LFO 2 Rate (TCPR0)

    // LFO 1: 5 Shape + 5 Amount LEDs
    static constexpr int kLfo1ShpBits[5] = { LedBit::kLfo1Tri, LedBit::kLfo1Saw, LedBit::kLfo1Square, LedBit::kLfo1SH, LedBit::kLfo1SG };
    static constexpr int kLfo1ShpIcons[5] = { (int)WaveIcon::Tri, (int)WaveIcon::Saw, (int)WaveIcon::Square, -1, -1 };
    static constexpr const char* kLfoShpLbl[5] = { "", "", "", "S&H", "S&G" };
    for (int i = 0; i < 5; ++i)
        leds_.push_back({ 358.0f, 68.0f + static_cast<float>(i) * 16.0f, 3.1f, kLfo1ShpBits[i], 0, kLfoShpLbl[i], 1, kLfo1ShpIcons[i] });

    static constexpr int kLfo1AmtBits[5] = { LedBit::kLfo1AmtOsc1, LedBit::kLfo1AmtOsc2, LedBit::kLfo1AmtPw12, LedBit::kLfo1AmtReso, LedBit::kLfo1AmtFltGn };
    static constexpr const char* kLfo1AmtLbl[5] = { "OSC 1", "OSC 2", "PW 1+2", "RESO 1+2", "FILT GAIN" };
    for (int i = 0; i < 5; ++i)
        leds_.push_back({ 358.0f, 168.0f + static_cast<float>(i) * 14.5f, 3.0f, kLfo1AmtBits[i], 0, kLfo1AmtLbl[i], 1, -1 });

    // LFO 2: 5 Shape + 5 Amount LEDs
    static constexpr int kLfo2ShpBits[5] = { LedBit::kLfo2Tri, LedBit::kLfo2Saw, LedBit::kLfo2Square, LedBit::kLfo2SH, LedBit::kLfo2SG };
    for (int i = 0; i < 5; ++i)
        leds_.push_back({ 358.0f, 294.0f + static_cast<float>(i) * 16.0f, 3.1f, kLfo2ShpBits[i], 0, kLfoShpLbl[i], 1, kLfo1ShpIcons[i] });

    static constexpr int kLfo2AmtBits[5] = { LedBit::kLfo2AmtShape, LedBit::kLfo2AmtFm, LedBit::kLfo2AmtFilt1, LedBit::kLfo2AmtFilt2, LedBit::kLfo2AmtPan };
    static constexpr const char* kLfo2AmtLbl[5] = { "SHAPE 1+2", "FM AMT", "FILTER 1", "FILTER 2", "PAN" };
    for (int i = 0; i < 5; ++i)
        leds_.push_back({ 358.0f, 394.0f + static_cast<float>(i) * 14.5f, 3.0f, kLfo2AmtBits[i], 0, kLfo2AmtLbl[i], 1, -1 });

    // FILTERS: 4 Filter 1 Mode + 4 Filter 2 Mode (flanking shared LP/HP/BP/BS column)
    static constexpr int kF1Bits[4] = { LedBit::kFilt1Lp, LedBit::kFilt1Hp, LedBit::kFilt1Bp, LedBit::kFilt1Bs };
    static constexpr int kF2Bits[4] = { LedBit::kFilt2Lp, LedBit::kFilt2Hp, LedBit::kFilt2Bp, LedBit::kFilt2Bs };
    for (int i = 0; i < 4; ++i) {
        const float ly = 169.0f + static_cast<float>(i) * 15.5f;
        leds_.push_back({ 1338.0f, ly, 3.1f, kF1Bits[i], 0, "", 3, -1 });
        leds_.push_back({ 1388.0f, ly, 3.1f, kF2Bits[i], 0, "", 3, -1 });
    }

    // FILTERS: 4 Filter Routing LEDs (SER 4, SER 6, PAR 4, SPLIT)
    static constexpr int kRtBits[4] = { LedBit::kRouteSer4, LedBit::kRouteSer6, LedBit::kRoutePar4, LedBit::kRouteSplit };
    static constexpr const char* kRtLbl[4] = { "SER 4", "SER 6", "PAR 4", "SPLIT" };
    for (int i = 0; i < 4; ++i)
        leds_.push_back({ 1520.0f, 169.0f + static_cast<float>(i) * 15.5f, 3.1f, kRtBits[i], 0, kRtLbl[i], 1, -1 });

    for (size_t i = 0; i < knobs_.size(); ++i)
        lastKnobVisual_[i] = -1.0f;
}

void VirusAPanel::refreshKnobVisuals() {
    if (hasOverride_)
        return;
    for (size_t i = 0; i < knobs_.size(); ++i) {
        const float v = knobNormalized(i);
        if (std::abs(v - lastKnobVisual_[i]) > 1e-4f) {
            lastKnobVisual_[i] = v;
            const auto& kl = knobs_[i];
            const float span = kl.diameter + 16.0f;
            repaintLogicalRect(juce::Rectangle<float>(span, span).withCentre({ kl.cx, kl.cy }));
        }
    }
    const bool uniOn = proc_.midiCc().valueFor("openam_unison_on") > 0.5f;
    const int uniMod = std::clamp(juce::roundToInt(proc_.midiCc().valueFor("openam_unison_model")), 0, 2);
    bool uniDirty = (uniOn != lastUnisonOnVisual_) || (uniMod != lastUnisonModelVisual_);
    for (int i = 0; i < 3; ++i) {
        const float v = paramNormalizedEffective(unisonKnobParamId(i), 0.5f);
        if (std::abs(v - lastUnisonKnobVisual_[static_cast<size_t>(i)]) > 1e-4f) {
            lastUnisonKnobVisual_[static_cast<size_t>(i)] = v;
            uniDirty = true;
        }
    }
    if (uniDirty) {
        lastUnisonOnVisual_ = uniOn;
        lastUnisonModelVisual_ = uniMod;
        repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
    }
}

void VirusAPanel::repaintLogicalRect(juce::Rectangle<float> r) {
    if (getWidth() <= 0 || getHeight() <= 0)
        return;
    const float sx = static_cast<float>(getWidth()) / static_cast<float>(kCanvasW);
    const float sy = static_cast<float>(getHeight()) / static_cast<float>(kPanelH);
    const juce::Rectangle<float> scaled(r.getX() * sx, r.getY() * sy, r.getWidth() * sx, r.getHeight() * sy);
    repaint(scaled.expanded(2.0f).getSmallestIntegerContainer());
}

void VirusAPanel::setSnapshot(const OpenVirusAProcessor::UiSnapshotPod& snap) {
    const auto prev = snap_;
    snap_ = snap;
    if (hasOverride_)
        return;

    const bool lcdChanged = (prev.lcdDisplayOn != snap.lcdDisplayOn)
                         || (std::memcmp(prev.lcdRaw0, snap.lcdRaw0, 16) != 0)
                         || (std::memcmp(prev.lcdRaw1, snap.lcdRaw1, 16) != 0)
                         || (std::memcmp(prev.lcdCgram, snap.lcdCgram, 64) != 0);
    if (lcdChanged)
        repaintLogicalRect(lcdBezelRect_.expanded(28.0f, 24.0f));

    const uint64_t ledDiff = prev.ledBits ^ snap.ledBits;
    if (ledDiff != 0u) {
        for (const auto& sw : switches_) {
            if (sw.ledBit >= 0 && ((ledDiff >> sw.ledBit) & 1ULL) != 0u)
                repaintLogicalRect(juce::Rectangle<float>(sw.w + 16.0f, sw.h + 16.0f).withCentre({ sw.cx, sw.cy }));
        }
        for (const auto& led : leds_) {
            if (led.ledBit >= 0 && ((ledDiff >> led.ledBit) & 1ULL) != 0u) {
                const float spill = led.r * 5.0f + 4.0f;
                repaintLogicalRect({ led.cx - spill, led.cy - spill, spill * 2.0f, spill * 2.0f });
            }
        }
    }

    const float pL1 = effectiveLfoLed(prev.lfo1LedPwm, reducedMotion_);
    const float nL1 = effectiveLfoLed(snap.lfo1LedPwm, reducedMotion_);
    if (std::abs(pL1 - nL1) > 0.004f)
        repaintLogicalRect({ 238.0f - 24.0f, 58.0f - 24.0f, 48.0f, 48.0f });
    else
        snap_.lfo1LedPwm = prev.lfo1LedPwm;

    const float pL2 = effectiveLfoLed(prev.lfo2LedPwm, reducedMotion_);
    const float nL2 = effectiveLfoLed(snap.lfo2LedPwm, reducedMotion_);
    if (std::abs(pL2 - nL2) > 0.004f)
        repaintLogicalRect({ 238.0f - 24.0f, 284.0f - 24.0f, 48.0f, 48.0f });
    else
        snap_.lfo2LedPwm = prev.lfo2LedPwm;

    if (std::abs(prev.pitchBend - snap.pitchBend) > 0.002f)
        repaintLogicalRect(pitchWheelRect_.expanded(12.0f));
    else
        snap_.pitchBend = prev.pitchBend;
    if (std::abs(prev.modWheel - snap.modWheel) > 0.002f)
        repaintLogicalRect(modWheelRect_.expanded(12.0f));
    else
        snap_.modWheel = prev.modWheel;
    if (prev.heldNotesLo != snap.heldNotesLo || prev.heldNotesHi != snap.heldNotesHi)
        repaintLogicalRect(keybedRect_.expanded(4.0f));
}

void VirusAPanel::setSnapshotOverride(const OpenVirusAProcessor::UiSnapshotPod& snap, bool active) {
    overrideSnap_ = snap;
    hasOverride_ = active;
    repaint();
}

void VirusAPanel::setReducedMotion(bool reduced) {
    if (reducedMotion_ == reduced)
        return;
    reducedMotion_ = reduced;
    repaint();
}

float VirusAPanel::effectiveLfoLed(float pwm, bool reduced) noexcept {
    if (!reduced)
        return pwm;
    return (pwm > 0.25f) ? 0.85f : 0.0f;
}

void VirusAPanel::resized() {
    backdropCache_ = juce::Image();
}

void VirusAPanel::ensureBackdropCache(float physScale) {
    const float ps = std::clamp(physScale, 1.0f, 4.0f);
    const int pw = std::max(1, juce::roundToInt(static_cast<float>(getWidth()) * ps));
    const int ph = std::max(1, juce::roundToInt(static_cast<float>(getHeight()) * ps));
    if (backdropCache_.isValid() && cachedPhysW_ == pw && cachedPhysH_ == ph)
        return;
    backdropCache_ = juce::Image(juce::Image::ARGB, pw, ph, true);
    cachedPhysW_ = pw;
    cachedPhysH_ = ph;
    juce::Graphics bg(backdropCache_);
    bg.addTransform(juce::AffineTransform::scale(static_cast<float>(pw) / static_cast<float>(kCanvasW),
                                                 static_cast<float>(ph) / static_cast<float>(kPanelH)));
    renderStaticBackdrop(bg);
}

void VirusAPanel::renderStaticBackdrop(juce::Graphics& g) const {
    // Base folded powder-coated charcoal steel chassis.
    VirusALook::drawPowderCoatSteel(g, controlDeckRect_, 0x56495255ULL);

    // Lower performance deck & recessed left-hand wheel bay.
    g.setColour(juce::Colour(0xff0d0e11));
    g.fillRect(perfDeckRect_);
    VirusALook::drawPowderCoatSteel(g, wheelBayRect_, 0x5748454CULL);
    g.setColour(juce::Colours::black.withAlpha(0.75f));
    g.drawRoundedRectangle(wheelBayRect_, 3.0f, 1.6f);
    g.setColour(juce::Colours::white.withAlpha(0.08f));
    g.drawRoundedRectangle(wheelBayRect_.reduced(1.2f), 2.4f, 0.9f);

    // Bottom beveled lip.
    const float lipY = static_cast<float>(kPanelH) - 6.0f;
    juce::ColourGradient lip(juce::Colour(0xff23252c), 0.0f, lipY,
                             juce::Colour(0xff090a0c), 0.0f, static_cast<float>(kPanelH), false);
    g.setGradientFill(lip);
    g.fillRect(38.0f, lipY, 1764.0f, 6.0f);

    // 7 plain rounded-rectangle 1997 Virus A crimson zones + Analog Unison crimson strip.
    for (const auto& z : zoneRects_)
        VirusALook::drawCrimsonZone(g, z, 8.0f);
    VirusALook::drawCrimsonZone(g, unisonZoneRect_, 7.0f);

    // Companion lower-left architecture legend strip balancing the Analog Unison module.
    g.setColour(juce::Colour(0xff13151a));
    g.fillRoundedRectangle(unisonPlaqueRect_, 4.5f);
    g.setColour(juce::Colour(0xff2a2d36));
    g.drawRoundedRectangle(unisonPlaqueRect_, 4.5f, 0.9f);
    g.setColour(col::inkSilver.withAlpha(0.86f));
    g.setFont(look_.fontCond(9.6f, 0.10f));
    g.drawText("MOTOROLA DSP56303 @ 66 MHz   |   SIEMENS SAB 80C535-N @ 12 MHz   |   46.875 kHz DUAL-FILTER ENGINE   |   OS 2.80",
               unisonPlaqueRect_.reduced(12.0f, 0.0f).toNearestInt(), juce::Justification::centred, false);

    // Shared recessed Schadow switch wells (grouped tightly like real hardware).
    auto well = [&](float x0, float y0, float x1, float y1) {
        VirusALook::drawSwitchWell(g, { x0, y0, x1 - x0, y1 - y0 });
    };
    well(73.0f, 390.0f, 151.0f, 438.0f);   // TRANSPOSE -/+
    well(292.0f, 78.0f, 332.0f, 126.0f);   // LFO 1 SHAPE
    well(202.0f, 174.0f, 318.0f, 222.0f);  // LFO 1 KF/ENV/AMT
    well(292.0f, 304.0f, 332.0f, 352.0f);  // LFO 2 SHAPE
    well(202.0f, 400.0f, 318.0f, 448.0f);  // LFO 2 KT/ENV/AMT
    well(725.0f, 170.0f, 803.0f, 218.0f);  // SYNC / FILT ENV MOD
    well(465.0f, 390.0f, 505.0f, 438.0f);  // STORE
    well(542.0f, 390.0f, 620.0f, 438.0f);  // CTRL / EDIT
    well(650.0f, 390.0f, 728.0f, 438.0f);  // MULTI / SINGLE
    well(816.0f, 282.0f, 894.0f, 330.0f);  // PARAM </>
    well(816.0f, 390.0f, 894.0f, 438.0f);  // VALUE -/+
    well(1236.0f, 170.0f, 1314.0f, 218.0f);// SAT / FILT 1
    well(1412.0f, 170.0f, 1490.0f, 218.0f);// FILT 2 / ROUTE
    well(1662.0f, 170.0f, 1740.0f, 218.0f);// SELECT 1 / 2

    // Static calibrated knob tick scales (all 32 knobs).
    for (size_t i = 0; i < knobs_.size(); ++i) {
        const auto& kl = knobs_[i];
        look_.drawKnobScale(g, kl.cx, kl.cy, kl.diameter, params::kPanelKnobs[i].scale,
                            kl.onCrimson, kl.hideTopScaleText);
    }

    drawSilkscreenHeader(g);
    drawZoneTitles(g);
    drawSilkscreenBrackets(g);
    drawKnobLabels(g);
    drawSwitchLabels(g);
    drawLedLabels(g);

    // Wheel bay legends.
    g.setColour(col::inkSilver);
    g.setFont(look_.fontCond(11.0f, 0.14f));
    g.drawText("PITCH", juce::Rectangle<int>(static_cast<int>(pitchWheelRect_.getX() - 10),
                                             static_cast<int>(pitchWheelRect_.getBottom() + 9), 70, 15),
               juce::Justification::centred, false);
    g.drawText("MOD", juce::Rectangle<int>(static_cast<int>(modWheelRect_.getX() - 10),
                                           static_cast<int>(modWheelRect_.getBottom() + 9), 70, 15),
               juce::Justification::centred, false);

    // Dark anodized chassis corner screws positioned cleanly in pure charcoal steel.
    VirusALook::drawScrew(g, 50.0f, 13.0f, 3.5f);
    VirusALook::drawScrew(g, 1790.0f, 13.0f, 3.5f);
    VirusALook::drawScrew(g, 50.0f, 484.0f + static_cast<float>(kUnisonDeckH), 3.5f);
    VirusALook::drawScrew(g, 1790.0f, 484.0f + static_cast<float>(kUnisonDeckH), 3.5f);

    // Signature Virus kb horizontal mahogany rail & continuous full-height mahogany cheeks.
    VirusALook::drawWoodSurface(g, woodRailRect_, true, 0x4D41484FULL, 0.0f);
    // Subtle dark joinery seams where the horizontal rail meets the left/right mahogany cheeks.
    g.setColour(juce::Colours::black.withAlpha(0.70f));
    g.fillRect(woodRailRect_.getX(), woodRailRect_.getY(), 2.0f, woodRailRect_.getHeight());
    g.fillRect(woodRailRect_.getRight() - 2.0f, woodRailRect_.getY(), 2.0f, woodRailRect_.getHeight());
    juce::ColourGradient railAo(juce::Colours::black.withAlpha(0.55f), 0.0f, woodRailRect_.getBottom(),
                                juce::Colours::transparentBlack, 0.0f, woodRailRect_.getBottom() + 14.0f, false);
    g.setGradientFill(railAo);
    g.fillRect(38.0f, woodRailRect_.getBottom(), 1764.0f, 14.0f);

    VirusALook::drawWoodSurface(g, leftCheekRect_, false, 0x4C43484BULL, 0.0f);
    VirusALook::drawWoodSurface(g, rightCheekRect_, false, 0x5243484BULL, 0.0f);

    // Subtle cast shadow from left cheek onto control deck (11 o'clock light).
    juce::ColourGradient cheekShL(juce::Colours::black.withAlpha(0.52f), 38.0f, 0.0f,
                                  juce::Colours::transparentBlack, 50.0f, 0.0f, false);
    g.setGradientFill(cheekShL);
    g.fillRect(38.0f, 0.0f, 12.0f, static_cast<float>(kPanelH));

    juce::ColourGradient cheekShR(juce::Colours::transparentBlack, 1794.0f, 0.0f,
                                  juce::Colours::black.withAlpha(0.45f), 1802.0f, 0.0f, false);
    g.setGradientFill(cheekShR);
    g.fillRect(1794.0f, 0.0f, 8.0f, static_cast<float>(kPanelH));
}

void VirusAPanel::drawSilkscreenHeader(juce::Graphics& g) const {
    look_.drawVirusWordmark(g, { 74.0f, 7.5f, 148.0f, 18.5f }, kTrademarkFree);

    const float subX = kTrademarkFree ? 226.0f : 220.0f;
    g.setColour(col::inkWhite);
    g.setFont(look_.fontSemi(9.8f, 0.06f));
    g.drawText("ADVANCED", juce::Rectangle<int>(static_cast<int>(subX), 13, 62, 13),
               juce::Justification::centredLeft, false);
    g.setColour(col::inkSilver);
    g.setFont(look_.fontCond(9.2f, 0.08f));
    g.drawText("SIMULATED ANALOG SYNTHESIZER",
               juce::Rectangle<int>(static_cast<int>(subX + 58), 13, 210, 13),
               juce::Justification::centredLeft, false);

    // Authentic 1997 Virus A rear top-edge legends (MIDI OUT + MIDI IN, strictly NO MIDI THRU).
    g.setColour(col::inkSilver.withAlpha(0.88f));
    const auto fRear = look_.fontCond(8.8f, 0.06f);
    g.setFont(fRear);
    g.drawText("MIDI OUT", juce::Rectangle<int>(760, 8, 60, 12), juce::Justification::centred, false);
    g.drawText("MIDI IN",  juce::Rectangle<int>(844, 8, 56, 12), juce::Justification::centred, false);

    auto drawJackGroup = [&](float x, float w, const char* top, const char* bot) {
        g.setColour(col::inkSilver.withAlpha(0.88f));
        g.setFont(look_.fontCond(8.2f, 0.04f));
        g.drawText(top, juce::Rectangle<int>(static_cast<int>(x), 4, static_cast<int>(w), 11),
                   juce::Justification::centred, false);
        g.setColour(col::inkSilver.withAlpha(0.72f));
        g.drawLine(x + 6.0f, 17.5f, x + w - 6.0f, 17.5f, 0.9f);
        g.drawLine(x + 6.0f, 13.5f, x + 6.0f, 17.5f, 0.9f);
        g.drawLine(x + w - 6.0f, 13.5f, x + w - 6.0f, 17.5f, 0.9f);
        g.setColour(col::inkWhite.withAlpha(0.90f));
        g.setFont(look_.fontCond(7.8f, 0.08f));
        g.drawText(bot, juce::Rectangle<int>(static_cast<int>(x), 18, static_cast<int>(w), 11),
                   juce::Justification::centred, false);
    };
    drawJackGroup(938.0f,  148.0f, "L / PHONES        R / MONO", "OUT 1");
    drawJackGroup(1126.0f, 92.0f,  "L                 R",        "OUT 2");
    drawJackGroup(1258.0f, 92.0f,  "L                 R",        "OUT 3");
    drawJackGroup(1394.0f, 96.0f,  "L                 R",        "EXT IN");

    g.setColour(col::inkSilver.withAlpha(0.88f));
    g.setFont(fRear);
    g.drawText("12V DC", juce::Rectangle<int>(1548, 8, 58, 12), juce::Justification::centred, false);
    g.drawText("ON/OFF", juce::Rectangle<int>(1662, 8, 58, 12), juce::Justification::centred, false);

    // "OPENAM HARDWARE SYNTHESIZER" directly below the LCD bezel.
    look_.drawOpenAmWordmark(g, 474.0f, 362.0f);
}

void VirusAPanel::drawZoneTitles(juce::Graphics& g) const {
    g.setColour(col::inkWhite);
    g.setFont(look_.fontSemi(12.2f, 0.08f));
    g.drawText("LFO 1",       juce::Rectangle<int>(184, 36, 266, 14), juce::Justification::centred, false);
    g.drawText("LFO 2",       juce::Rectangle<int>(184, 260, 266, 14), juce::Justification::centred, false);
    g.drawText("OSCILLATORS", juce::Rectangle<int>(591, 36, 345, 14), juce::Justification::centred, false);
    g.drawText("MIXER",       juce::Rectangle<int>(950, 36, 126, 14), juce::Justification::centred, false);
    g.drawText("FILTERS",     juce::Rectangle<int>(1090, 36, 696, 14), juce::Justification::centred, false);
    g.setFont(look_.fontSemi(12.4f, 0.10f));
    g.drawText("AMPLIFIER",   juce::Rectangle<int>(1090, 463, 696, 14), juce::Justification::centred, false);

    g.setFont(look_.fontSemi(12.0f, 0.02f));
    g.drawText("1", juce::Rectangle<int>(472, 36, 16, 14), juce::Justification::centredLeft, false);
    g.drawText("2", juce::Rectangle<int>(599, 36, 16, 14), juce::Justification::centredLeft, false);
}

void VirusAPanel::drawSilkscreenBrackets(juce::Graphics& g) const {
    g.setColour(col::inkWhite.withAlpha(0.85f));
    // Linking line from RESONANCE / ENV AMOUNT / KEYFOLLOW inverted badges to FILT 1/2 SELECT.
    // Routes cleanly down into the channel left of FILTER BALANCE so it never crosses label text.
    const float linkY = 146.5f;
    g.drawLine(1290.0f, linkY, 1650.0f, linkY, 1.0f);
    g.drawLine(1650.0f, linkY, 1650.0f, 161.0f, 1.0f);
    g.drawLine(1650.0f, 161.0f, 1665.0f, 161.0f, 1.0f);
    g.setFont(look_.fontCond(8.2f, 0.06f));
    g.drawText("FILT 1", juce::Rectangle<int>(1662, 156, 40, 10), juce::Justification::centred, false);
    g.drawText("FILT 2", juce::Rectangle<int>(1700, 156, 40, 10), juce::Justification::centred, false);
    g.drawLine(1699.0f, 161.0f, 1703.0f, 161.0f, 0.9f);

    // Classic horizontal white hairline tying FILT 1 - MODE - FILT 2 labels together.
    g.setColour(col::inkWhite.withAlpha(0.75f));
    g.drawLine(1312.0f, 229.0f, 1348.0f, 229.0f, 0.85f);
    g.drawLine(1378.0f, 229.0f, 1414.0f, 229.0f, 0.85f);

    // Bracket tying VALUE -/+ switches to the VALUE knob under MIXER.
    g.setColour(col::inkSilver.withAlpha(0.72f));
    g.drawLine(878.0f, 459.0f, 1013.0f, 459.0f, 1.0f);
    g.drawLine(1013.0f, 459.0f, 1013.0f, 448.0f, 1.0f);

    // Subtle bracket connecting SUSTAIN and TIME labels in Filter & Amp envelopes.
    g.setColour(col::inkWhite.withAlpha(0.55f));
    g.drawLine(1468.0f, 351.0f, 1554.0f, 351.0f, 0.85f);
    g.drawLine(1468.0f, 452.0f, 1554.0f, 452.0f, 0.85f);

    // "-- DEMO --" legend bracket under CTRL + EDIT switches.
    g.setColour(col::inkSilver.withAlpha(0.82f));
    g.drawLine(546.0f, 458.0f, 563.0f, 458.0f, 0.9f);
    g.drawLine(599.0f, 458.0f, 616.0f, 458.0f, 0.9f);
    g.setFont(look_.fontCond(8.2f, 0.08f));
    g.drawText("DEMO", juce::Rectangle<int>(562, 452, 38, 12), juce::Justification::centred, false);
}

void VirusAPanel::drawKnobLabels(juce::Graphics& g) const {
    const auto fLbl = look_.fontCond(9.2f, 0.05f);
    const auto fPill = look_.fontCond(8.2f, 0.04f);
    for (size_t i = 0; i < knobs_.size(); ++i) {
        const auto& kl = knobs_[i];
        const float ly = (kl.cy > 380.0f && kl.onCrimson) ? (kl.cy + 36.0f) : (kl.cy + 41.0f);
        if (kl.badgeLeft != nullptr) {
            drawInvertedTextPill(g, { kl.cx - 33.0f, ly, 42.0f, 11.0f }, kl.badgeLeft,
                                 fPill, col::inkWhite, col::crimsonMid);
            g.setColour(col::inkWhite);
            g.setFont(fLbl);
            g.drawText(kl.label, juce::Rectangle<int>(static_cast<int>(kl.cx + 10), static_cast<int>(ly - 1), 28, 13),
                       juce::Justification::centredLeft, false);
            continue;
        }
        if (kl.invertedLabel) {
            const float pw = static_cast<float>(std::strlen(kl.label)) * 5.8f + 10.0f;
            drawInvertedTextPill(g, { kl.cx - pw * 0.5f, ly, pw, 11.0f }, kl.label,
                                 fPill, col::inkWhite, col::crimsonMid);
            continue;
        }
        if (kl.label[0] != '\0') {
            g.setColour(col::inkWhite);
            g.setFont(fLbl);
            g.drawText(kl.label, juce::Rectangle<int>(static_cast<int>(kl.cx - 46), static_cast<int>(ly - 1), 92, 13),
                       juce::Justification::centred, false);
        }
    }
}

void VirusAPanel::drawSwitchLabels(juce::Graphics& g) const {
    const auto fLbl = look_.fontCond(8.6f, 0.04f);
    for (const auto& sw : switches_) {
        const float y1 = sw.cy + sw.h * 0.5f + 4.0f;
        g.setColour(col::inkWhite);
        g.setFont(fLbl);
        if (sw.labelLine1[0] != '\0') {
            g.drawText(sw.labelLine1,
                       juce::Rectangle<int>(static_cast<int>(sw.cx - 24), static_cast<int>(y1), 48, 10),
                       juce::Justification::centred, false);
        }
        if (sw.labelLine2[0] != '\0') {
            g.drawText(sw.labelLine2,
                       juce::Rectangle<int>(static_cast<int>(sw.cx - 26), static_cast<int>(y1 + 9.5f), 52, 10),
                       juce::Justification::centred, false);
        }
    }

    // Shared group legends under paired switches.
    g.setColour(col::inkWhite);
    g.setFont(look_.fontCond(9.0f, 0.06f));
    g.drawText("TRANSPOSE", juce::Rectangle<int>(72, 442, 80, 12), juce::Justification::centred, false);
    g.drawText("PARAMETER", juce::Rectangle<int>(814, 342, 82, 12), juce::Justification::centred, false);
    g.drawText("VALUE",     juce::Rectangle<int>(828, 452, 54, 12), juce::Justification::centred, false);
    g.drawText("MODE",      juce::Rectangle<int>(1332, 223, 62, 12), juce::Justification::centred, false);
    g.drawText("SELECT",    juce::Rectangle<int>(1662, 224, 78, 12), juce::Justification::centred, false);

    // Shared LP / HP / BP / BS labels centered between Filter 1 and Filter 2 mode LED columns.
    static constexpr const char* kModeLbl[4] = { "LP", "HP", "BP", "BS" };
    g.setFont(look_.fontCond(8.6f, 0.04f));
    for (int i = 0; i < 4; ++i) {
        g.drawText(kModeLbl[i],
                   juce::Rectangle<int>(1346, static_cast<int>(163.5f + static_cast<float>(i) * 15.5f), 34, 11),
                   juce::Justification::centred, false);
    }
}

void VirusAPanel::drawLedLabels(juce::Graphics& g) const {
    const auto fLbl = look_.fontCond(8.2f, 0.04f);
    for (const auto& led : leds_) {
        if (led.waveIcon >= 0) {
            VirusALook::drawMiniWaveIcon(g, { led.cx + 9.0f, led.cy - 4.0f, 12.0f, 8.0f },
                                         static_cast<WaveIcon>(led.waveIcon), col::inkWhite);
            continue;
        }
        if (led.label[0] == '\0' || led.labelAlign == 3)
            continue;
        g.setColour(col::inkWhite);
        g.setFont(fLbl);
        if (led.labelAlign == 1) {
            g.drawText(led.label, juce::Rectangle<int>(static_cast<int>(led.cx + 8), static_cast<int>(led.cy - 5), 76, 11),
                       juce::Justification::centredLeft, false);
            continue;
        }
        if (led.labelAlign == 2) {
            g.drawText(led.label, juce::Rectangle<int>(static_cast<int>(led.cx - 10), static_cast<int>(led.cy - 15), 20, 10),
                       juce::Justification::centred, false);
        }
    }
}

void VirusAPanel::paint(juce::Graphics& g) {
    if (getWidth() <= 0 || getHeight() <= 0)
        return;
    // Cache static artwork strictly by physical pixel scale factor (never multiply by getTransform()).
    const float physScale = g.getInternalContext().getPhysicalPixelScaleFactor();
    ensureBackdropCache(physScale);
    if (backdropCache_.isValid()) {
        g.setImageResamplingQuality(juce::Graphics::lowResamplingQuality);
        g.drawImage(backdropCache_, getLocalBounds().toFloat(), juce::RectanglePlacement::stretchToFit);
    }

    const auto& s = hasOverride_ ? overrideSnap_ : snap_;

    juce::Graphics::ScopedSaveState ss(g);
    g.addTransform(juce::AffineTransform::scale(static_cast<float>(getWidth()) / static_cast<float>(kCanvasW),
                                                static_cast<float>(getHeight()) / static_cast<float>(kPanelH)));
    const auto clip = g.getClipBounds().toFloat();

    // 2x16 green-yellow LM16255 LCD driven directly by emulated HD44780 DDRAM + CGRAM.
    if (clip.intersects(lcdBezelRect_.expanded(28.0f, 24.0f)))
        VirusALook::drawVirusLcd(g, lcdBezelRect_, s.lcdRaw0, s.lcdRaw1, s.lcdCgram, s.lcdDisplayOn);

    // Hover affordance on "-- DEMO --" trigger below CTRL + EDIT.
    if (hoverDemo_ && clip.intersects(demoHitRect_.expanded(3.0f))) {
        g.setColour(col::ledAura.withAlpha(0.28f));
        g.drawRoundedRectangle(demoHitRect_, 2.5f, 1.0f);
    }

    // All 27 Schadow tactile switches (including 13 cap-integrated yellow LEDs).
    for (size_t i = 0; i < switches_.size(); ++i) {
        const auto& sw = switches_[i];
        const auto r = juce::Rectangle<float>(sw.w, sw.h).withCentre({ sw.cx, sw.cy });
        if (!clip.intersects(r.expanded(12.0f)))
            continue;
        const bool down = localSwitchDown_[i] || proc_.isSwitchDown(sw.hwSwitch);
        const bool hasLed = (sw.ledBit >= 0);
        const bool ledOn = hasLed && hw::isLedLit(s.ledBits, sw.ledBit);
        VirusALook::drawVirusSwitch(g, r, sw.lightGrey, down, hasLed, ledOn,
                                    hoverSwitch_ == static_cast<int>(i), reducedMotion_);
    }

    // All 32 rotating satin-black fluted knobs.
    for (size_t i = 0; i < knobs_.size(); ++i) {
        const auto& kl = knobs_[i];
        const float span = kl.diameter + 16.0f;
        if (!clip.intersects(juce::Rectangle<float>(span, span).withCentre({ kl.cx, kl.cy })))
            continue;
        const bool drag = (dragKind_ == DragKind::Knob && activeIndex_ == static_cast<int>(i));
        VirusALook::drawVirusKnobBody(g, kl.cx, kl.cy, kl.diameter, knobNormalized(i),
                                      hoverKnob_ == static_cast<int>(i), drag);
    }

    // All 39 standalone yellow dome LEDs (including live 10-bit DSP PWM LFO Rate LEDs).
    for (const auto& led : leds_) {
        const float spill = led.r * 5.0f + 4.0f;
        if (!clip.intersects(juce::Rectangle<float>(led.cx - spill, led.cy - spill, spill * 2.0f, spill * 2.0f)))
            continue;
        float b = 0.0f;
        if (led.pwmChannel == 1)
            b = effectiveLfoLed(s.lfo1LedPwm, reducedMotion_);
        if (led.pwmChannel == 2)
            b = effectiveLfoLed(s.lfo2LedPwm, reducedMotion_);
        if (led.ledBit >= 0)
            b = hw::isLedLit(s.ledBits, led.ledBit) ? 1.0f : 0.0f;
        VirusALook::drawYellowLed(g, led.cx, led.cy, led.r, b, reducedMotion_);
    }

    // Left-hand Virus kb ribbed Fatar PITCH & MOD wheels.
    if (clip.intersects(pitchWheelRect_.expanded(12.0f))) {
        const float pitchNorm = hasOverride_
            ? (s.pitchBend * 0.5f + 0.5f)
            : (proc_.pitchBendNow.load(std::memory_order_relaxed) * 0.5f + 0.5f);
        VirusALook::drawFatarWheel(g, pitchWheelRect_, pitchNorm, true, hoverPitch_, dragKind_ == DragKind::PitchWheel);
    }
    if (clip.intersects(modWheelRect_.expanded(12.0f))) {
        const float modNorm = hasOverride_
            ? s.modWheel
            : proc_.modWheelNow.load(std::memory_order_relaxed);
        VirusALook::drawFatarWheel(g, modWheelRect_, modNorm, false, hoverMod_, dragKind_ == DragKind::ModWheel);
    }

    // 49-key (C2..C6) compact playable Fatar keybed over crimson felt.
    if (clip.intersects(keybedRect_.expanded(4.0f))) {
        const uint64_t lo = hasOverride_ ? s.heldNotesLo : proc_.heldNotesLo.load(std::memory_order_relaxed);
        const uint64_t hi = hasOverride_ ? s.heldNotesHi : proc_.heldNotesHi.load(std::memory_order_relaxed);
        VirusALook::drawKeybed(g, keybedRect_, lo, hi, hoverNote_);
    }

    if (clip.intersects(unisonZoneRect_.expanded(8.0f)))
        drawAnalogUnisonModule(g);
}

void VirusAPanel::drawAnalogUnisonModule(juce::Graphics& g) const {
    const bool uniOn = proc_.midiCc().valueFor("openam_unison_on") > 0.5f;
    const int uniMod = std::clamp(juce::roundToInt(proc_.midiCc().valueFor("openam_unison_model")), 0, 2);
    static constexpr const char* kModelLabels[3] = { "CLASSIC", "ANALOG 60%", "ANALOG FULL" };

    VirusALook::drawYellowLed(g, unisonZoneRect_.getX() + 18.0f, unisonZoneRect_.getCentreY(),
                              3.5f, uniOn ? 1.0f : 0.0f, reducedMotion_);
    g.setColour(col::inkWhite);
    g.setFont(look_.fontSemi(11.6f, 0.08f));
    g.drawText("ANALOG UNISON",
               juce::Rectangle<int>(static_cast<int>(unisonZoneRect_.getX() + 30.0f),
                                    static_cast<int>(unisonZoneRect_.getY()), 112,
                                    static_cast<int>(unisonZoneRect_.getHeight())),
               juce::Justification::centredLeft, false);

    auto drawPillBtn = [&](juce::Rectangle<float> r, const char* txt, bool active, bool hov) {
        g.setColour(juce::Colour(0xff0b0c0f));
        g.fillRoundedRectangle(r.expanded(1.2f), 3.2f);
        const juce::Colour topC = active ? juce::Colour(0xff424652) : juce::Colour(0xff2a2d35);
        const juce::Colour botC = active ? juce::Colour(0xff23262d) : juce::Colour(0xff16181d);
        juce::ColourGradient grad(hov ? topC.brighter(0.14f) : topC, r.getX(), r.getY(),
                                  botC, r.getX(), r.getBottom(), false);
        g.setGradientFill(grad);
        g.fillRoundedRectangle(r, 2.6f);
        g.setColour(active ? col::ledAura.withAlpha(0.88f)
                           : (hov ? col::inkWhite.withAlpha(0.55f) : juce::Colour(0xff464b58)));
        g.drawRoundedRectangle(r, 2.6f, active ? 1.2f : 0.9f);
        g.setColour(active ? col::ledCore : col::inkWhite);
        g.setFont(look_.fontSemi(10.2f, 0.06f));
        g.drawText(txt, r.toNearestInt(), juce::Justification::centred, false);
    };

    drawPillBtn(unisonOnBtnRect_, uniOn ? "UNISON ON" : "UNISON", uniOn, hoverUnisonOn_);
    drawPillBtn(unisonModelBtnRect_, kModelLabels[uniMod], uniOn && uniMod > 0, hoverUnisonModel_);

    const int voices = std::clamp(juce::roundToInt(proc_.midiCc().valueFor("openam_unison_voices")), 2, 12);
    const float detune = std::clamp(proc_.midiCc().valueFor("openam_unison_detune"), 0.0f, 50.0f);
    const int spread = std::clamp(juce::roundToInt(proc_.midiCc().valueFor("openam_unison_spread")), 0, 100);
    const juce::String valStrs[3] = {
        juce::String(voices) + " V",
        juce::String(detune, 1) + " ct",
        juce::String(spread) + "%"
    };
    static constexpr const char* kTitles[3] = { "VOICES", "DETUNE", "SPREAD" };

    for (int i = 0; i < 3; ++i) {
        const auto c = unisonKnobCenters_[static_cast<size_t>(i)];
        const float norm = paramNormalizedEffective(unisonKnobParamId(i), 0.5f);
        const bool drag = (dragKind_ == DragKind::UnisonKnob && activeIndex_ == i);
        VirusALook::drawVirusKnobBody(g, c.x, c.y, kUnisonKnobD, norm, hoverUnisonKnob_ == i, drag);

        const int tx = static_cast<int>(c.x + kUnisonKnobD * 0.5f + 8.0f);
        const int ty = static_cast<int>(unisonZoneRect_.getY() + 7.0f);
        g.setColour(col::inkSilver);
        g.setFont(look_.fontCond(8.6f, 0.06f));
        g.drawText(kTitles[i], juce::Rectangle<int>(tx, ty, 64, 12), juce::Justification::centredLeft, false);
        g.setColour(uniOn ? col::ledCore : col::inkWhite);
        g.setFont(look_.fontSemi(10.6f, 0.03f));
        g.drawText(valStrs[i], juce::Rectangle<int>(tx, ty + 13, 64, 14), juce::Justification::centredLeft, false);
    }
}

int VirusAPanel::hitTestUnisonKnobLogical(juce::Point<float> pt) const noexcept {
    const float r = kUnisonKnobD * 0.58f;
    for (int i = 0; i < 3; ++i) {
        const float dx = pt.x - unisonKnobCenters_[static_cast<size_t>(i)].x;
        const float dy = pt.y - unisonKnobCenters_[static_cast<size_t>(i)].y;
        if (dx * dx + dy * dy <= r * r)
            return i;
    }
    return -1;
}

const char* VirusAPanel::unisonKnobParamId(int idx) noexcept {
    static constexpr const char* kIds[3] = {
        "openam_unison_voices", "openam_unison_detune", "openam_unison_spread"
    };
    return (idx >= 0 && idx < 3) ? kIds[idx] : "";
}

juce::PopupMenu VirusAPanel::buildUnisonModelMenu() {
    auto* modelParam = dynamic_cast<juce::AudioParameterChoice*>(proc_.apvts().getParameter("openam_unison_model"));
    auto* bodyParam = proc_.apvts().getParameter("openam_unison_body");
    auto* vintParam = proc_.apvts().getParameter("openam_unison_vintage");
    const int curModel = (modelParam != nullptr) ? modelParam->getIndex() : 1;
    const bool bodyOn = (bodyParam == nullptr) || (bodyParam->getValue() > 0.5f);
    const bool vintOn = (vintParam == nullptr) || (vintParam->getValue() > 0.5f);

    juce::PopupMenu menu;
    menu.setLookAndFeel(&look_);
    menu.addSectionHeader("ANALOG UNISON CIRCUIT");
    menu.addItem(1, "Classic (Clean Digital Stack)", true, curModel == 0);
    menu.addItem(2, "Analog 60% (Warm Ensemble)", true, curModel == 1);
    menu.addItem(3, "Analog Full (Wide Vintage Drift)", true, curModel == 2);
    menu.addSeparator();
    menu.addItem(10, "ZDF Body Center Anchor", curModel > 0, bodyOn);
    menu.addItem(11, "Per-Card Vintage Drift & Trim", curModel > 0, vintOn);
    menu.addSeparator();
    menu.addItem(20, "Lock / CC / Value...");
    return menu;
}

void VirusAPanel::applyUnisonModelMenuResult(int res) {
    if (res == 20) {
        proc_.midiCc().showMenu(
            std::vector<juce::String>{ "openam_unison_model", "openam_unison_body", "openam_unison_vintage" },
            *this, logicalToScreen(unisonModelBtnRect_));
        return;
    }
    if (res >= 1 && res <= 3) {
        if (auto* p = dynamic_cast<juce::AudioParameterChoice*>(proc_.apvts().getParameter("openam_unison_model"))) {
            proc_.uiBeginParamGesture("openam_unison_model");
            p->setValueNotifyingHost(p->convertTo0to1(static_cast<float>(res - 1)));
            proc_.uiEndParamGesture("openam_unison_model");
        }
    }
    if (res == 10) {
        if (auto* p = proc_.apvts().getParameter("openam_unison_body")) {
            proc_.uiBeginParamGesture("openam_unison_body");
            p->setValueNotifyingHost(p->getValue() > 0.5f ? 0.0f : 1.0f);
            proc_.uiEndParamGesture("openam_unison_body");
        }
    }
    if (res == 11) {
        if (auto* p = proc_.apvts().getParameter("openam_unison_vintage")) {
            proc_.uiBeginParamGesture("openam_unison_vintage");
            p->setValueNotifyingHost(p->getValue() > 0.5f ? 0.0f : 1.0f);
            proc_.uiEndParamGesture("openam_unison_vintage");
        }
    }
    repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
}

void VirusAPanel::openUnisonModelMenu() {
    auto opts = juce::PopupMenu::Options()
                    .withTargetScreenArea(logicalToScreen(unisonModelBtnRect_))
                    .withDeletionCheck(*this)
                    .withPreferredPopupDirection(juce::PopupMenu::Options::PopupDirection::upwards);

    auto safe = juce::Component::SafePointer<VirusAPanel>(this);
    buildUnisonModelMenu().showMenuAsync(opts, [safe](int res) {
        if (safe != nullptr && res != 0)
            safe->applyUnisonModelMenuResult(res);
    });
}

juce::Point<float> VirusAPanel::toLogical(juce::Point<float> pt) const noexcept {
    const float sx = static_cast<float>(kCanvasW) / static_cast<float>(std::max(1, getWidth()));
    const float sy = static_cast<float>(kPanelH) / static_cast<float>(std::max(1, getHeight()));
    return { pt.x * sx, pt.y * sy };
}

juce::Rectangle<int> VirusAPanel::logicalToScreen(juce::Rectangle<float> r) const {
    const float sx = static_cast<float>(getWidth()) / static_cast<float>(kCanvasW);
    const float sy = static_cast<float>(getHeight()) / static_cast<float>(kPanelH);
    const auto local = juce::Rectangle<int>(
        juce::roundToInt(r.getX() * sx), juce::roundToInt(r.getY() * sy),
        std::max(4, juce::roundToInt(r.getWidth() * sx)), std::max(4, juce::roundToInt(r.getHeight() * sy)));
    return localAreaToGlobal(local);
}

juce::Point<float> VirusAPanel::knobLogicalCenter(size_t idx) const noexcept {
    if (idx >= knobs_.size())
        return {};
    return { knobs_[idx].cx, knobs_[idx].cy };
}

int VirusAPanel::hitTestKnobLogical(juce::Point<float> pt) const noexcept {
    for (size_t i = 0; i < knobs_.size(); ++i) {
        const float r = knobs_[i].diameter * 0.54f;
        const float dx = pt.x - knobs_[i].cx;
        const float dy = pt.y - knobs_[i].cy;
        if (dx * dx + dy * dy <= r * r)
            return static_cast<int>(i);
    }
    return -1;
}

int VirusAPanel::hitTestSwitchLogical(juce::Point<float> pt) const noexcept {
    for (size_t i = 0; i < switches_.size(); ++i) {
        const auto& sw = switches_[i];
        const auto r = juce::Rectangle<float>(sw.w, sw.h).withCentre({ sw.cx, sw.cy });
        if (r.contains(pt))
            return static_cast<int>(i);
    }
    return -1;
}

void VirusAPanel::resolveKnobTargets(size_t idx, const char*& primaryId, const char*& secondaryId) const noexcept {
    secondaryId = nullptr;
    if (idx >= knobs_.size()) {
        primaryId = "";
        return;
    }
    primaryId = params::kPanelKnobs[idx].id;
    const auto& s = hasOverride_ ? overrideSnap_ : snap_;

    // OSC 1/2 WAVE SEL / PW: OS 2.80 selects Spectral Wave when SHAPE < 64, Pulse Width when SHAPE >= 64.
    if (idx == 6) {
        const float shapePlain = proc_.midiCc().valueFor("osc1_shape");
        if (juce::roundToInt(shapePlain) < 64)
            primaryId = "osc1_wave_sel";
        return;
    }
    if (idx == 10) {
        const float shapePlain = proc_.midiCc().valueFor("osc2_shape");
        if (juce::roundToInt(shapePlain) < 64)
            primaryId = "osc2_wave_sel";
        return;
    }

    // RESONANCE / ENV AMOUNT / KEYFOLLOW follow the active FILT 1 / FILT 2 SELECT LEDs.
    if (idx == 17 || idx == 18 || idx == 19) {
        const char* f2Id = (idx == 17) ? "flt_res2" : ((idx == 18) ? "flt_env_amt2" : "flt_keyfollow2");
        const bool f1 = hw::isLedLit(s.ledBits, hw::LedBit::kFilt1Select);
        const bool f2 = hw::isLedLit(s.ledBits, hw::LedBit::kFilt2Select);
        if (f2 && !f1) {
            primaryId = f2Id;
            return;
        }
        if (f1 && f2)
            secondaryId = f2Id;
    }
}

float VirusAPanel::paramNormalizedEffective(const char* paramId, float fallbackNorm) const noexcept {
    if (paramId == nullptr || paramId[0] == '\0')
        return fallbackNorm;
    if (auto* p = proc_.apvts().getParameter(paramId)) {
        const float plain = proc_.midiCc().valueFor(paramId);
        return std::clamp(p->convertTo0to1(plain), 0.0f, 1.0f);
    }
    return fallbackNorm;
}

float VirusAPanel::knobNormalized(size_t idx) const noexcept {
    if (idx >= knobs_.size())
        return 0.0f;
    const char* primaryId = nullptr;
    const char* secondaryId = nullptr;
    resolveKnobTargets(idx, primaryId, secondaryId);
    const float fallback = static_cast<float>(params::kPanelKnobs[idx].defaultVal) / 127.0f;
    return paramNormalizedEffective(primaryId, fallback);
}

void VirusAPanel::setKnobNormalized(size_t idx, float norm01, const char* primaryId, const char* secondaryId) {
    if (idx >= knobs_.size())
        return;
    const float clamped = std::clamp(norm01, 0.0f, 1.0f);
    if (primaryId != nullptr && primaryId[0] != '\0')
        proc_.uiSetParamNormalized(primaryId, clamped);
    if (secondaryId != nullptr && secondaryId[0] != '\0')
        proc_.uiSetParamNormalized(secondaryId, clamped);
    lastKnobVisual_[idx] = knobNormalized(idx);
    const auto& kl = knobs_[idx];
    const float span = kl.diameter + 16.0f;
    repaintLogicalRect(juce::Rectangle<float>(span, span).withCentre({ kl.cx, kl.cy }));
}

void VirusAPanel::endActiveKnobDrag() {
    if (dragKind_ != DragKind::Knob && dragKind_ != DragKind::UnisonKnob)
        return;
    if (activePrimaryId_ != nullptr)
        proc_.uiEndParamGesture(activePrimaryId_);
    if (activeSecondaryId_ != nullptr)
        proc_.uiEndParamGesture(activeSecondaryId_);
    activePrimaryId_ = nullptr;
    activeSecondaryId_ = nullptr;
    dragKind_ = DragKind::None;
    activeIndex_ = -1;
}

int VirusAPanel::velocityForKeyY(float logicalY) const noexcept {
    const float t = std::clamp((logicalY - keybedRect_.getY()) / std::max(1.0f, keybedRect_.getHeight()), 0.0f, 1.0f);
    return std::clamp(static_cast<int>(std::lround(44.0f + t * 83.0f)), 44, 127);
}

void VirusAPanel::mouseMove(const juce::MouseEvent& e) {
    const auto pt = toLogical(e.position);
    const int nk = hitTestKnobLogical(pt);
    const int nuk = (nk < 0) ? hitTestUnisonKnobLogical(pt) : -1;
    const int ns = (nk < 0 && nuk < 0) ? hitTestSwitchLogical(pt) : -1;
    const bool np = pitchWheelRect_.expanded(6.0f).contains(pt);
    const bool nm = modWheelRect_.expanded(6.0f).contains(pt);
    const bool nd = demoHitRect_.contains(pt);
    const bool nuo = unisonOnBtnRect_.contains(pt);
    const bool num = unisonModelBtnRect_.contains(pt);
    const bool nlcd = (nk < 0 && nuk < 0 && ns < 0) && lcdBezelRect_.contains(pt);
    const int nn = VirusALook::hitTestKeybed(keybedRect_, pt);
    if (nk != hoverKnob_ || nuk != hoverUnisonKnob_ || ns != hoverSwitch_ || np != hoverPitch_ ||
        nm != hoverMod_ || nd != hoverDemo_ || nuo != hoverUnisonOn_ || num != hoverUnisonModel_ ||
        nlcd != hoverLcd_ || nn != hoverNote_) {
        hoverKnob_ = nk;
        hoverUnisonKnob_ = nuk;
        hoverSwitch_ = ns;
        hoverPitch_ = np;
        hoverMod_ = nm;
        hoverDemo_ = nd;
        hoverUnisonOn_ = nuo;
        hoverUnisonModel_ = num;
        hoverLcd_ = nlcd;
        hoverNote_ = nn;
        repaint();
    }
}

void VirusAPanel::mouseExit(const juce::MouseEvent&) {
    if (hoverKnob_ >= 0 || hoverUnisonKnob_ >= 0 || hoverSwitch_ >= 0 || hoverPitch_ || hoverMod_ ||
        hoverDemo_ || hoverUnisonOn_ || hoverUnisonModel_ || hoverLcd_ || hoverNote_ >= 0) {
        hoverKnob_ = -1;
        hoverUnisonKnob_ = -1;
        hoverSwitch_ = -1;
        hoverPitch_ = false;
        hoverMod_ = false;
        hoverDemo_ = false;
        hoverUnisonOn_ = false;
        hoverUnisonModel_ = false;
        hoverLcd_ = false;
        hoverNote_ = -1;
        repaint();
    }
}

void VirusAPanel::mouseDown(const juce::MouseEvent& e) {
    grabKeyboardFocus();
    const auto pt = toLogical(e.position);
    menuSuppressedDrag_ = false;

    const int kIdx = hitTestKnobLogical(pt);
    if (kIdx >= 0) {
        const char* primaryId = nullptr;
        const char* secondaryId = nullptr;
        resolveKnobTargets(static_cast<size_t>(kIdx), primaryId, secondaryId);
        if (isParamMenuTrigger(e)) {
            menuSuppressedDrag_ = true;
            const auto& kl = knobs_[static_cast<size_t>(kIdx)];
            lastPopupParamId_ = primaryId;
            if (!suppressNativePopup_) {
                const auto area = juce::Rectangle<float>(kl.diameter, kl.diameter).withCentre({ kl.cx, kl.cy });
                showParamContextMenu(proc_, look_, *this, logicalToScreen(area), primaryId,
                                     secondaryId != nullptr ? juce::String(secondaryId) : juce::String{});
            }
            return;
        }
        endActiveKnobDrag();
        dragKind_ = DragKind::Knob;
        activeIndex_ = kIdx;
        activePrimaryId_ = primaryId;
        activeSecondaryId_ = secondaryId;
        dragStartY_ = e.position.y;
        dragStartVal_ = knobNormalized(static_cast<size_t>(kIdx));
        proc_.uiBeginParamGesture(activePrimaryId_);
        if (activeSecondaryId_ != nullptr)
            proc_.uiBeginParamGesture(activeSecondaryId_);
        repaint();
        return;
    }

    const int uIdx = hitTestUnisonKnobLogical(pt);
    if (uIdx >= 0) {
        const char* paramId = unisonKnobParamId(uIdx);
        if (isParamMenuTrigger(e)) {
            menuSuppressedDrag_ = true;
            lastPopupParamId_ = paramId;
            if (!suppressNativePopup_) {
                const auto c = unisonKnobCenters_[static_cast<size_t>(uIdx)];
                const auto area = juce::Rectangle<float>(kUnisonKnobD, kUnisonKnobD).withCentre(c);
                showParamContextMenu(proc_, look_, *this, logicalToScreen(area), paramId);
            }
            return;
        }
        endActiveKnobDrag();
        dragKind_ = DragKind::UnisonKnob;
        activeIndex_ = uIdx;
        activePrimaryId_ = paramId;
        activeSecondaryId_ = nullptr;
        dragStartY_ = e.position.y;
        dragStartVal_ = paramNormalizedEffective(paramId, 0.5f);
        proc_.uiBeginParamGesture(activePrimaryId_);
        repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
        return;
    }

    if (unisonModelBtnRect_.contains(pt)) {
        if (e.mods.isPopupMenu() || e.mods.isAltDown()) {
            menuSuppressedDrag_ = true;
            if (!suppressNativePopup_)
                openUnisonModelMenu();
            return;
        }
        if (auto* p = dynamic_cast<juce::AudioParameterChoice*>(proc_.apvts().getParameter("openam_unison_model"))) {
            const int next = (p->getIndex() + 1) % 3;
            proc_.uiBeginParamGesture("openam_unison_model");
            p->setValueNotifyingHost(p->convertTo0to1(static_cast<float>(next)));
            proc_.uiEndParamGesture("openam_unison_model");
            repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
        }
        return;
    }

    if (unisonOnBtnRect_.contains(pt)) {
        if (isParamMenuTrigger(e)) {
            menuSuppressedDrag_ = true;
            lastPopupParamId_ = "openam_unison_on";
            if (!suppressNativePopup_)
                showParamContextMenu(proc_, look_, *this, logicalToScreen(unisonOnBtnRect_), "openam_unison_on");
            return;
        }
        if (auto* p = proc_.apvts().getParameter("openam_unison_on")) {
            proc_.uiBeginParamGesture("openam_unison_on");
            p->setValueNotifyingHost(p->getValue() > 0.5f ? 0.0f : 1.0f);
            proc_.uiEndParamGesture("openam_unison_on");
            repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
        }
        return;
    }

    if (isParamMenuTrigger(e)) {
        menuSuppressedDrag_ = true;
        return;
    }

    const int sIdx = hitTestSwitchLogical(pt);
    if (sIdx >= 0) {
        dragKind_ = DragKind::Switch;
        activeIndex_ = sIdx;
        localSwitchDown_[static_cast<size_t>(sIdx)] = true;
        proc_.uiSetSwitch(switches_[static_cast<size_t>(sIdx)].hwSwitch, true);
        repaint();
        return;
    }

    if (demoHitRect_.contains(pt)) {
        proc_.uiTriggerDemoSong();
        return;
    }

    if (pitchWheelRect_.expanded(6.0f).contains(pt)) {
        dragKind_ = DragKind::PitchWheel;
        dragStartY_ = e.position.y;
        dragStartVal_ = proc_.pitchBendNow.load(std::memory_order_relaxed);
        repaint();
        return;
    }

    if (modWheelRect_.expanded(6.0f).contains(pt)) {
        dragKind_ = DragKind::ModWheel;
        dragStartY_ = e.position.y;
        dragStartVal_ = proc_.modWheelNow.load(std::memory_order_relaxed);
        repaint();
        return;
    }

    const int note = VirusALook::hitTestKeybed(keybedRect_, pt);
    if (note >= 0) {
        dragKind_ = DragKind::Keybed;
        activeMouseNote_ = note;
        dragStartY_ = e.position.y;
        lastAftertouch_ = 0.0f;
        proc_.uiNoteOn(note, velocityForKeyY(pt.y));
        repaint();
    }
}

void VirusAPanel::mouseDrag(const juce::MouseEvent& e) {
    if (menuSuppressedDrag_ || isParamMenuTrigger(e))
        return;
    const float sens = e.mods.isShiftDown() ? 0.0014f : 0.0055f;
    const float dy = dragStartY_ - e.position.y;

    if (dragKind_ == DragKind::Knob && activeIndex_ >= 0) {
        setKnobNormalized(static_cast<size_t>(activeIndex_), dragStartVal_ + dy * sens,
                          activePrimaryId_, activeSecondaryId_);
        return;
    }
    if (dragKind_ == DragKind::UnisonKnob && activeIndex_ >= 0 && activePrimaryId_ != nullptr) {
        const float next = std::clamp(dragStartVal_ + dy * sens, 0.0f, 1.0f);
        proc_.uiSetParamNormalized(activePrimaryId_, next);
        lastUnisonKnobVisual_[static_cast<size_t>(activeIndex_)] = paramNormalizedEffective(activePrimaryId_, next);
        repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
        return;
    }
    if (dragKind_ == DragKind::PitchWheel) {
        const float v = std::clamp(dragStartVal_ + dy * sens * 2.1f, -1.0f, 1.0f);
        proc_.uiPitchWheelNorm(v);
        repaint();
        return;
    }
    if (dragKind_ == DragKind::ModWheel) {
        const float v = std::clamp(dragStartVal_ + dy * sens * 1.4f, 0.0f, 1.0f);
        proc_.uiModWheelNorm(v);
        repaint();
        return;
    }
    if (dragKind_ == DragKind::Keybed) {
        const auto pt = toLogical(e.position);
        const int note = VirusALook::hitTestKeybed(keybedRect_, pt);
        if (note != activeMouseNote_) {
            if (activeMouseNote_ >= 0)
                proc_.uiNoteOff(activeMouseNote_);
            activeMouseNote_ = note;
            if (note >= 0)
                proc_.uiNoteOn(note, velocityForKeyY(pt.y));
            if (note < 0 && lastAftertouch_ > 0.0f) {
                lastAftertouch_ = 0.0f;
                proc_.uiAftertouch(0.0f);
            }
            repaint();
            return;
        }
        if (activeMouseNote_ >= 0) {
            const float at = std::clamp((e.position.y - dragStartY_) / 68.0f, 0.0f, 1.0f);
            if (std::abs(at - lastAftertouch_) >= 0.02f) {
                lastAftertouch_ = at;
                proc_.uiAftertouch(at);
            }
        }
    }
}

void VirusAPanel::mouseUp(const juce::MouseEvent& e) {
    if (e.mods.isRightButtonDown() && !e.mods.isLeftButtonDown())
        return;
    const bool hadDrag = (dragKind_ != DragKind::None);
    if (dragKind_ == DragKind::Knob || dragKind_ == DragKind::UnisonKnob)
        endActiveKnobDrag();
    if (dragKind_ == DragKind::Switch && activeIndex_ >= 0) {
        localSwitchDown_[static_cast<size_t>(activeIndex_)] = false;
        proc_.uiSetSwitch(switches_[static_cast<size_t>(activeIndex_)].hwSwitch, false);
    }
    if (dragKind_ == DragKind::PitchWheel)
        proc_.uiPitchWheel14(8192);
    if (dragKind_ == DragKind::Keybed) {
        if (activeMouseNote_ >= 0) {
            proc_.uiNoteOff(activeMouseNote_);
            activeMouseNote_ = -1;
        }
        if (lastAftertouch_ > 0.0f) {
            lastAftertouch_ = 0.0f;
            proc_.uiAftertouch(0.0f);
        }
    }
    dragKind_ = DragKind::None;
    activeIndex_ = -1;
    menuSuppressedDrag_ = false;
    if (hadDrag)
        repaint();
}

void VirusAPanel::mouseDoubleClick(const juce::MouseEvent& e) {
    if (isParamMenuTrigger(e))
        return;
    const auto pt = toLogical(e.position);
    const int kIdx = hitTestKnobLogical(pt);
    if (kIdx >= 0) {
        // End any gesture opened by click-2 mouseDown before resetting so gestures never nest or drift.
        endActiveKnobDrag();
        const char* primaryId = nullptr;
        const char* secondaryId = nullptr;
        resolveKnobTargets(static_cast<size_t>(kIdx), primaryId, secondaryId);
        auto* pPrimary = proc_.apvts().getParameter(primaryId);
        const float defNorm = (pPrimary != nullptr)
            ? pPrimary->getDefaultValue()
            : (static_cast<float>(params::kPanelKnobs[static_cast<size_t>(kIdx)].defaultVal) / 127.0f);
        proc_.midiCc().clearOverride(primaryId);
        if (secondaryId != nullptr)
            proc_.midiCc().clearOverride(secondaryId);
        proc_.uiBeginParamGesture(primaryId);
        if (secondaryId != nullptr)
            proc_.uiBeginParamGesture(secondaryId);
        setKnobNormalized(static_cast<size_t>(kIdx), defNorm, primaryId, secondaryId);
        proc_.uiEndParamGesture(primaryId);
        if (secondaryId != nullptr)
            proc_.uiEndParamGesture(secondaryId);
        return;
    }
    const int uIdx = hitTestUnisonKnobLogical(pt);
    if (uIdx >= 0) {
        endActiveKnobDrag();
        const char* paramId = unisonKnobParamId(uIdx);
        if (auto* p = proc_.apvts().getParameter(paramId)) {
            proc_.midiCc().clearOverride(paramId);
            proc_.uiBeginParamGesture(paramId);
            proc_.uiSetParamNormalized(paramId, p->getDefaultValue());
            proc_.uiEndParamGesture(paramId);
            repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
        }
        return;
    }
    if (pitchWheelRect_.expanded(6.0f).contains(pt)) {
        proc_.uiPitchWheel14(8192);
        repaint();
        return;
    }
    if (modWheelRect_.expanded(6.0f).contains(pt)) {
        proc_.uiModWheelCc1(0);
        repaint();
    }
}

void VirusAPanel::mouseWheelMove(const juce::MouseEvent& e, const juce::MouseWheelDetails& wheel) {
    if (!scrollWheelEnabled_ || std::abs(wheel.deltaY) < 1e-5f)
        return;
    if (dragKind_ == DragKind::Knob || dragKind_ == DragKind::UnisonKnob)
        return;
    const auto pt = toLogical(e.position);
    // PITCH wheel intentionally ignores scroll wheel so spring-return never jitters.
    if (pitchWheelRect_.expanded(6.0f).contains(pt))
        return;
    const float dir = (wheel.deltaY > 0.0f) ? 1.0f : -1.0f;
    if (modWheelRect_.expanded(6.0f).contains(pt)) {
        const float step = e.mods.isShiftDown() ? 0.01f : 0.05f;
        const float cur = proc_.modWheelNow.load(std::memory_order_relaxed);
        proc_.uiModWheelNorm(std::clamp(cur + dir * step, 0.0f, 1.0f));
        repaint();
        return;
    }
    const int uIdx = hitTestUnisonKnobLogical(pt);
    if (uIdx >= 0) {
        const char* paramId = unisonKnobParamId(uIdx);
        const float step = e.mods.isShiftDown() ? 0.01f : 0.05f;
        proc_.uiBeginParamGesture(paramId);
        proc_.uiSetParamNormalized(paramId, std::clamp(paramNormalizedEffective(paramId, 0.5f) + dir * step, 0.0f, 1.0f));
        proc_.uiEndParamGesture(paramId);
        repaintLogicalRect(unisonZoneRect_.expanded(6.0f));
        return;
    }
    const int kIdx = hitTestKnobLogical(pt);
    if (kIdx >= 0) {
        const char* primaryId = nullptr;
        const char* secondaryId = nullptr;
        resolveKnobTargets(static_cast<size_t>(kIdx), primaryId, secondaryId);
        const float step = e.mods.isShiftDown() ? (1.0f / 127.0f) : 0.04f;
        proc_.uiBeginParamGesture(primaryId);
        if (secondaryId != nullptr)
            proc_.uiBeginParamGesture(secondaryId);
        setKnobNormalized(static_cast<size_t>(kIdx), knobNormalized(static_cast<size_t>(kIdx)) + dir * step,
                          primaryId, secondaryId);
        proc_.uiEndParamGesture(primaryId);
        if (secondaryId != nullptr)
            proc_.uiEndParamGesture(secondaryId);
    }
}

void VirusAPanel::syncQwertyKeys(const std::function<bool(int)>& isKeyDown, const juce::ModifierKeys& mods) {
    const bool blockNew = !qwertyEnabled_ || isTextEditorFocused() ||
                          mods.isCommandDown() || mods.isCtrlDown() || mods.isAltDown();
    for (size_t i = 0; i < kQwertyMap.size(); ++i) {
        const bool down = isKeyDown ? isKeyDown(kQwertyMap[i].keyCode) : false;
        // Always allow noteOff even when a modifier shortcut is pressed.
        if (!down && qwertyHeld_[i]) {
            qwertyHeld_[i] = false;
            proc_.uiNoteOff(kQwertyMap[i].midiNote);
            continue;
        }
        if (down && !qwertyHeld_[i] && !blockNew) {
            qwertyHeld_[i] = true;
            proc_.uiNoteOn(kQwertyMap[i].midiNote, 108);
        }
    }
}

bool VirusAPanel::hasActiveKeyboardFocus() const {
    if (hasKeyboardFocus(true))
        return true;
    const auto* parent = getParentComponent();
    return parent != nullptr && parent->hasKeyboardFocus(false);
}

void VirusAPanel::pollLiveQwerty() {
    if (!hasActiveKeyboardFocus()) {
        if (std::any_of(qwertyHeld_.begin(), qwertyHeld_.end(), [](bool v) { return v; }))
            releaseAllPerformanceInputs();
        return;
    }
    syncQwertyKeys([](int code) { return juce::KeyPress::isKeyCurrentlyDown(code); },
                   juce::ModifierKeys::getCurrentModifiersRealtime());
}

void VirusAPanel::releaseAllPerformanceInputs() {
    bool changed = false;
    for (size_t i = 0; i < kQwertyMap.size(); ++i) {
        if (qwertyHeld_[i]) {
            qwertyHeld_[i] = false;
            proc_.uiNoteOff(kQwertyMap[i].midiNote);
            changed = true;
        }
    }
    if (activeMouseNote_ >= 0) {
        proc_.uiNoteOff(activeMouseNote_);
        activeMouseNote_ = -1;
        changed = true;
    }
    if (lastAftertouch_ > 0.0f) {
        lastAftertouch_ = 0.0f;
        proc_.uiAftertouch(0.0f);
    }
    if (dragKind_ == DragKind::Knob || dragKind_ == DragKind::UnisonKnob) {
        endActiveKnobDrag();
        changed = true;
    }
    if (dragKind_ == DragKind::Switch && activeIndex_ >= 0) {
        localSwitchDown_[static_cast<size_t>(activeIndex_)] = false;
        proc_.uiSetSwitch(switches_[static_cast<size_t>(activeIndex_)].hwSwitch, false);
        changed = true;
    }
    if (dragKind_ == DragKind::PitchWheel || std::abs(proc_.pitchBendNow.load(std::memory_order_relaxed)) > 1e-4f) {
        proc_.uiPitchWheel14(8192);
        changed = true;
    }
    if (dragKind_ != DragKind::None)
        changed = true;
    dragKind_ = DragKind::None;
    activeIndex_ = -1;
    if (changed)
        repaint();
}

bool VirusAPanel::keyPressed(const juce::KeyPress& key) {
    if (key == juce::KeyPress::escapeKey) {
        if (proc_.midiCc().isLearning()) {
            proc_.midiCc().cancelLearn();
            return true;
        }
        releaseAllPerformanceInputs();
        proc_.uiPanic();
        return true;
    }
    const auto mods = key.getModifiers();
    if (!qwertyEnabled_ || isTextEditorFocused() ||
        mods.isCommandDown() || mods.isCtrlDown() || mods.isAltDown()) {
        return false;
    }
    pollLiveQwerty();
    const int rawCode = key.getKeyCode();
    const int ch = (rawCode >= 'a' && rawCode <= 'z') ? (rawCode - ('a' - 'A')) : rawCode;
    for (const auto& b : kQwertyMap) {
        if (b.keyCode == ch)
            return true;
    }
    return false;
}

bool VirusAPanel::keyStateChanged(bool) {
    pollLiveQwerty();
    return false;
}

void VirusAPanel::focusLost(FocusChangeType) {
    releaseAllPerformanceInputs();
}

juce::String VirusAPanel::getTooltip() {
    if (hoverKnob_ >= 0 && hoverKnob_ < static_cast<int>(params::kPanelKnobs.size())) {
        const char* primaryId = nullptr;
        const char* secondaryId = nullptr;
        resolveKnobTargets(static_cast<size_t>(hoverKnob_), primaryId, secondaryId);
        if (auto* p = proc_.apvts().getParameter(primaryId)) {
            const float effNorm = paramNormalizedEffective(primaryId, p->getValue());
            juce::String title = p->getName(64);
            if (secondaryId != nullptr)
                title += " (F1+F2)";
            juce::String tip = title + ": " + p->getText(effNorm, 32);
            const int cc = proc_.midiCc().assignment(primaryId);
            if (cc >= 0)
                tip += " [CC " + juce::String(cc) + "]";
            return tip;
        }
        return params::kPanelKnobs[static_cast<size_t>(hoverKnob_)].name;
    }
    if (hoverSwitch_ >= 0 && hoverSwitch_ < static_cast<int>(switches_.size())) {
        const auto& sw = switches_[static_cast<size_t>(hoverSwitch_)];
        switch (sw.hwSwitch) {
            case hw::kSwTransposeDown: return "Transpose Down (-1 Octave)";
            case hw::kSwTransposeUp:   return "Transpose Up (+1 Octave)";
            case hw::kSwLfo1Shape:     return "LFO 1 Shape";
            case hw::kSwLfo1KeyFollow: return "LFO 1 Key Follow";
            case hw::kSwLfo1EnvMode:   return "LFO 1 Envelope Mode";
            case hw::kSwLfo1Amount:    return "LFO 1 Amount Target";
            case hw::kSwLfo2Shape:     return "LFO 2 Shape";
            case hw::kSwLfo2KeyTrig:   return "LFO 2 Key Trigger";
            case hw::kSwLfo2EnvMode:   return "LFO 2 Envelope Mode";
            case hw::kSwLfo2Amount:    return "LFO 2 Amount Target";
            case hw::kSwSync:          return "Oscillator 1->2 Hard Sync";
            case hw::kSwFiltEnvMod:    return "Osc 2 Filter Envelope Pitch/FM Mod";
            case hw::kSwStore:         return "Store Patch";
            case hw::kSwCtrl:          return "Ctrl / Global Menu";
            case hw::kSwEdit:          return "Edit / Multi Menu";
            case hw::kSwMulti:         return "Multi Mode";
            case hw::kSwSingle:        return "Single Mode";
            case hw::kSwParamPrev:     return "Parameter Previous (<)";
            case hw::kSwParamNext:     return "Parameter Next (>)";
            case hw::kSwValueDown:     return "Value Decrease (-)";
            case hw::kSwValueUp:       return "Value Increase (+)";
            case hw::kSwSaturation:    return "Filter Saturation";
            case hw::kSwFilt1Mode:     return "Filter 1 Mode (LP / HP / BP / BS)";
            case hw::kSwFilt2Mode:     return "Filter 2 Mode (LP / HP / BP / BS)";
            case hw::kSwFiltRouting:   return "Filter Routing (SER 4 / SER 6 / PAR 4 / SPLIT)";
            case hw::kSwFilt1Select:   return "Filter 1 Select";
            case hw::kSwFilt2Select:   return "Filter 2 Select";
            default: break;
        }
        juce::String label(sw.labelLine1);
        if (sw.labelLine2[0] != '\0')
            label << " " << sw.labelLine2;
        return label;
    }
    if (hoverPitch_)
        return "Pitch Wheel (drag; double-click to center)";
    if (hoverMod_)
        return "Mod Wheel [CC 1] (drag or scroll; double-click to reset)";
    if (hoverDemo_)
        return "Play built-in OS 2.80 Demo Song";
    if (hoverLcd_) {
        const auto& s = hasOverride_ ? overrideSnap_ : snap_;
        return "2x16 Backlit LCD Display: "
               + juce::String::fromUTF8(s.lcdLine0, 16).trim()
               + " | " + juce::String::fromUTF8(s.lcdLine1, 16).trim();
    }
    if (hoverUnisonOn_) {
        const bool uniOn = proc_.midiCc().valueFor("openam_unison_on") > 0.5f;
        juce::String tip = juce::String("Analog Unison Ensemble: ") + (uniOn ? "On" : "Off");
        const int cc = proc_.midiCc().assignment("openam_unison_on");
        if (cc >= 0)
            tip += " [CC " + juce::String(cc) + "]";
        return tip + " (right-click for Lock / CC / Value menu)";
    }
    if (hoverUnisonModel_) {
        static constexpr const char* kModels[3] = {
            "Classic Digital Stack",
            "Analog Ensemble (60% Calibrated)",
            "Analog Ensemble (100% Full Drift)"
        };
        const int mIdx = std::clamp(juce::roundToInt(proc_.midiCc().valueFor("openam_unison_model")), 0, 2);
        juce::String tip = juce::String("Unison Model: ") + kModels[mIdx]
            + " (models: Classic Digital Stack / Analog 60% / Analog Full; "
              "right-click for Body Anchor, Vintage Drift & Lock / CC / Value menu)";
        const int cc = proc_.midiCc().assignment("openam_unison_model");
        if (cc >= 0)
            tip += " [CC " + juce::String(cc) + "]";
        return tip;
    }
    if (hoverUnisonKnob_ >= 0 && hoverUnisonKnob_ < 3) {
        const char* id = unisonKnobParamId(hoverUnisonKnob_);
        if (auto* p = proc_.apvts().getParameter(id)) {
            const float eff = paramNormalizedEffective(id, p->getValue());
            juce::String tip = p->getName(64) + ": " + p->getText(eff, 32);
            const int cc = proc_.midiCc().assignment(id);
            if (cc >= 0)
                tip += " [CC " + juce::String(cc) + "]";
            return tip;
        }
    }
    return {};
}

juce::StringArray VirusAPanel::verifyUiInvariants() const {
    juce::StringArray errs;
    const juce::Rectangle<float> canvas(0.0f, 0.0f, static_cast<float>(kCanvasW), static_cast<float>(kPanelH));
    for (size_t i = 0; i < knobs_.size(); ++i) {
        const auto& k = knobs_[i];
        const auto r = juce::Rectangle<float>(k.diameter, k.diameter).withCentre({ k.cx, k.cy });
        if (!canvas.contains(r))
            errs.add("Knob out of bounds: " + juce::String(static_cast<int>(i)));
        if (r.intersects(lcdBezelRect_))
            errs.add("Knob overlaps LCD: " + juce::String(static_cast<int>(i)));
        for (size_t j = i + 1; j < knobs_.size(); ++j) {
            const float dx = k.cx - knobs_[j].cx;
            const float dy = k.cy - knobs_[j].cy;
            const float minD = (k.diameter + knobs_[j].diameter) * 0.5f;
            if (dx * dx + dy * dy < minD * minD)
                errs.add("Knobs overlap: " + juce::String(static_cast<int>(i)) + "," + juce::String(static_cast<int>(j)));
        }
    }
    int capLeds = 0;
    for (size_t i = 0; i < switches_.size(); ++i) {
        const auto& s = switches_[i];
        if (s.ledBit >= 0) ++capLeds;
        const auto r = juce::Rectangle<float>(s.w, s.h).withCentre({ s.cx, s.cy });
        if (!canvas.contains(r))
            errs.add("Switch out of bounds: " + juce::String(static_cast<int>(i)));
        if (r.intersects(lcdBezelRect_))
            errs.add("Switch overlaps LCD: " + juce::String(static_cast<int>(i)));
        for (size_t j = i + 1; j < switches_.size(); ++j) {
            const auto r2 = juce::Rectangle<float>(switches_[j].w, switches_[j].h).withCentre({ switches_[j].cx, switches_[j].cy });
            if (r.intersects(r2))
                errs.add("Switches overlap: " + juce::String(static_cast<int>(i)) + "," + juce::String(static_cast<int>(j)));
        }
        for (size_t k = 0; k < knobs_.size(); ++k) {
            const auto kr = juce::Rectangle<float>(knobs_[k].diameter, knobs_[k].diameter).withCentre({ knobs_[k].cx, knobs_[k].cy });
            if (r.intersects(kr))
                errs.add("Switch overlaps knob: s=" + juce::String(static_cast<int>(i)) + " k=" + juce::String(static_cast<int>(k)));
        }
    }
    const int totalLeds = capLeds + static_cast<int>(leds_.size());
    if (totalLeds != 52)
        errs.add("Expected 52 yellow LEDs, found " + juce::String(totalLeds));
    for (size_t i = 0; i < leds_.size(); ++i) {
        const auto& l = leds_[i];
        const auto r = juce::Rectangle<float>(l.r * 2.0f, l.r * 2.0f).withCentre({ l.cx, l.cy });
        if (!canvas.contains(r))
            errs.add("LED out of bounds: " + juce::String(static_cast<int>(i)));
    }
    if (!canvas.contains(lcdBezelRect_)) errs.add("LCD out of bounds");
    if (!canvas.contains(pitchWheelRect_)) errs.add("Pitch wheel out of bounds");
    if (!canvas.contains(modWheelRect_)) errs.add("Mod wheel out of bounds");
    if (!canvas.contains(keybedRect_)) errs.add("Keybed out of bounds");
    if (!canvas.contains(unisonZoneRect_)) errs.add("Unison zone out of bounds");

    std::array<juce::Rectangle<float>, 5> uniControls = {{
        unisonOnBtnRect_,
        unisonModelBtnRect_,
        juce::Rectangle<float>(kUnisonKnobD, kUnisonKnobD).withCentre(unisonKnobCenters_[0]),
        juce::Rectangle<float>(kUnisonKnobD, kUnisonKnobD).withCentre(unisonKnobCenters_[1]),
        juce::Rectangle<float>(kUnisonKnobD, kUnisonKnobD).withCentre(unisonKnobCenters_[2]),
    }};
    for (size_t i = 0; i < uniControls.size(); ++i) {
        if (!unisonZoneRect_.contains(uniControls[i]))
            errs.add("Unison control outside unison zone: " + juce::String(static_cast<int>(i)));
        for (size_t j = i + 1; j < uniControls.size(); ++j) {
            if (uniControls[i].intersects(uniControls[j]))
                errs.add("Unison controls overlap: " + juce::String(static_cast<int>(i)) + "," + juce::String(static_cast<int>(j)));
        }
        for (const auto& k : knobs_) {
            if (uniControls[i].intersects(juce::Rectangle<float>(k.diameter, k.diameter).withCentre({ k.cx, k.cy })))
                errs.add("Unison control overlaps panel knob");
        }
        for (const auto& s : switches_) {
            if (uniControls[i].intersects(juce::Rectangle<float>(s.w, s.h).withCentre({ s.cx, s.cy })))
                errs.add("Unison control overlaps panel switch");
        }
        if (uniControls[i].intersects(woodRailRect_) || uniControls[i].intersects(keybedRect_))
            errs.add("Unison control overlaps rail/keybed");
    }
    return errs;
}

} // namespace virusa::ui
