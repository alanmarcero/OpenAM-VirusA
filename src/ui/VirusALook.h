/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "VirusAParams.h"

#include <juce_gui_basics/juce_gui_basics.h>
#include <cstdint>

namespace virusa::ui {

// Unified 11 o'clock studio light direction (45 deg elevation).
inline constexpr float kLightX = -0.354f;
inline constexpr float kLightY = -0.612f;
inline constexpr float kLightZ =  0.707f;

// Canonical 1840x824 panoramic Virus A Keyboard geometry constants.
inline constexpr int kCanvasW     = 1840;
inline constexpr int kTopBarH     = 34;
inline constexpr int kUnisonDeckH = 44;
inline constexpr int kPanelH      = 726 + kUnisonDeckH; // Total hero height = 34 + 770 + 20 = 824
inline constexpr int kFooterH     = 20;
inline constexpr int kHeroH       = kTopBarH + kPanelH + kFooterH;
inline constexpr int kDrawerH   = 258;
inline constexpr int kKeyLow    = 36;  // C2
inline constexpr int kKeyHigh   = 84;  // C6 (49 keys, 29 white)
inline constexpr int kWhiteKeys = 29;

// Fatar-style asymmetrical black-key center shifts per pitch class (in white-key widths).
inline constexpr float kBlackKeyShift[12] = {
    0.0f, -0.09f, 0.0f, 0.09f, 0.0f, 0.0f, -0.10f, 0.0f, 0.0f, 0.0f, 0.10f, 0.0f
};

namespace col {
    inline const juce::Colour topBarBg     { 0xff111216 };
    inline const juce::Colour topBarLine   { 0xff292c34 };
    inline const juce::Colour chassisLit   { 0xff282b32 };
    inline const juce::Colour chassisMid   { 0xff1d1f24 };
    inline const juce::Colour chassisShade { 0xff131418 };
    inline const juce::Colour chassisDeep  { 0xff0a0b0e };

    inline const juce::Colour crimsonTop   { 0xffb3211b };
    inline const juce::Colour crimsonMid   { 0xff981512 };
    inline const juce::Colour crimsonBot   { 0xff780d0b };
    inline const juce::Colour crimsonRim   { 0xffcf3930 };
    inline const juce::Colour crimsonEdge  { 0xff3b0605 };

    inline const juce::Colour woodHi       { 0xff8a4329 };
    inline const juce::Colour woodMid      { 0xff5c2a19 };
    inline const juce::Colour woodDark     { 0xff2d120a };
    inline const juce::Colour woodDeep     { 0xff170804 };

    inline const juce::Colour inkWhite     { 0xfff0f2f5 };
    inline const juce::Colour inkSilver    { 0xffc8cdd6 };
    inline const juce::Colour inkMuted     { 0xff8e95a3 };

    inline const juce::Colour lcdBezel     { 0xff0c0d10 };
    inline const juce::Colour lcdSurround  { 0xff625f58 };
    inline const juce::Colour lcdCenter    { 0xffbcfb46 };
    inline const juce::Colour lcdMid       { 0xff8ee012 };
    inline const juce::Colour lcdEdge      { 0xff5ca407 };
    inline const juce::Colour lcdPixelOn   { 0xff092a06 };

    inline const juce::Colour ledOff       { 0xff4a4111 };
    inline const juce::Colour ledCore      { 0xfffffee8 };
    inline const juce::Colour ledAura      { 0xffffe800 };
    inline const juce::Colour ledSpill     { 0xffffa600 };

    inline const juce::Colour feltCrimson  { 0xff7a0b0e };
    inline const juce::Colour feltDark     { 0xff360405 };
} // namespace col

enum class WaveIcon : uint8_t {
    Tri,
    Saw,
    Square,
    Pulse,
    Snh,
    Sng,
};

bool isBlackKey(int midiNote) noexcept;
int whiteKeyIndexBefore(int midiNote) noexcept;

class VirusALook final : public juce::LookAndFeel_V4 {
public:
    VirusALook();

    juce::Font fontCond(float sizePx, float tracking = 0.02f) const;
    juce::Font fontSemi(float sizePx, float tracking = 0.02f) const;
    juce::Font fontMono(float sizePx) const;
    juce::Font fontTech(float sizePx, float tracking = 0.04f) const;

    juce::Font getPopupMenuFont() override { return fontSemi(12.5f); }
    juce::Font getTextButtonFont(juce::TextButton& b, int buttonHeight) override;
    void drawButtonBackground(juce::Graphics& g, juce::Button& b, const juce::Colour& backgroundColour,
                              bool shouldDrawButtonAsHighlighted, bool shouldDrawButtonAsDown) override;
    void drawPopupMenuBackground(juce::Graphics& g, int width, int height) override;
    void drawPopupMenuItem(juce::Graphics& g, const juce::Rectangle<int>& area,
                           bool isSeparator, bool isActive, bool isHighlighted,
                           bool isTicked, bool hasSubMenu,
                           const juce::String& text, const juce::String& shortcutKeyText,
                           const juce::Drawable* icon, const juce::Colour* textColour) override;

    // Hardware material & surface renderers
    static void drawPowderCoatSteel(juce::Graphics& g, juce::Rectangle<float> bounds, int64_t seed);
    static void drawWoodSurface(juce::Graphics& g, juce::Rectangle<float> bounds,
                                bool horizontalGrain, int64_t seed, float cornerRadius);
    static void drawCrimsonZone(juce::Graphics& g, juce::Rectangle<float> bounds, float rx = 8.0f);
    static void drawScrew(juce::Graphics& g, float cx, float cy, float radius);
    static void drawMiniWaveIcon(juce::Graphics& g, juce::Rectangle<float> r,
                                 WaveIcon kind, juce::Colour ink);
    void drawVirusWordmark(juce::Graphics& g, juce::Rectangle<float> bounds, bool trademarkFree) const;
    void drawOpenAmWordmark(juce::Graphics& g, float x, float y) const;

    // Control renderers
    void drawKnobScale(juce::Graphics& g, float cx, float cy, float diameter,
                       params::ScaleStyle scale, bool onCrimson, bool omitTopLabel = false) const;
    static void drawVirusKnobBody(juce::Graphics& g, float cx, float cy, float diameter,
                                  float norm01, bool hovered, bool dragging);
    static void drawSwitchWell(juce::Graphics& g, juce::Rectangle<float> bounds);
    static void drawYellowLed(juce::Graphics& g, float cx, float cy, float radius, float brightness01,
                              bool reducedBloom = false);
    static void drawVirusSwitch(juce::Graphics& g, juce::Rectangle<float> bounds,
                                bool lightGrey, bool pressed, bool hasLed, bool ledOn, bool hovered,
                                bool reducedBloom = false);
    static void drawVirusLcd(juce::Graphics& g, juce::Rectangle<float> bezel,
                             const uint8_t raw0[16], const uint8_t raw1[16],
                             const uint8_t cgram[64], bool displayOn);
    static void drawFatarWheel(juce::Graphics& g, juce::Rectangle<float> slot,
                               float norm01, bool isPitch, bool hovered, bool dragging);
    static void drawKeybed(juce::Graphics& g, juce::Rectangle<float> bounds,
                           uint64_t heldLo, uint64_t heldHi, int hoveredNote);

    // Compute exact hit rectangle for a key inside keybed bounds.
    static juce::Rectangle<float> keyRect(juce::Rectangle<float> keybed, int midiNote);
    static int hitTestKeybed(juce::Rectangle<float> keybed, juce::Point<float> pt);

private:
    juce::Typeface::Ptr tfCond_;
    juce::Typeface::Ptr tfSemi_;
    juce::Typeface::Ptr tfMono_;
    juce::Typeface::Ptr tfTech_;
};

} // namespace virusa::ui
