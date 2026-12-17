/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "ui/VirusALook.h"
#include "ui/VirusALcdFont.h"
#include "VirusAFonts.h"

#include <algorithm>
#include <cmath>

namespace virusa::ui {

namespace {

constexpr float kPi = 3.14159265358979323846f;
constexpr float kKnobStartRad = -2.35619449f; // -135 deg from 12 o'clock
constexpr float kKnobSweepRad =  4.71238898f; //  270 deg total travel
constexpr float kFeltH = 7.0f;

float normAngleRad(float norm01) noexcept {
    return kKnobStartRad + std::clamp(norm01, 0.0f, 1.0f) * kKnobSweepRad;
}

bool isNoteHeld(uint64_t lo, uint64_t hi, int note) noexcept {
    if (note < 0 || note >= 128)
        return false;
    if (note < 64)
        return ((lo >> note) & 1ULL) != 0;
    return ((hi >> (note - 64)) & 1ULL) != 0;
}

void drawPillBadge(juce::Graphics& g, juce::Rectangle<float> r, const juce::String& text,
                   const juce::Font& font, juce::Colour bg, juce::Colour fg) {
    g.setColour(bg);
    g.fillRoundedRectangle(r, 2.0f);
    g.setColour(fg);
    g.setFont(font);
    g.drawText(text, r.toNearestInt(), juce::Justification::centred, false);
}

} // namespace

bool isBlackKey(int midiNote) noexcept {
    const int pc = ((midiNote % 12) + 12) % 12;
    return pc == 1 || pc == 3 || pc == 6 || pc == 8 || pc == 10;
}

int whiteKeyIndexBefore(int midiNote) noexcept {
    int wi = -1;
    for (int n = kKeyLow; n <= midiNote; ++n) {
        if (!isBlackKey(n))
            ++wi;
    }
    return wi;
}

VirusALook::VirusALook() {
    tfCond_ = juce::Typeface::createSystemTypefaceFor(
        virusafonts::ArchivoCondensedBold_ttf, virusafonts::ArchivoCondensedBold_ttfSize);
    tfSemi_ = juce::Typeface::createSystemTypefaceFor(
        virusafonts::ArchivoSemiCondensedBold_ttf, virusafonts::ArchivoSemiCondensedBold_ttfSize);
    tfMono_ = juce::Typeface::createSystemTypefaceFor(
        virusafonts::JetBrainsMonoMedium_ttf, virusafonts::JetBrainsMonoMedium_ttfSize);
    tfTech_ = juce::Typeface::createSystemTypefaceFor(
        virusafonts::MichromaRegular_ttf, virusafonts::MichromaRegular_ttfSize);

    setColour(juce::PopupMenu::backgroundColourId, juce::Colour(0xff17191f));
    setColour(juce::PopupMenu::textColourId, col::inkWhite);
    setColour(juce::PopupMenu::highlightedBackgroundColourId, col::crimsonMid);
    setColour(juce::PopupMenu::highlightedTextColourId, col::inkWhite);
    setColour(juce::TextButton::buttonColourId, juce::Colour(0xff1d2027));
    setColour(juce::TextButton::textColourOffId, col::inkWhite);
    setColour(juce::ComboBox::backgroundColourId, juce::Colour(0xff181a20));
    setColour(juce::ComboBox::outlineColourId, juce::Colour(0xff343843));
    setColour(juce::ComboBox::textColourId, col::inkWhite);
    setColour(juce::TooltipWindow::backgroundColourId, juce::Colour(0xff15171c));
    setColour(juce::TooltipWindow::textColourId, col::inkWhite);
    setColour(juce::TooltipWindow::outlineColourId, juce::Colour(0xff3b3f4c));
}

juce::Font VirusALook::fontCond(float sizePx, float tracking) const {
    return juce::Font(juce::FontOptions(tfCond_).withHeight(sizePx).withKerningFactor(tracking));
}

juce::Font VirusALook::fontSemi(float sizePx, float tracking) const {
    return juce::Font(juce::FontOptions(tfSemi_).withHeight(sizePx).withKerningFactor(tracking));
}

juce::Font VirusALook::fontMono(float sizePx) const {
    return juce::Font(juce::FontOptions(tfMono_).withHeight(sizePx));
}

juce::Font VirusALook::fontTech(float sizePx, float tracking) const {
    return juce::Font(juce::FontOptions(tfTech_).withHeight(sizePx).withKerningFactor(tracking));
}

juce::Font VirusALook::getTextButtonFont(juce::TextButton& b, int buttonHeight) {
    const float h = std::clamp(static_cast<float>(buttonHeight) * 0.56f, 9.5f, 12.2f);
    if (b.getButtonText().startsWithChar('['))
        return fontMono(h);
    return fontSemi(h, 0.05f);
}

void VirusALook::drawButtonBackground(juce::Graphics& g, juce::Button& b, const juce::Colour& bg,
                                      bool highlighted, bool down) {
    const auto r = b.getLocalBounds().toFloat().reduced(0.5f);
    juce::Colour fill = down ? bg.darker(0.18f) : (highlighted ? bg.brighter(0.14f) : bg);
    if (!b.isEnabled())
        fill = fill.withMultipliedAlpha(0.55f);
    g.setColour(fill);
    g.fillRoundedRectangle(r, 3.5f);
    const auto outline = b.findColour(juce::ComboBox::outlineColourId);
    g.setColour(highlighted ? outline.brighter(0.28f) : outline);
    g.drawRoundedRectangle(r, 3.5f, 0.9f);
}

void VirusALook::drawPopupMenuBackground(juce::Graphics& g, int width, int height) {
    const auto r = juce::Rectangle<float>(0.0f, 0.0f, static_cast<float>(width), static_cast<float>(height));
    g.setColour(juce::Colour(0xff15171c));
    g.fillRoundedRectangle(r, 4.0f);
    g.setColour(juce::Colour(0xff3b3f4c));
    g.drawRoundedRectangle(r.reduced(0.5f), 4.0f, 1.0f);
}

void VirusALook::drawPopupMenuItem(juce::Graphics& g, const juce::Rectangle<int>& area,
                                   bool isSeparator, bool isActive, bool isHighlighted,
                                   bool isTicked, bool hasSubMenu,
                                   const juce::String& text, const juce::String& shortcutKeyText,
                                   const juce::Drawable*, const juce::Colour* textColour) {
    if (isSeparator) {
        g.setColour(juce::Colour(0xff2e323c));
        g.fillRect(area.reduced(8, 0).withHeight(1).withCentre(area.getCentre()));
        return;
    }
    auto r = area.reduced(3, 1);
    if (isHighlighted && isActive) {
        g.setColour(col::crimsonMid);
        g.fillRoundedRectangle(r.toFloat(), 3.0f);
    }
    const auto fg = (textColour != nullptr) ? *textColour
                  : (isActive ? col::inkWhite : col::inkMuted);
    g.setColour(fg);
    g.setFont(fontSemi(12.5f));
    if (isTicked) {
        const float cx = static_cast<float>(r.getX() + 10);
        const float cy = static_cast<float>(r.getCentreY());
        juce::Path chk;
        chk.startNewSubPath(cx - 3.2f, cy);
        chk.lineTo(cx - 0.8f, cy + 2.6f);
        chk.lineTo(cx + 3.6f, cy - 2.6f);
        g.setColour(col::ledAura);
        g.strokePath(chk, juce::PathStrokeType(1.7f, juce::PathStrokeType::curved, juce::PathStrokeType::rounded));
        g.setColour(fg);
    }
    auto textArea = r.withTrimmedLeft(20).withTrimmedRight(hasSubMenu ? 18 : 8);
    g.drawFittedText(text, textArea, juce::Justification::centredLeft, 1);
    if (shortcutKeyText.isNotEmpty()) {
        g.setColour(col::inkMuted);
        g.setFont(fontMono(10.5f));
        g.drawText(shortcutKeyText, textArea, juce::Justification::centredRight, false);
    }
    if (hasSubMenu) {
        const float ax = static_cast<float>(r.getRight() - 10);
        const float ay = static_cast<float>(r.getCentreY());
        juce::Path tri;
        tri.addTriangle(ax - 2.5f, ay - 3.5f, ax - 2.5f, ay + 3.5f, ax + 2.5f, ay);
        g.setColour(col::inkSilver);
        g.fillPath(tri);
    }
}

void VirusALook::drawPowderCoatSteel(juce::Graphics& g, juce::Rectangle<float> bounds, int64_t seed) {
    if (bounds.isEmpty())
        return;
    juce::Graphics::ScopedSaveState ss(g);
    g.reduceClipRegion(bounds.toNearestInt());

    // Broad 11 o'clock studio softbox gradient across folded powder-coated charcoal steel.
    juce::ColourGradient base(col::chassisLit, bounds.getX() + bounds.getWidth() * 0.14f, bounds.getY(),
                              col::chassisShade, bounds.getRight(), bounds.getBottom(), false);
    base.addColour(0.38, col::chassisMid);
    base.addColour(0.82, juce::Colour(0xff17191e));
    g.setGradientFill(base);
    g.fillRect(bounds);

    // Subtle folded-sheetmetal top bezel highlight & dark rear crease.
    juce::ColourGradient topBevel(juce::Colours::white.withAlpha(0.11f), 0.0f, bounds.getY(),
                                  juce::Colours::transparentWhite, 0.0f, bounds.getY() + 14.0f, false);
    g.setGradientFill(topBevel);
    g.fillRect(bounds.getX(), bounds.getY(), bounds.getWidth(), 14.0f);

    g.setColour(juce::Colours::white.withAlpha(0.14f));
    g.fillRect(bounds.getX(), bounds.getY(), bounds.getWidth(), 1.2f);

    // Fixed-seed fine powder-coat micro-grain texture.
    juce::Random rng(seed);
    const int dots = std::min(18000, static_cast<int>(bounds.getWidth() * bounds.getHeight() * 0.018f));
    for (int i = 0; i < dots; ++i) {
        const float px = bounds.getX() + rng.nextFloat() * bounds.getWidth();
        const float py = bounds.getY() + rng.nextFloat() * bounds.getHeight();
        const bool bright = rng.nextBool();
        const float a = bright ? (0.012f + rng.nextFloat() * 0.022f)
                               : (0.020f + rng.nextFloat() * 0.032f);
        g.setColour(bright ? juce::Colours::white.withAlpha(a) : juce::Colours::black.withAlpha(a));
        g.fillRect(px, py, 1.3f, 1.3f);
    }

    // Subtle recessed AO along the horizontal seam just above the mahogany rail.
    juce::ColourGradient botAo(juce::Colours::transparentBlack, 0.0f, bounds.getBottom() - 12.0f,
                               juce::Colours::black.withAlpha(0.45f), 0.0f, bounds.getBottom(), false);
    g.setGradientFill(botAo);
    g.fillRect(bounds.getX(), bounds.getBottom() - 12.0f, bounds.getWidth(), 12.0f);
}

void VirusALook::drawWoodSurface(juce::Graphics& g, juce::Rectangle<float> bounds,
                                 bool horizontalGrain, int64_t seed, float cornerRadius) {
    if (bounds.isEmpty())
        return;
    juce::Graphics::ScopedSaveState ss(g);
    juce::Path clip;
    clip.addRoundedRectangle(bounds, cornerRadius);
    g.reduceClipRegion(clip);

    if (horizontalGrain) {
        // Contoured rounded cylindrical mahogany keybed rail (Virus kb signature).
        juce::ColourGradient cyl(col::woodDark, bounds.getX(), bounds.getY(),
                                 col::woodDeep, bounds.getX(), bounds.getBottom(), false);
        cyl.addColour(0.18, col::woodHi);
        cyl.addColour(0.36, juce::Colour(0xff9c4d30));
        cyl.addColour(0.58, col::woodMid);
        cyl.addColour(0.84, col::woodDark);
        g.setGradientFill(cyl);
        g.fillRect(bounds);
    }
    if (!horizontalGrain) {
        // Thick oiled dark mahogany end cheek.
        juce::ColourGradient cheek(col::woodDark, bounds.getX(), bounds.getY(),
                                   col::woodDeep, bounds.getRight(), bounds.getY(), false);
        cheek.addColour(0.18, col::woodHi);
        cheek.addColour(0.38, col::woodMid);
        cheek.addColour(0.74, col::woodDark);
        g.setGradientFill(cheek);
        g.fillRect(bounds);
    }

    // Layered organic mahogany wood grain streaks (fixed seed).
    juce::Random rng(seed);
    const float span = horizontalGrain ? bounds.getHeight() : bounds.getWidth();
    const float len = horizontalGrain ? bounds.getWidth() : bounds.getHeight();
    const int lines = std::max(18, static_cast<int>(span * 1.15f));
    for (int i = 0; i < lines; ++i) {
        const float t = (static_cast<float>(i) + rng.nextFloat()) / static_cast<float>(lines);
        const float offset = t * span;
        const float freq = 0.004f + rng.nextFloat() * 0.009f;
        const float phase = rng.nextFloat() * 6.283f;
        const float amp = 0.8f + rng.nextFloat() * 2.2f;
        const bool dark = (rng.nextFloat() < 0.62f);
        g.setColour(dark ? col::woodDeep.withAlpha(0.16f + rng.nextFloat() * 0.24f)
                         : juce::Colour(0xffc97149).withAlpha(0.06f + rng.nextFloat() * 0.11f));

        juce::Path p;
        const int segs = 28;
        for (int s = 0; s <= segs; ++s) {
            const float u = static_cast<float>(s) / static_cast<float>(segs) * len;
            const float v = offset + std::sin(u * freq + phase) * amp
                                   + std::sin(u * freq * 2.7f - phase * 0.6f) * (amp * 0.35f);
            const float px = horizontalGrain ? (bounds.getX() + u) : (bounds.getX() + v);
            const float py = horizontalGrain ? (bounds.getY() + v) : (bounds.getY() + u);
            if (s == 0)
                p.startNewSubPath(px, py);
            if (s > 0)
                p.lineTo(px, py);
        }
        g.strokePath(p, juce::PathStrokeType(0.75f + rng.nextFloat() * 1.15f));
    }

    // Subtle mahogany open-pore micro-dashes.
    const int pores = std::min(1600, static_cast<int>(len * span * 0.014f));
    g.setColour(col::woodDeep.withAlpha(0.32f));
    for (int i = 0; i < pores; ++i) {
        const float u = rng.nextFloat() * len;
        const float v = rng.nextFloat() * span;
        const float plen = 3.0f + rng.nextFloat() * 11.0f;
        if (horizontalGrain)
            g.fillRect(bounds.getX() + u, bounds.getY() + v, plen, 0.75f);
        if (!horizontalGrain)
            g.fillRect(bounds.getX() + v, bounds.getY() + u, 0.75f, plen);
    }

    // Soft oiled-satin specular highlight following 11 o'clock light.
    if (horizontalGrain) {
        juce::ColourGradient sheen(juce::Colours::white.withAlpha(0.20f),
                                   bounds.getX() + bounds.getWidth() * 0.25f, bounds.getY() + 5.0f,
                                   juce::Colours::transparentWhite,
                                   bounds.getX() + bounds.getWidth() * 0.25f, bounds.getY() + 14.0f, false);
        g.setGradientFill(sheen);
        g.fillRect(bounds.getX(), bounds.getY() + 2.0f, bounds.getWidth(), 10.0f);
        g.setColour(juce::Colours::black.withAlpha(0.55f));
        g.fillRect(bounds.getX(), bounds.getY(), bounds.getWidth(), 1.2f);
        g.fillRect(bounds.getX(), bounds.getBottom() - 1.5f, bounds.getWidth(), 1.5f);
        return;
    }
    juce::ColourGradient vSheen(juce::Colours::white.withAlpha(0.14f), bounds.getX() + 6.0f, bounds.getY(),
                                juce::Colours::black.withAlpha(0.28f), bounds.getRight(), bounds.getBottom(), false);
    g.setGradientFill(vSheen);
    g.fillRect(bounds);
    g.setColour(juce::Colours::white.withAlpha(0.16f));
    g.fillRect(bounds.getX() + 1.0f, bounds.getY(), 1.2f, bounds.getHeight());
    g.setColour(juce::Colours::black.withAlpha(0.65f));
    g.fillRect(bounds.getRight() - 1.5f, bounds.getY(), 1.5f, bounds.getHeight());
}

void VirusALook::drawCrimsonZone(juce::Graphics& g, juce::Rectangle<float> bounds, float rx) {
    // Tight dark seam outside the silkscreened crimson lacquer block.
    g.setColour(juce::Colours::black.withAlpha(0.58f));
    g.fillRoundedRectangle(bounds.translated(0.8f, 1.4f), rx);

    juce::ColourGradient fill(col::crimsonTop, bounds.getX(), bounds.getY(),
                              col::crimsonBot, bounds.getX(), bounds.getBottom(), false);
    fill.addColour(0.45, col::crimsonMid);
    g.setGradientFill(fill);
    g.fillRoundedRectangle(bounds, rx);

    // Subtle 11 o'clock diagonal satin lacquer sheen.
    juce::ColourGradient sheen(juce::Colours::white.withAlpha(0.08f), bounds.getX(), bounds.getY(),
                               juce::Colours::black.withAlpha(0.10f), bounds.getRight(), bounds.getBottom(), false);
    g.setGradientFill(sheen);
    g.fillRoundedRectangle(bounds, rx);

    // Ultra-subtle shared powder-coat micro-grain beneath the crimson screen-print enamel.
    juce::Random rng(static_cast<int64_t>(bounds.getX() * 131.0f + bounds.getY() * 977.0f));
    const int dots = std::min(4500, static_cast<int>(bounds.getWidth() * bounds.getHeight() * 0.012f));
    for (int i = 0; i < dots; ++i) {
        const float px = bounds.getX() + 1.5f + rng.nextFloat() * std::max(1.0f, bounds.getWidth() - 3.0f);
        const float py = bounds.getY() + 1.5f + rng.nextFloat() * std::max(1.0f, bounds.getHeight() - 3.0f);
        const bool bright = rng.nextBool();
        g.setColour(bright ? juce::Colours::white.withAlpha(0.014f) : juce::Colours::black.withAlpha(0.022f));
        g.fillRect(px, py, 1.2f, 1.2f);
    }

    // Crisp thick-film screen-print inner rim highlight & dark perimeter hairline.
    g.setColour(col::crimsonRim.withAlpha(0.52f));
    g.drawRoundedRectangle(bounds.reduced(0.9f), std::max(1.0f, rx - 0.8f), 1.0f);
    g.setColour(col::crimsonEdge.withAlpha(0.85f));
    g.drawRoundedRectangle(bounds.reduced(0.25f), rx, 0.9f);
}

void VirusALook::drawScrew(juce::Graphics& g, float cx, float cy, float radius) {
    const auto r = juce::Rectangle<float>(radius * 2.0f, radius * 2.0f).withCentre({ cx, cy });
    g.setColour(juce::Colours::black.withAlpha(0.75f));
    g.fillEllipse(r.expanded(1.2f).translated(0.4f, 0.6f));
    juce::ColourGradient head(juce::Colour(0xff4a4e58), cx - radius * 0.5f, cy - radius * 0.6f,
                              juce::Colour(0xff14161a), cx + radius * 0.6f, cy + radius * 0.6f, true);
    g.setGradientFill(head);
    g.fillEllipse(r);
    g.setColour(juce::Colour(0xff090a0c));
    g.drawLine(cx - radius * 0.52f, cy - radius * 0.20f, cx + radius * 0.52f, cy + radius * 0.20f, 1.15f);
    g.drawLine(cx + radius * 0.20f, cy - radius * 0.52f, cx - radius * 0.20f, cy + radius * 0.52f, 1.15f);
}

void VirusALook::drawMiniWaveIcon(juce::Graphics& g, juce::Rectangle<float> r,
                                  WaveIcon kind, juce::Colour ink) {
    g.setColour(ink);
    juce::Path p;
    const float x = r.getX(), y = r.getY(), w = r.getWidth(), h = r.getHeight();
    const float ym = y + h * 0.5f;
    const float yt = y + h * 0.14f;
    const float yb = y + h * 0.86f;
    if (kind == WaveIcon::Tri) {
        p.startNewSubPath(x, yb);
        p.lineTo(x + w * 0.5f, yt);
        p.lineTo(x + w, yb);
    }
    if (kind == WaveIcon::Saw) {
        p.startNewSubPath(x, yb);
        p.lineTo(x + w, yt);
        p.lineTo(x + w, yb);
    }
    if (kind == WaveIcon::Square) {
        p.startNewSubPath(x, yb);
        p.lineTo(x, yt);
        p.lineTo(x + w * 0.52f, yt);
        p.lineTo(x + w * 0.52f, yb);
        p.lineTo(x + w, yb);
    }
    if (kind == WaveIcon::Pulse) {
        p.startNewSubPath(x, yb);
        p.lineTo(x + w * 0.25f, yb);
        p.lineTo(x + w * 0.25f, yt);
        p.lineTo(x + w * 0.68f, yt);
        p.lineTo(x + w * 0.68f, yb);
        p.lineTo(x + w, yb);
    }
    if (kind == WaveIcon::Snh || kind == WaveIcon::Sng) {
        p.startNewSubPath(x, ym);
        p.lineTo(x + w * 0.35f, yt);
        p.lineTo(x + w * 0.70f, yb);
        p.lineTo(x + w, ym);
    }
    g.strokePath(p, juce::PathStrokeType(1.35f, juce::PathStrokeType::mitered, juce::PathStrokeType::square));
}

void VirusALook::drawVirusWordmark(juce::Graphics& g, juce::Rectangle<float> bounds, bool trademarkFree) const {
    if (trademarkFree) {
        g.setColour(juce::Colours::black.withAlpha(0.7f));
        g.setFont(fontTech(17.5f, 0.08f));
        g.drawText("OPENAM-VIRUSA", bounds.translated(0.8f, 1.0f).toNearestInt(), juce::Justification::centredLeft, false);
        g.setColour(col::inkWhite);
        g.drawText("OPENAM-VIRUSA", bounds.toNearestInt(), juce::Justification::centredLeft, false);
        return;
    }

    // Crisp wide futuristic geometric "VIRUS" emblem inspired by the 1997 Access Virus A silkscreen.
    const float x0 = bounds.getX();
    const float y0 = bounds.getY();
    const float h = bounds.getHeight();
    const float st = h * 0.255f;
    const float vw = h * 1.56f;

    juce::Path vGlyph;
    vGlyph.startNewSubPath(x0, y0);
    vGlyph.lineTo(x0 + st * 1.28f, y0);
    vGlyph.lineTo(x0 + vw * 0.50f, y0 + h * 0.72f);
    vGlyph.lineTo(x0 + vw - st * 1.28f, y0);
    vGlyph.lineTo(x0 + vw, y0);
    vGlyph.lineTo(x0 + vw * 0.59f, y0 + h);
    vGlyph.lineTo(x0 + vw * 0.41f, y0 + h);
    vGlyph.closeSubPath();

    juce::Path word;
    word.addPath(vGlyph);
    const float ix = x0 + vw + h * 0.16f;
    word.addRectangle(ix, y0, st * 1.12f, h);

    // Sleek wide-shoulders geometric strokes for R, U, S matching the 1997 Access Virus A wordmark.
    const juce::PathStrokeType stroke(st * 0.98f, juce::PathStrokeType::curved, juce::PathStrokeType::butt);
    juce::Path strokes;
    const float rx = ix + st * 1.12f + h * 0.24f;
    const float hs = st * 0.49f;
    const float rW = h * 1.46f;
    strokes.startNewSubPath(rx + hs, y0 + h);
    strokes.lineTo(rx + hs, y0 + hs);
    strokes.lineTo(rx + rW - h * 0.30f, y0 + hs);
    strokes.quadraticTo(rx + rW - hs, y0 + hs, rx + rW - hs, y0 + h * 0.30f);
    strokes.quadraticTo(rx + rW - hs, y0 + h * 0.54f, rx + rW - h * 0.30f, y0 + h * 0.54f);
    strokes.lineTo(rx + hs, y0 + h * 0.54f);
    strokes.startNewSubPath(rx + rW * 0.62f, y0 + h * 0.54f);
    strokes.lineTo(rx + rW - hs * 0.15f, y0 + h);

    const float ux = rx + rW + h * 0.22f;
    const float uW = h * 1.44f;
    strokes.startNewSubPath(ux + hs, y0);
    strokes.lineTo(ux + hs, y0 + h - h * 0.32f);
    strokes.quadraticTo(ux + hs, y0 + h - hs, ux + h * 0.38f, y0 + h - hs);
    strokes.lineTo(ux + uW - h * 0.38f, y0 + h - hs);
    strokes.quadraticTo(ux + uW - hs, y0 + h - hs, ux + uW - hs, y0 + h - h * 0.32f);
    strokes.lineTo(ux + uW - hs, y0);

    const float sx = ux + uW + h * 0.22f;
    const float sW = h * 1.46f;
    strokes.startNewSubPath(sx + sW, y0 + hs);
    strokes.lineTo(sx + h * 0.32f, y0 + hs);
    strokes.quadraticTo(sx + hs, y0 + hs, sx + hs, y0 + h * 0.27f);
    strokes.quadraticTo(sx + hs, y0 + h * 0.50f, sx + h * 0.34f, y0 + h * 0.50f);
    strokes.lineTo(sx + sW - h * 0.34f, y0 + h * 0.50f);
    strokes.quadraticTo(sx + sW - hs, y0 + h * 0.50f, sx + sW - hs, y0 + h * 0.73f);
    strokes.quadraticTo(sx + sW - hs, y0 + h - hs, sx + sW - h * 0.32f, y0 + h - hs);
    strokes.lineTo(sx, y0 + h - hs);

    g.setColour(juce::Colours::black.withAlpha(0.72f));
    g.fillPath(word, juce::AffineTransform::translation(0.8f, 1.2f));
    g.strokePath(strokes, stroke, juce::AffineTransform::translation(0.8f, 1.2f));

    juce::ColourGradient silver(juce::Colour(0xffffffff), x0, y0,
                                juce::Colour(0xffc9cfd8), x0, y0 + h, false);
    g.setGradientFill(silver);
    g.fillPath(word);
    g.strokePath(strokes, stroke);
}

void VirusALook::drawAccessWordmark(juce::Graphics& g, float x, float y, bool trademarkFree) const {
    const juce::String brand = trademarkFree ? "openam" : "access";
    const juce::String sub = trademarkFree ? "HARDWARE SYNTHESIZER" : "MUSIC ELECTRONICS";
    const auto fBrand = fontTech(trademarkFree ? 14.5f : 18.0f, 0.06f);
    // Double-strike micro-offset simulates the chunky bold geometric "access" silkscreen logotype.
    g.setFont(fBrand);
    const float bw = juce::GlyphArrangement::getStringWidth(fBrand, brand);
    g.setColour(col::inkWhite);
    g.drawText(brand, juce::Rectangle<int>(static_cast<int>(x), static_cast<int>(y - 4), static_cast<int>(bw) + 10, 22),
               juce::Justification::centredLeft, false);
    g.drawText(brand, juce::Rectangle<int>(static_cast<int>(x + 0.7f), static_cast<int>(y - 4), static_cast<int>(bw) + 10, 22),
               juce::Justification::centredLeft, false);
    g.setColour(col::inkSilver);
    g.setFont(fontCond(9.8f, 0.11f));
    g.drawText(sub, juce::Rectangle<int>(static_cast<int>(x + bw + 9.0f), static_cast<int>(y + 3), 180, 14),
               juce::Justification::centredLeft, false);
}

void VirusALook::drawKnobScale(juce::Graphics& g, float cx, float cy, float diameter,
                               params::ScaleStyle scale, bool onCrimson, bool omitTopLabel) const {
    const float r = diameter * 0.5f;
    const juce::Colour tickCol = col::inkWhite.withAlpha(onCrimson ? 0.90f : 0.85f);
    const int steps = 12;

    for (int i = 0; i <= steps; ++i) {
        const float t = static_cast<float>(i) / static_cast<float>(steps);
        const float a = normAngleRad(t);
        const float sn = std::sin(a);
        const float cs = -std::cos(a);
        const bool major = (i == 0 || i == 6 || i == 12);
        const bool mid = (i == 3 || i == 9);
        const float r0 = r + 3.2f;
        const float r1 = r + (major ? 8.2f : (mid ? 6.6f : 5.4f));
        g.setColour(major ? tickCol : tickCol.withAlpha(0.68f));
        g.drawLine(cx + sn * r0, cy + cs * r0, cx + sn * r1, cy + cs * r1, major ? 1.35f : 0.95f);
    }

    const auto fSmall = fontCond(7.8f, 0.02f);
    g.setFont(fSmall);
    g.setColour(tickCol);
    const float lx = r + 10.5f;
    const float ly = r + 6.5f;

    auto drawEnd = [&](const juce::String& left, const juce::String& top, const juce::String& right) {
        if (left.isNotEmpty())
            g.drawText(left, juce::Rectangle<int>(static_cast<int>(cx - lx - 14), static_cast<int>(cy + ly - 4), 28, 10),
                       juce::Justification::centredRight, false);
        if (top.isNotEmpty() && !omitTopLabel)
            g.drawText(top, juce::Rectangle<int>(static_cast<int>(cx - 14), static_cast<int>(cy - r - 16), 28, 10),
                       juce::Justification::centred, false);
        if (right.isNotEmpty())
            g.drawText(right, juce::Rectangle<int>(static_cast<int>(cx + lx - 14), static_cast<int>(cy + ly - 4), 28, 10),
                       juce::Justification::centredLeft, false);
    };

    if (scale == params::ScaleStyle::Unipolar0to12) { drawEnd("0", "6", "12"); return; }
    if (scale == params::ScaleStyle::BipolarMinus6to6) { drawEnd("-6", "0", "+6"); return; }
    if (scale == params::ScaleStyle::Semitone48) { drawEnd("-48", "0", "+48"); return; }
    if (scale == params::ScaleStyle::KeyfollowPct) { drawEnd("-100", "0", "+100"); return; }
    if (scale == params::ScaleStyle::Balance1to2) { drawEnd("1", "1+2", "2"); return; }
    if (scale == params::ScaleStyle::SustainFallInfRise) { drawEnd("FALL", "INF", "RISE"); return; }
    if (scale == params::ScaleStyle::ShapeWaveSawPulse) {
        drawPillBadge(g, { cx - r - 20.0f, cy + ly - 3.5f, 22.0f, 9.0f }, "WAVE",
                      fontCond(7.0f, 0.02f), col::inkWhite, col::crimsonMid);
        drawMiniWaveIcon(g, { cx - 4.5f, cy - r - 16.5f, 9.0f, 6.5f }, WaveIcon::Saw, tickCol);
        drawMiniWaveIcon(g, { cx + r + 1.0f, cy + ly - 2.5f, 10.0f, 6.5f }, WaveIcon::Pulse, tickCol);
    }
}

void VirusALook::drawVirusKnobBody(juce::Graphics& g, float cx, float cy, float diameter,
                                   float norm01, bool hovered, bool dragging) {
    const float r = diameter * 0.5f;
    const float angle = normAngleRad(norm01);

    // Subtle interactive halo on hover or drag.
    if (hovered || dragging) {
        const auto glow = dragging ? col::ledAura.withAlpha(0.28f) : col::inkWhite.withAlpha(0.16f);
        g.setColour(glow);
        g.drawEllipse(cx - r - 2.5f, cy - r - 2.5f, diameter + 5.0f, diameter + 5.0f, dragging ? 1.8f : 1.2f);
    }

    // Multi-layer 11 o'clock cast shadow + tight base ambient occlusion.
    g.setColour(juce::Colours::black.withAlpha(0.42f));
    g.fillEllipse(cx - r + 2.6f, cy - r + 4.4f, diameter, diameter);
    g.setColour(juce::Colours::black.withAlpha(0.55f));
    g.fillEllipse(cx - r - 1.2f, cy - r - 1.0f, diameter + 2.4f, diameter + 2.4f);

    // Outer tapered satin-black skirt base.
    juce::ColourGradient skirt(juce::Colour(0xff2c2f37), cx - r * 0.45f, cy - r * 0.55f,
                               juce::Colour(0xff0b0c0f), cx + r * 0.55f, cy + r * 0.65f, true);
    g.setGradientFill(skirt);
    g.fillEllipse(cx - r, cy - r, diameter, diameter);

    // 16 rotating machined Sifam/Waldorf-style flutes lit strictly by 11 o'clock studio light.
    const int flutes = 16;
    const float rCap = r * 0.72f;
    for (int i = 0; i < flutes; ++i) {
        const float fa = angle + (static_cast<float>(i) / static_cast<float>(flutes)) * (2.0f * kPi);
        const float nx = std::sin(fa);
        const float ny = -std::cos(fa);
        const float ndotl = nx * kLightX + ny * kLightY;
        const float lit = std::clamp(ndotl * 0.5f + 0.5f, 0.0f, 1.0f);
        const float fx0 = cx + nx * (rCap + 0.8f);
        const float fy0 = cy + ny * (rCap + 0.8f);
        const float fx1 = cx + nx * (r - 0.8f);
        const float fy1 = cy + ny * (r - 0.8f);

        g.setColour(juce::Colours::white.withAlpha(0.03f + lit * 0.16f));
        g.drawLine(fx0, fy0, fx1, fy1, std::max(1.2f, diameter * 0.042f));

        const float sa = fa + kPi / static_cast<float>(flutes);
        g.setColour(juce::Colours::black.withAlpha(0.52f - lit * 0.22f));
        g.drawLine(cx + std::sin(sa) * rCap, cy - std::cos(sa) * rCap,
                   cx + std::sin(sa) * (r - 0.5f), cy - std::cos(sa) * (r - 0.5f),
                   std::max(1.0f, diameter * 0.032f));
    }

    // Crisp dark step between fluted skirt and upper crown.
    g.setColour(juce::Colours::black.withAlpha(0.75f));
    g.fillEllipse(cx - rCap - 1.4f, cy - rCap - 1.2f, (rCap + 1.4f) * 2.0f, (rCap + 1.4f) * 2.0f);

    // Satin-black domed crown cap with subtle radial sheen.
    juce::ColourGradient crown(juce::Colour(0xff383b44), cx - rCap * 0.42f, cy - rCap * 0.52f,
                               juce::Colour(0xff131418), cx + rCap * 0.48f, cy + rCap * 0.58f, true);
    crown.addColour(0.55, juce::Colour(0xff202228));
    g.setGradientFill(crown);
    g.fillEllipse(cx - rCap, cy - rCap, rCap * 2.0f, rCap * 2.0f);

    // Fine chamfer catchlight along upper-left crown rim & subtle machined inner ring.
    juce::Path rimHi;
    rimHi.addCentredArc(cx, cy, rCap - 0.6f, rCap - 0.6f, 0.0f, -2.55f, 0.35f, true);
    g.setColour(juce::Colours::white.withAlpha(0.26f));
    g.strokePath(rimHi, juce::PathStrokeType(1.05f));
    g.setColour(juce::Colours::black.withAlpha(0.28f));
    g.drawEllipse(cx - rCap * 0.84f, cy - rCap * 0.84f, rCap * 1.68f, rCap * 1.68f, 0.7f);

    // Inlaid crisp white pointer bar running across the crown and onto the bevel.
    const float sn = std::sin(angle);
    const float cs = -std::cos(angle);
    const float p0x = cx + sn * (rCap * 0.14f);
    const float p0y = cy + cs * (rCap * 0.14f);
    const float p1x = cx + sn * (rCap + 1.8f);
    const float p1y = cy + cs * (rCap + 1.8f);
    const float pw = std::max(1.8f, diameter * 0.048f);

    g.setColour(juce::Colours::black.withAlpha(0.72f));
    g.drawLine(p0x, p0y, p1x, p1y, pw + 1.1f);
    g.setColour(dragging ? juce::Colour(0xffffffff) : juce::Colour(0xfff1f3f6));
    g.drawLine(p0x, p0y, p1x, p1y, pw);
}

void VirusALook::drawSwitchWell(juce::Graphics& g, juce::Rectangle<float> bounds) {
    g.setColour(juce::Colour(0xff08090b));
    g.fillRoundedRectangle(bounds, 2.5f);
    g.setColour(juce::Colours::white.withAlpha(0.11f));
    g.drawLine(bounds.getX() + 1.0f, bounds.getBottom() + 0.4f,
               bounds.getRight(), bounds.getBottom() + 0.4f, 0.9f);
    g.drawLine(bounds.getRight() + 0.4f, bounds.getY() + 1.0f,
               bounds.getRight() + 0.4f, bounds.getBottom(), 0.9f);
    g.setColour(juce::Colours::black.withAlpha(0.8f));
    g.drawRoundedRectangle(bounds.reduced(0.4f), 2.2f, 0.9f);
}

void VirusALook::drawYellowLed(juce::Graphics& g, float cx, float cy, float radius, float brightness01,
                               bool reducedBloom) {
    const float b = std::clamp(brightness01, 0.0f, 1.0f);

    // Dark recessed LED collar bezel.
    g.setColour(juce::Colour(0xff0a0b0d));
    g.fillEllipse(cx - radius - 1.2f, cy - radius - 1.2f, (radius + 1.2f) * 2.0f, (radius + 1.2f) * 2.0f);
    g.setColour(juce::Colours::white.withAlpha(0.14f));
    g.drawEllipse(cx - radius - 1.0f, cy - radius - 1.0f, (radius + 1.0f) * 2.0f, (radius + 1.0f) * 2.0f, 0.7f);

    // Unlit warm olive-amber translucent epoxy dome.
    juce::ColourGradient offDome(col::ledOff, cx - radius * 0.35f, cy - radius * 0.40f,
                                 juce::Colour(0xff231f06), cx + radius * 0.55f, cy + radius * 0.55f, true);
    g.setGradientFill(offDome);
    g.fillEllipse(cx - radius, cy - radius, radius * 2.0f, radius * 2.0f);

    if (b > 0.01f) {
        if (!reducedBloom) {
            // Tier 3: wide warm amber-yellow chassis light spill tinting adjacent crimson/charcoal steel.
            const float rSpill = radius * (3.9f + 2.0f * b);
            juce::ColourGradient spill(col::ledSpill.withAlpha(0.29f * b), cx, cy,
                                       col::ledSpill.withAlpha(0.0f), cx + rSpill, cy, true);
            g.setGradientFill(spill);
            g.fillEllipse(cx - rSpill, cy - rSpill, rSpill * 2.0f, rSpill * 2.0f);
        }

        // Tier 2: golden-yellow radial aura (damped when reduced motion is enabled).
        const float rAura = radius * (reducedBloom ? (1.25f + 0.20f * b) : (1.85f + 0.75f * b));
        const float auraAlpha = (reducedBloom ? 0.24f : 0.68f) * b;
        juce::ColourGradient aura(col::ledAura.withAlpha(auraAlpha), cx, cy,
                                  col::ledAura.withAlpha(0.0f), cx + rAura, cy, true);
        g.setGradientFill(aura);
        g.fillEllipse(cx - rAura, cy - rAura, rAura * 2.0f, rAura * 2.0f);

        // Tier 1: luminous yellow dome + incandescent cream-white hot core.
        juce::ColourGradient onDome(col::ledCore.withAlpha(0.95f * b), cx - radius * 0.2f, cy - radius * 0.25f,
                                    col::ledAura.withAlpha(0.92f * b), cx + radius * 0.7f, cy + radius * 0.7f, true);
        g.setGradientFill(onDome);
        g.fillEllipse(cx - radius * 0.96f, cy - radius * 0.96f, radius * 1.92f, radius * 1.92f);

        const float rCore = radius * 0.48f;
        g.setColour(col::ledCore.withAlpha(0.92f * b));
        g.fillEllipse(cx - rCore - radius * 0.14f, cy - rCore - radius * 0.18f, rCore * 2.0f, rCore * 2.0f);
        return;
    }

    // Crisp 11 o'clock specular pinpoint on unlit glass dome.
    g.setColour(juce::Colours::white.withAlpha(0.42f));
    g.fillEllipse(cx - radius * 0.48f, cy - radius * 0.52f, radius * 0.46f, radius * 0.36f);
}

void VirusALook::drawVirusSwitch(juce::Graphics& g, juce::Rectangle<float> bounds,
                                 bool lightGrey, bool pressed, bool hasLed, bool ledOn, bool hovered,
                                 bool reducedBloom) {
    // Tight shadow inside shared Schadow switch well.
    g.setColour(juce::Colours::black.withAlpha(0.88f));
    g.fillRoundedRectangle(bounds.expanded(0.8f), 2.0f);

    const float shift = pressed ? 1.1f : 0.0f;
    const auto cap = bounds.reduced(pressed ? 1.5f : 0.9f).translated(shift, shift);

    const juce::Colour topCol = lightGrey ? (pressed ? juce::Colour(0xff8e929b) : juce::Colour(0xffb8bcc4))
                                          : (pressed ? juce::Colour(0xff25272d) : juce::Colour(0xff3c3f48));
    const juce::Colour botCol = lightGrey ? (pressed ? juce::Colour(0xff676b73) : juce::Colour(0xff82868f))
                                          : (pressed ? juce::Colour(0xff141519) : juce::Colour(0xff1d1f25));

    juce::ColourGradient body(topCol, cap.getX(), cap.getY(), botCol, cap.getRight(), cap.getBottom(), false);
    g.setGradientFill(body);
    g.fillRoundedRectangle(cap, 2.0f);

    // Inner recessed lower half bevel (authentic two-plane Schadow pushbutton cap).
    const auto face = cap.reduced(2.6f, 2.8f);
    juce::ColourGradient faceGrad(botCol.interpolatedWith(topCol, 0.35f), face.getX(), face.getY(),
                                  topCol.interpolatedWith(botCol, 0.45f), face.getX(), face.getBottom(), false);
    g.setGradientFill(faceGrad);
    g.fillRoundedRectangle(face, 1.4f);

    // Subtle horizontal mid-line crease separating upper LED plane from lower finger pad.
    const float midY = face.getY() + face.getHeight() * 0.46f;
    g.setColour(juce::Colours::black.withAlpha(lightGrey ? 0.18f : 0.36f));
    g.fillRect(face.getX() + 0.5f, midY, face.getWidth() - 1.0f, 0.9f);
    g.setColour(juce::Colours::white.withAlpha(lightGrey ? 0.22f : 0.07f));
    g.fillRect(face.getX() + 0.5f, midY + 0.9f, face.getWidth() - 1.0f, 0.7f);

    // Crisp 11 o'clock bevel catchlight & dark lower-right shadow edge.
    g.setColour(juce::Colours::white.withAlpha(lightGrey ? 0.42f : (pressed ? 0.08f : 0.20f)));
    g.drawLine(cap.getX() + 1.5f, cap.getY() + 0.6f, cap.getRight() - 1.5f, cap.getY() + 0.6f, 1.0f);
    g.drawLine(cap.getX() + 0.6f, cap.getY() + 1.5f, cap.getX() + 0.6f, cap.getBottom() - 1.5f, 1.0f);
    g.setColour(juce::Colours::black.withAlpha(0.65f));
    g.drawLine(cap.getX() + 1.5f, cap.getBottom() - 0.5f, cap.getRight() - 0.5f, cap.getBottom() - 0.5f, 1.1f);
    g.drawLine(cap.getRight() - 0.5f, cap.getY() + 1.5f, cap.getRight() - 0.5f, cap.getBottom() - 0.5f, 1.1f);

    if (hovered) {
        g.setColour(col::inkWhite.withAlpha(0.22f));
        g.drawRoundedRectangle(cap.expanded(0.4f), 2.2f, 1.0f);
    }

    if (hasLed)
        drawYellowLed(g, cap.getCentreX(), face.getY() + face.getHeight() * 0.24f, 3.3f, ledOn ? 1.0f : 0.0f,
                      reducedBloom);
}

void VirusALook::drawVirusLcd(juce::Graphics& g, juce::Rectangle<float> bezel,
                              const uint8_t raw0[16], const uint8_t raw1[16],
                              const uint8_t cgram[64], bool displayOn) {
    // Soft 3-tier ambient green-yellow backlight spill onto surrounding charcoal steel.
    if (displayOn) {
        const auto wideSpill = bezel.expanded(26.0f, 22.0f);
        juce::ColourGradient outer(col::lcdMid.withAlpha(0.11f), bezel.getCentreX(), bezel.getCentreY(),
                                   col::lcdMid.withAlpha(0.0f), wideSpill.getRight(), bezel.getCentreY(), true);
        g.setGradientFill(outer);
        g.fillRoundedRectangle(wideSpill, 22.0f);

        const auto spillRect = bezel.expanded(13.0f, 11.0f);
        juce::ColourGradient spill(col::lcdCenter.withAlpha(0.18f), bezel.getCentreX(), bezel.getCentreY(),
                                   col::lcdMid.withAlpha(0.0f), spillRect.getRight(), bezel.getCentreY(), true);
        g.setGradientFill(spill);
        g.fillRoundedRectangle(spillRect, 12.0f);
    }

    // Outer metallic recess highlight & glossy jet-black bezel.
    g.setColour(juce::Colours::white.withAlpha(0.11f));
    g.drawRoundedRectangle(bezel.translated(0.6f, 0.8f), 4.0f, 1.0f);
    g.setColour(col::lcdBezel);
    g.fillRoundedRectangle(bezel, 3.8f);
    g.setColour(juce::Colours::black);
    g.drawRoundedRectangle(bezel.reduced(0.5f), 3.4f, 1.2f);

    // Matte warm-taupe/silver recessed inner surround (classic Virus A LM16255 window).
    const auto surround = bezel.reduced(6.0f, 5.5f);
    juce::ColourGradient surGrad(juce::Colour(0xff525049), surround.getX(), surround.getY(),
                                 juce::Colour(0xff747169), surround.getRight(), surround.getBottom(), false);
    g.setGradientFill(surGrad);
    g.fillRoundedRectangle(surround, 2.2f);

    // Top/left recessed depth shadow inside bezel.
    g.setColour(juce::Colours::black.withAlpha(0.58f));
    g.fillRect(surround.getX(), surround.getY(), surround.getWidth(), 3.0f);
    g.fillRect(surround.getX(), surround.getY(), 3.0f, surround.getHeight());
    g.setColour(juce::Colours::white.withAlpha(0.16f));
    g.fillRect(surround.getX(), surround.getBottom() - 1.2f, surround.getWidth(), 1.2f);

    // Subtle green inner-cavity bounce tint when backlight is lit.
    if (displayOn) {
        g.setColour(col::lcdMid.withAlpha(0.14f));
        g.fillRoundedRectangle(surround.reduced(1.5f), 1.8f);
    }

    // Deep inset transflective LCD glass cavity.
    const auto glass = surround.reduced(12.0f, 8.5f);
    g.setColour(juce::Colour(0xff0b1305));
    g.fillRect(glass.expanded(1.2f));

    if (displayOn) {
        juce::ColourGradient bg(col::lcdCenter, glass.getCentreX(), glass.getCentreY() - 2.0f,
                                col::lcdEdge, glass.getX() - 8.0f, glass.getY(), true);
        bg.addColour(0.58, col::lcdMid);
        g.setGradientFill(bg);
        g.fillRect(glass);
    }
    if (!displayOn) {
        g.setColour(juce::Colour(0xff3e4d26));
        g.fillRect(glass);
    }

    // Crisp 2x16 matrix of 5x8 LCD pixels with subtle shadow on backing reflector.
    const float padX = 9.0f;
    const float padY = 6.5f;
    const float cellW = (glass.getWidth() - padX * 2.0f) / 16.0f;
    const float cellH = (glass.getHeight() - padY * 2.0f - 4.0f) * 0.5f;
    const float dotPitchX = (cellW - 2.4f) / 5.0f;
    const float dotPitchY = cellH / 8.0f;
    const float dotW = std::max(1.2f, dotPitchX - 0.55f);
    const float dotH = std::max(1.2f, dotPitchY - 0.55f);

    juce::RectangleList<float> offDots;
    juce::RectangleList<float> shadowDots;
    juce::RectangleList<float> onDots;
    offDots.ensureStorageAllocated(1280);
    shadowDots.ensureStorageAllocated(512);
    onDots.ensureStorageAllocated(512);

    for (int line = 0; line < 2; ++line) {
        const uint8_t* src = (line == 0) ? raw0 : raw1;
        const float ly = glass.getY() + padY + static_cast<float>(line) * (cellH + 4.0f);
        for (int c = 0; c < 16; ++c) {
            const float lx = glass.getX() + padX + static_cast<float>(c) * cellW + 1.2f;
            const uint8_t ch = (src != nullptr && displayOn) ? src[c] : static_cast<uint8_t>(' ');
            for (int row = 0; row < 8; ++row) {
                const uint8_t bits = hd44780GlyphRow(ch, row, cgram);
                const float py = ly + static_cast<float>(row) * dotPitchY;
                for (int colIdx = 0; colIdx < 5; ++colIdx) {
                    const float px = lx + static_cast<float>(colIdx) * dotPitchX;
                    const bool on = ((bits >> (4 - colIdx)) & 1u) != 0;
                    if (!on) {
                        offDots.addWithoutMerging(juce::Rectangle<float>(px, py, dotW, dotH));
                        continue;
                    }
                    shadowDots.addWithoutMerging(juce::Rectangle<float>(px + 0.55f, py + 0.70f, dotW, dotH));
                    onDots.addWithoutMerging(juce::Rectangle<float>(px, py, dotW, dotH));
                }
            }
        }
    }
    if (!offDots.isEmpty()) {
        g.setColour(juce::Colour(0xff355e04).withAlpha(displayOn ? 0.14f : 0.08f));
        g.fillRectList(offDots);
    }
    if (!shadowDots.isEmpty()) {
        g.setColour(juce::Colour(0xff1b3f04).withAlpha(0.28f));
        g.fillRectList(shadowDots);
    }
    if (!onDots.isEmpty()) {
        g.setColour(col::lcdPixelOn);
        g.fillRectList(onDots);
    }

    // Inner glass bezel AO shadow & subtle diagonal smoked-glass sheen.
    juce::ColourGradient topSh(juce::Colours::black.withAlpha(0.38f), 0.0f, glass.getY(),
                               juce::Colours::transparentBlack, 0.0f, glass.getY() + 6.0f, false);
    g.setGradientFill(topSh);
    g.fillRect(glass.getX(), glass.getY(), glass.getWidth(), 6.0f);

    juce::ColourGradient leftSh(juce::Colours::black.withAlpha(0.26f), glass.getX(), 0.0f,
                                juce::Colours::transparentBlack, glass.getX() + 5.0f, 0.0f, false);
    g.setGradientFill(leftSh);
    g.fillRect(glass.getX(), glass.getY(), 5.0f, glass.getHeight());

    juce::Graphics::ScopedSaveState ss(g);
    g.reduceClipRegion(glass.toNearestInt());
    juce::Path gloss;
    gloss.startNewSubPath(glass.getX(), glass.getY());
    gloss.lineTo(glass.getX() + glass.getWidth() * 0.62f, glass.getY());
    gloss.lineTo(glass.getX() + glass.getWidth() * 0.34f, glass.getBottom());
    gloss.lineTo(glass.getX(), glass.getBottom());
    gloss.closeSubPath();
    juce::ColourGradient gSheen(juce::Colours::white.withAlpha(0.11f), glass.getX(), glass.getY(),
                                juce::Colours::white.withAlpha(0.01f), glass.getX() + glass.getWidth() * 0.5f, glass.getBottom(), false);
    g.setGradientFill(gSheen);
    g.fillPath(gloss);
}

void VirusALook::drawFatarWheel(juce::Graphics& g, juce::Rectangle<float> slot,
                                float norm01, bool isPitch, bool hovered, bool dragging) {
    const float v = std::clamp(norm01, 0.0f, 1.0f);
    const auto outer = slot.expanded(4.5f, 4.0f);

    // Recessed matte-charcoal bezel & deep crimson-felt-lined trough.
    g.setColour(juce::Colours::white.withAlpha(0.09f));
    g.fillRoundedRectangle(outer.translated(0.8f, 1.1f), 5.0f);
    g.setColour(juce::Colour(0xff060709));
    g.fillRoundedRectangle(outer, 4.8f);

    g.setColour(col::feltDark);
    g.fillRoundedRectangle(slot, 3.6f);
    g.setColour(col::feltCrimson.withAlpha(0.55f));
    g.drawRoundedRectangle(slot.reduced(0.9f), 3.0f, 1.6f);

    if (hovered || dragging) {
        g.setColour(dragging ? col::ledAura.withAlpha(0.32f) : col::inkWhite.withAlpha(0.18f));
        g.drawRoundedRectangle(outer.expanded(0.8f), 5.4f, 1.2f);
    }

    {
        juce::Graphics::ScopedSaveState ss(g);
        juce::Path clip;
        clip.addRoundedRectangle(slot.reduced(1.5f), 2.8f);
        g.reduceClipRegion(clip);

        const auto drum = slot.reduced(5.0f, 2.0f);
        juce::ColourGradient vert(juce::Colour(0xff08090b), drum.getX(), drum.getY(),
                                  juce::Colour(0xff07080a), drum.getX(), drum.getBottom(), false);
        vert.addColour(0.22, juce::Colour(0xff23252c));
        vert.addColour(0.46, juce::Colour(0xff3b3e47));
        vert.addColour(0.72, juce::Colour(0xff1e2026));
        g.setGradientFill(vert);
        g.fillRoundedRectangle(drum, 2.8f);

        juce::ColourGradient horiz(juce::Colours::white.withAlpha(0.14f), drum.getX(), drum.getCentreY(),
                                   juce::Colours::black.withAlpha(0.50f), drum.getRight(), drum.getCentreY(), false);
        horiz.addColour(0.22, juce::Colours::white.withAlpha(0.02f));
        horiz.addColour(0.78, juce::Colours::black.withAlpha(0.18f));
        g.setGradientFill(horiz);
        g.fillRoundedRectangle(drum, 2.8f);

        // Rotating rubberized Fatar horizontal traction ribs.
        const float travelAngle = (v - 0.5f) * 1.18f;
        for (int i = -15; i <= 15; ++i) {
            const float a = static_cast<float>(i) * 0.105f - travelAngle;
            if (std::abs(a) > 1.42f)
                continue;
            const float ry = drum.getCentreY() + std::sin(a) * drum.getHeight() * 0.48f;
            const float cosA = std::cos(a);
            g.setColour(juce::Colours::black.withAlpha(0.58f * cosA));
            g.fillRect(drum.getX() + 1.2f, ry, drum.getWidth() - 2.4f, 1.45f);
            g.setColour(juce::Colours::white.withAlpha(0.10f * cosA));
            g.fillRect(drum.getX() + 1.2f, ry + 1.45f, drum.getWidth() - 2.4f, 0.85f);
        }

        // Concave rubberized thumb notch with crisp white Fatar index bar.
        const float notchY = drum.getBottom() - drum.getHeight() * (0.14f + 0.72f * v);
        const auto scoop = juce::Rectangle<float>(drum.getWidth() - 1.5f, 17.0f)
                               .withCentre({ drum.getCentreX(), notchY });
        juce::ColourGradient sGrad(juce::Colour(0xff050608), scoop.getX(), scoop.getY(),
                                   juce::Colour(0xff474b56), scoop.getX(), scoop.getBottom(), false);
        sGrad.addColour(0.48, juce::Colour(0xff101116));
        g.setGradientFill(sGrad);
        g.fillRoundedRectangle(scoop, 3.0f);

        const auto bar = juce::Rectangle<float>(drum.getWidth() - 9.0f, 3.4f)
                             .withCentre({ drum.getCentreX(), notchY });
        g.setColour(dragging ? col::ledCore : juce::Colour(0xffe8ecf2));
        g.fillRoundedRectangle(bar, 1.4f);

        // Deep top/bottom trough shadows giving strong cylindrical wheel depth.
        juce::ColourGradient topSh(juce::Colours::black.withAlpha(0.86f), 0.0f, slot.getY(),
                                   juce::Colours::transparentBlack, 0.0f, slot.getY() + 28.0f, false);
        g.setGradientFill(topSh);
        g.fillRect(slot.getX(), slot.getY(), slot.getWidth(), 28.0f);

        juce::ColourGradient botSh(juce::Colours::transparentBlack, 0.0f, slot.getBottom() - 28.0f,
                                   juce::Colours::black.withAlpha(0.88f), 0.0f, slot.getBottom(), false);
        g.setGradientFill(botSh);
        g.fillRect(slot.getX(), slot.getBottom() - 28.0f, slot.getWidth(), 28.0f);
    }

    // Side silkscreen index marks (center detent on PITCH, 0/50/100 on MOD).
    g.setColour(col::inkSilver.withAlpha(0.75f));
    const float lx = outer.getX() - 8.0f;
    const float rx = outer.getRight() + 2.0f;
    if (isPitch) {
        const float cy = slot.getCentreY();
        g.fillRect(lx - 1.0f, cy - 0.9f, 7.0f, 1.8f);
        g.fillRect(rx, cy - 0.9f, 7.0f, 1.8f);
        for (float f : { 0.16f, 0.84f }) {
            const float ty = slot.getY() + slot.getHeight() * f;
            g.setColour(col::inkMuted.withAlpha(0.60f));
            g.fillRect(lx + 2.0f, ty - 0.5f, 4.0f, 1.0f);
            g.fillRect(rx, ty - 0.5f, 4.0f, 1.0f);
        }
        return;
    }
    for (int i = 0; i <= 4; ++i) {
        const float ty = slot.getBottom() - slot.getHeight() * (0.14f + 0.18f * static_cast<float>(i));
        const float w = (i == 0 || i == 2 || i == 4) ? 6.0f : 3.5f;
        g.fillRect(lx + (6.0f - w), ty - 0.6f, w, 1.2f);
        g.fillRect(rx, ty - 0.6f, w, 1.2f);
    }
}

juce::Rectangle<float> VirusALook::keyRect(juce::Rectangle<float> keybed, int midiNote) {
    const float whiteW = keybed.getWidth() / static_cast<float>(kWhiteKeys);
    const float keyTop = keybed.getY() + kFeltH;
    const float keyH = keybed.getHeight() - kFeltH;
    const int wi = whiteKeyIndexBefore(midiNote);
    if (!isBlackKey(midiNote))
        return { keybed.getX() + static_cast<float>(wi) * whiteW, keyTop, whiteW, keyH };
    const int pc = ((midiNote % 12) + 12) % 12;
    const float bw = whiteW * 0.62f;
    const float bh = keyH * 0.61f;
    const float cx = keybed.getX() + (static_cast<float>(wi) + 1.0f + kBlackKeyShift[pc]) * whiteW;
    return { cx - bw * 0.5f, keyTop, bw, bh };
}

int VirusALook::hitTestKeybed(juce::Rectangle<float> keybed, juce::Point<float> pt) {
    if (!keybed.contains(pt))
        return -1;
    // Black keys take hit-test priority over overlapping white keys.
    for (int n = kKeyLow; n <= kKeyHigh; ++n) {
        if (isBlackKey(n) && keyRect(keybed, n).contains(pt))
            return n;
    }
    for (int n = kKeyLow; n <= kKeyHigh; ++n) {
        if (!isBlackKey(n) && keyRect(keybed, n).contains(pt))
            return n;
    }
    return -1;
}

void VirusALook::drawKeybed(juce::Graphics& g, juce::Rectangle<float> bounds,
                            uint64_t heldLo, uint64_t heldHi, int hoveredNote) {
    // Deep recessed black keybed channel.
    g.setColour(juce::Colour(0xff050608));
    g.fillRect(bounds.expanded(2.0f, 1.0f));

    // White keys (29 ivory Fatar synth-action keys C2..C6).
    for (int n = kKeyLow; n <= kKeyHigh; ++n) {
        if (isBlackKey(n))
            continue;
        const auto r = keyRect(bounds, n).withTrimmedRight(1.25f);
        const bool held = isNoteHeld(heldLo, heldHi, n);
        const bool hov = (n == hoveredNote);
        const float lipH = held ? 4.5f : 10.5f;

        const juce::Colour topC = held ? juce::Colour(0xffece4d0) : (hov ? juce::Colour(0xfffaf8f4) : juce::Colour(0xfff4f2ec));
        const juce::Colour botC = held ? juce::Colour(0xffe9dec2) : (hov ? juce::Colour(0xffefece4) : juce::Colour(0xffe5e1d7));
        juce::ColourGradient ivory(topC, r.getX(), r.getY(), botC, r.getX(), r.getBottom() - lipH, false);
        g.setGradientFill(ivory);
        g.fillRoundedRectangle(r.withTrimmedBottom(lipH - 2.0f), 2.2f);

        // Front beveled key lip.
        const auto lip = r.withTop(r.getBottom() - lipH);
        juce::ColourGradient lipGrad(held ? juce::Colour(0xffb8aa88) : juce::Colour(0xffccc7bd),
                                     lip.getX(), lip.getY(),
                                     held ? juce::Colour(0xff7f745a) : juce::Colour(0xffa7a298),
                                     lip.getX(), lip.getBottom(), false);
        g.setGradientFill(lipGrad);
        g.fillRoundedRectangle(lip, 2.0f);

        // Crisp highlight along front bevel edge & soft left-edge catchlight.
        g.setColour(juce::Colours::white.withAlpha(held ? 0.24f : 0.72f));
        g.fillRect(r.getX() + 0.8f, r.getBottom() - lipH - 0.5f, r.getWidth() - 1.6f, 1.0f);
        g.setColour(juce::Colours::white.withAlpha(0.45f));
        g.fillRect(r.getX(), r.getY(), 1.0f, r.getHeight() - lipH);

        if (held) {
            // Physical depressed-key hinge & neighbor-wall shadows + subtle warm amber front accent.
            juce::ColourGradient dep(juce::Colours::black.withAlpha(0.38f), 0.0f, r.getY(),
                                     juce::Colours::transparentBlack, 0.0f, r.getY() + 38.0f, false);
            g.setGradientFill(dep);
            g.fillRect(r.getX(), r.getY(), r.getWidth(), 38.0f);
            juce::ColourGradient sideL(juce::Colours::black.withAlpha(0.24f), r.getX(), 0.0f,
                                       juce::Colours::transparentBlack, r.getX() + 5.0f, 0.0f, false);
            g.setGradientFill(sideL);
            g.fillRect(r.getX(), r.getY(), 5.0f, r.getHeight() - lipH);
            g.setColour(col::ledAura.withAlpha(0.11f));
            g.fillRoundedRectangle(r.withTrimmedBottom(lipH), 2.0f);
            g.setColour(col::ledSpill.withAlpha(0.86f));
            g.fillRoundedRectangle(r.getX() + 5.0f, r.getBottom() - lipH - 4.0f, r.getWidth() - 10.0f, 2.5f, 1.0f);
        }
    }

    // Soft cast shadow falling down from the horizontal mahogany rail across the top of all keys.
    juce::ColourGradient railShadow(juce::Colours::black.withAlpha(0.62f), 0.0f, bounds.getY() + kFeltH,
                                    juce::Colours::transparentBlack, 0.0f, bounds.getY() + kFeltH + 18.0f, false);
    g.setGradientFill(railShadow);
    g.fillRect(bounds.getX(), bounds.getY() + kFeltH, bounds.getWidth(), 18.0f);

    // Subtle right-side shadows cast by black keys onto adjacent white keys (11 o'clock light).
    for (int n = kKeyLow; n <= kKeyHigh; ++n) {
        if (!isBlackKey(n))
            continue;
        const auto br = keyRect(bounds, n);
        const bool held = isNoteHeld(heldLo, heldHi, n);
        const float sw = held ? 2.5f : 5.5f;
        juce::ColourGradient bsh(juce::Colours::black.withAlpha(held ? 0.22f : 0.34f), br.getRight(), 0.0f,
                                 juce::Colours::transparentBlack, br.getRight() + sw, 0.0f, false);
        g.setGradientFill(bsh);
        g.fillRect(br.getRight(), br.getY(), sw, br.getHeight() + 2.0f);
    }

    // 20 glossy piano-black sharp keys with Fatar tapered crowns.
    for (int n = kKeyLow; n <= kKeyHigh; ++n) {
        if (!isBlackKey(n))
            continue;
        const auto r = keyRect(bounds, n);
        const bool held = isNoteHeld(heldLo, heldHi, n);
        const bool hov = (n == hoveredNote);
        const auto body = held ? r.reduced(0.4f, 0.0f).withTrimmedBottom(2.0f) : r;

        g.setColour(juce::Colour(0xff08090c));
        g.fillRoundedRectangle(body, 2.2f);

        // Tapered glossy top face.
        const auto crown = body.reduced(3.6f, 0.0f).withTrimmedBottom(held ? 6.0f : 12.5f).withTrimmedTop(2.0f);
        juce::ColourGradient topG(held ? juce::Colour(0xff302c1f) : (hov ? juce::Colour(0xff383b44) : juce::Colour(0xff2c2f37)),
                                  crown.getX(), crown.getY(),
                                  held ? juce::Colour(0xff19160e) : juce::Colour(0xff13151a),
                                  crown.getX(), crown.getBottom(), false);
        g.setGradientFill(topG);
        g.fillRoundedRectangle(crown, 1.6f);

        // Left-side bevel & crisp front slope highlight.
        g.setColour(juce::Colours::white.withAlpha(held ? 0.14f : 0.26f));
        g.fillRect(crown.getX(), crown.getY() + 1.0f, 1.1f, crown.getHeight() - 2.0f);
        g.setColour(held ? col::ledAura.withAlpha(0.90f) : juce::Colours::white.withAlpha(0.18f));
        g.fillRoundedRectangle(crown.getX() + 0.8f, crown.getBottom() - (held ? 2.0f : 1.2f),
                               crown.getWidth() - 1.6f, held ? 2.0f : 1.2f, 0.7f);

        // Sloped matte front nose.
        const auto nose = juce::Rectangle<float>(crown.getX(), crown.getBottom(), crown.getWidth(), body.getBottom() - crown.getBottom());
        juce::ColourGradient noseG(juce::Colour(0xff202229), nose.getX(), nose.getY(),
                                   juce::Colour(0xff07080a), nose.getX(), nose.getBottom(), false);
        g.setGradientFill(noseG);
        g.fillRect(nose);
    }

    // Deep crimson keybed felt dust strip tucked beneath the horizontal mahogany rail.
    const auto felt = bounds.withHeight(kFeltH);
    juce::ColourGradient feltG(col::feltDark, 0.0f, felt.getY(),
                               col::feltCrimson, 0.0f, felt.getBottom(), false);
    g.setGradientFill(feltG);
    g.fillRect(felt);
    g.setColour(juce::Colours::black.withAlpha(0.72f));
    g.fillRect(felt.getX(), felt.getY(), felt.getWidth(), 2.0f);

    // Subtle left & right cheek edge occlusion over outermost keys.
    juce::ColourGradient edgeL(juce::Colours::black.withAlpha(0.48f), bounds.getX(), 0.0f,
                               juce::Colours::transparentBlack, bounds.getX() + 8.0f, 0.0f, false);
    g.setGradientFill(edgeL);
    g.fillRect(bounds.getX(), bounds.getY(), 8.0f, bounds.getHeight());
    juce::ColourGradient edgeR(juce::Colours::transparentBlack, bounds.getRight() - 6.0f, 0.0f,
                               juce::Colours::black.withAlpha(0.38f), bounds.getRight(), 0.0f, false);
    g.setGradientFill(edgeR);
    g.fillRect(bounds.getRight() - 6.0f, bounds.getY(), 6.0f, bounds.getHeight());
}

} // namespace virusa::ui
