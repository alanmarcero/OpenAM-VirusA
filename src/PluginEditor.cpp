/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"

#include <algorithm>
#include <cmath>
#include <cstring>

using namespace virusa::ui;

namespace {

constexpr int kMinEditorW = 920;
constexpr int kMaxEditorW = 2760;
constexpr int kDefaultEditorW = 1440;
constexpr int kTooltipDelayMs = 520;
constexpr int kAuditionNote = 60;
constexpr int kAuditionVelocity = 104;
constexpr int kAuditionDurationMs = 450;

struct TopBarPalette {
    juce::Colour barBg;
    juce::Colour barLine;
    juce::Colour brandText;
    juce::Colour btnBg;
    juce::Colour btnActiveBg;
    juce::Colour btnText;
    juce::Colour btnActiveText;
    juce::Colour btnOutline;
    juce::Colour btnActiveOutline;
    juce::Colour pillBg;
    juce::Colour pillText;
    juce::Colour panicText;
    juce::Colour toastBg;
    juce::Colour tooltipBg;
    juce::Colour tooltipOutline;
};

TopBarPalette paletteForTheme(suite::UiTheme theme) {
    if (theme == suite::UiTheme::DarkGraphite) {
        const auto tb = suite::ToolbarTheme::forTheme(theme, col::crimsonMid);
        return { tb.bg, tb.border, tb.ink, tb.surface, col::crimsonMid, tb.muted, tb.ink,
                 tb.border, col::crimsonRim, juce::Colour(0xff111410), col::lcdCenter,
                 juce::Colour(0xffff9a8b), tb.bg.withAlpha(0.94f), tb.bg, tb.border };
    }
    if (theme == suite::UiTheme::HighContrast) {
        const auto tb = suite::ToolbarTheme::forTheme(theme, col::crimsonMid);
        return { tb.bg, tb.border, tb.ink, tb.surface, tb.accent, tb.ink, juce::Colours::black,
                 tb.border, tb.accent, juce::Colours::black, juce::Colour(0xffffff00),
                 juce::Colour(0xffff6655), juce::Colour(0xf8000000), juce::Colours::black, tb.border };
    }
    return { col::topBarBg, col::topBarLine, col::inkWhite, juce::Colour(0xff1b1d24), col::crimsonMid,
             col::inkSilver, col::inkWhite, juce::Colour(0xff2e323d), col::crimsonRim,
             juce::Colour(0xff141812), col::lcdCenter, juce::Colour(0xffff9a8b),
             juce::Colour(0xe814161c), juce::Colour(0xff15171c), juce::Colour(0xff3b3f4c) };
}

void setColourIfChanged(juce::Component& c, int colourId, juce::Colour desired) {
    if (!c.isColourSpecified(colourId) || c.findColour(colourId) != desired)
        c.setColour(colourId, desired);
}

bool hasActiveModal() {
    auto* m = juce::ModalComponentManager::getInstanceWithoutCreating();
    return m != nullptr && m->getNumModalComponents() > 0;
}

void clampSizeToDisplay(int& w, int& h, double ratio, const juce::Rectangle<int>& refBounds) {
    const auto& displays = juce::Desktop::getInstance().getDisplays();
    const auto* disp = refBounds.isEmpty() ? displays.getPrimaryDisplay()
                                           : displays.getDisplayForRect(refBounds);
    if (disp == nullptr)
        disp = displays.getPrimaryDisplay();
    if (disp == nullptr)
        return;
    const auto area = disp->userArea;
    if (area.getWidth() <= 0 || area.getHeight() <= 0)
        return;
    const int maxW = std::max(kMinEditorW, static_cast<int>(static_cast<double>(area.getWidth()) * 0.94));
    const int minH = juce::roundToInt(static_cast<double>(kMinEditorW) / ratio);
    const int maxH = std::max(minH, static_cast<int>(static_cast<double>(area.getHeight()) * 0.92));
    if (w > maxW) {
        w = maxW;
        h = juce::roundToInt(static_cast<double>(w) / ratio);
    }
    if (h > maxH) {
        h = maxH;
        w = std::max(kMinEditorW, juce::roundToInt(static_cast<double>(h) * ratio));
    }
}

bool isSupportedDropFile(const juce::String& path) {
    const auto ext = juce::File(path).getFileExtension().toLowerCase();
    return ext == ".zip" || ext == ".mid" || ext == ".smf" || ext == ".bin" || ext == ".rom" || ext == ".syx";
}

bool panelVisualsChanged(const OpenVirusAProcessor::UiSnapshotPod& a,
                         const OpenVirusAProcessor::UiSnapshotPod& b,
                         bool reducedMotion) noexcept {
    if (a.ledBits != b.ledBits || a.lcdDisplayOn != b.lcdDisplayOn ||
        a.heldNotesLo != b.heldNotesLo || a.heldNotesHi != b.heldNotesHi)
        return true;
    const float aLfo1 = virusa::ui::VirusAPanel::effectiveLfoLed(a.lfo1LedPwm, reducedMotion);
    const float bLfo1 = virusa::ui::VirusAPanel::effectiveLfoLed(b.lfo1LedPwm, reducedMotion);
    const float aLfo2 = virusa::ui::VirusAPanel::effectiveLfoLed(a.lfo2LedPwm, reducedMotion);
    const float bLfo2 = virusa::ui::VirusAPanel::effectiveLfoLed(b.lfo2LedPwm, reducedMotion);
    if (std::abs(aLfo1 - bLfo1) > 0.004f ||
        std::abs(aLfo2 - bLfo2) > 0.004f ||
        std::abs(a.pitchBend - b.pitchBend) > 0.002f ||
        std::abs(a.modWheel - b.modWheel) > 0.002f)
        return true;
    return std::memcmp(a.lcdRaw0, b.lcdRaw0, 16) != 0 ||
           std::memcmp(a.lcdRaw1, b.lcdRaw1, 16) != 0 ||
           std::memcmp(a.lcdCgram, b.lcdCgram, 64) != 0;
}

bool siliconVisualsChanged(const OpenVirusAProcessor::UiSnapshotPod& a,
                           const OpenVirusAProcessor::UiSnapshotPod& b) noexcept {
    return a.essiFrames != b.essiFrames || a.dspPc != b.dspPc || a.mcuPc != b.mcuPc ||
           a.romValid != b.romValid || a.romOfficial != b.romOfficial || a.romCrc32 != b.romCrc32 ||
           std::abs(a.peakOut2L - b.peakOut2L) > 0.01f ||
           std::abs(a.peakOut2R - b.peakOut2R) > 0.01f ||
           std::abs(a.peakOut3L - b.peakOut3L) > 0.01f ||
           std::abs(a.peakOut3R - b.peakOut3R) > 0.01f ||
           std::abs(a.cpuLoadPct - b.cpuLoadPct) > 0.05f ||
           std::strncmp(a.romLabel, b.romLabel, sizeof(a.romLabel)) != 0;
}

} // namespace

OpenVirusAEditor::OpenVirusAEditor(OpenVirusAProcessor& proc)
    : AudioProcessorEditor(proc),
      proc_(proc),
      panel_(proc, look_),
      deepDrawer_(proc, look_),
      siliconDrawer_(look_) {
    setLookAndFeel(&look_);
    setTitle("OpenAM-VirusA");
    setDescription("Hardware-emulated Virus A Keyboard (OS 2.80)");
    setWantsKeyboardFocus(true);

    addAndMakeVisible(panel_);
    addChildComponent(deepDrawer_);
    addChildComponent(siliconDrawer_);
    configureTopBar();

    drawerMode_ = proc_.deepEditOpen.load(std::memory_order_relaxed) ? 1
                : (proc_.siliconOpen.load(std::memory_order_relaxed) ? 2 : 0);
    deepDrawer_.setVisible(drawerMode_ == 1);
    siliconDrawer_.setVisible(drawerMode_ == 2);

    setResizable(true, true);
    updateConstrainerForDrawer();

    const int baseH = kHeroH + (drawerMode_ != 0 ? kDrawerH : 0);
    const double ratio = static_cast<double>(kCanvasW) / static_cast<double>(baseH);
    int initW = proc_.savedEditorWidth();
    const int savedH = proc_.savedEditorHeight();
    if (initW <= 0 && savedH > 0)
        initW = juce::roundToInt(static_cast<double>(savedH) * ratio);
    if (initW <= 0)
        initW = kDefaultEditorW; // ~0.78x of canonical 1840x760 panoramic hero
    initW = std::clamp(initW, kMinEditorW, kMaxEditorW);
    int initH = juce::roundToInt(static_cast<double>(initW) / ratio);
    clampSizeToDisplay(initW, initH, ratio, {});

    suppressingSizeSave_ = true;
    setSize(initW, initH);
    suppressingSizeSave_ = false;

    applyUiPreferences(proc_.getExtendedSettings());
    lastSnap_ = proc_.getUiSnapshot();
    panel_.setSnapshot(lastSnap_);
    if (drawerMode_ == 2)
        siliconDrawer_.setSnapshot(lastSnap_);
    updateTopBarState();

    startTimerHz(30);
}

OpenVirusAEditor::~OpenVirusAEditor() {
    stopTimer();
    stopAutoAudition();
    juce::PopupMenu::dismissAllActiveMenus();
    activeChooser_.reset();
    browserOverlay_.reset();
    settingsOverlay_.reset();
    tooltipWindow_.reset();
    panel_.releaseAllPerformanceInputs();
    setLookAndFeel(nullptr);
}

void OpenVirusAEditor::applyUiPreferences(const suite::ExtendedSettings& settings) {
    panel_.setQwertyEnabled(settings.qwertyCaptureEnabled);
    panel_.setScrollWheelEnabled(settings.scrollWheelEnabled);
    deepDrawer_.setScrollWheelEnabled(settings.scrollWheelEnabled);
    prevBtn_.scrollWheelEnabled = settings.scrollWheelEnabled;
    nextBtn_.scrollWheelEnabled = settings.scrollWheelEnabled;
    patchPill_.scrollWheelEnabled = settings.scrollWheelEnabled;
    reducedMotion_ = settings.reducedMotion;
    panel_.setReducedMotion(settings.reducedMotion);
    if (settings.tooltipsEnabled && tooltipWindow_ == nullptr)
        tooltipWindow_ = std::make_unique<juce::TooltipWindow>(this, kTooltipDelayMs);
    if (!settings.tooltipsEnabled)
        tooltipWindow_.reset();

    const auto toolbarTheme = suite::ToolbarTheme::forTheme(settings.theme, col::crimsonMid);
    if (browserOverlay_ != nullptr)
        browserOverlay_->setTheme(toolbarTheme);
    if (settingsOverlay_ != nullptr)
        settingsOverlay_->setTheme(toolbarTheme);
    if (settings.theme != uiTheme_) {
        uiTheme_ = settings.theme;
        applyTopBarTheme();
        repaint();
    }
}

void OpenVirusAEditor::applyTopBarTheme() {
    for (size_t i = 0; i < bankBtns_.size(); ++i)
        styleBarButton(bankBtns_[i], bankBtns_[i].getButtonText(), bankBtns_[i].getTooltip(),
                       static_cast<int>(i) == lastBankUi_);
    juce::TextButton* const buttons[] = {
        &prevBtn_, &nextBtn_, &patchPill_, &loadRomBtn_, &importSyxBtn_, &saveSyxBtn_,
        &demoBtn_, &abBtn_, &undoBtn_, &redoBtn_, &settingsBtn_, &panicBtn_
    };
    for (auto* b : buttons)
        styleBarButton(*b, b->getButtonText(), b->getTooltip(), false);
    styleBarButton(deepBtn_, deepBtn_.getButtonText(), deepBtn_.getTooltip(), drawerMode_ == 1);
    styleBarButton(siliconBtn_, siliconBtn_.getButtonText(), siliconBtn_.getTooltip(), drawerMode_ == 2);

    const auto pal = paletteForTheme(uiTheme_);
    setColourIfChanged(patchPill_, juce::TextButton::buttonColourId, pal.pillBg);
    setColourIfChanged(patchPill_, juce::TextButton::textColourOffId, pal.pillText);
    setColourIfChanged(panicBtn_, juce::TextButton::textColourOffId, pal.panicText);
    look_.setColour(juce::TooltipWindow::backgroundColourId, pal.tooltipBg);
    look_.setColour(juce::TooltipWindow::textColourId, pal.brandText);
    look_.setColour(juce::TooltipWindow::outlineColourId, pal.tooltipOutline);
}

void OpenVirusAEditor::styleBarButton(juce::TextButton& b, const juce::String& text,
                                      const juce::String& tip, bool active) {
    if (b.getButtonText() != text)
        b.setButtonText(text);
    if (b.getTooltip() != tip)
        b.setTooltip(tip);
    b.setWantsKeyboardFocus(false);
    b.setConnectedEdges(0);
    const auto pal = paletteForTheme(uiTheme_);
    setColourIfChanged(b, juce::TextButton::buttonColourId, active ? pal.btnActiveBg : pal.btnBg);
    setColourIfChanged(b, juce::TextButton::buttonOnColourId, pal.btnActiveBg);
    setColourIfChanged(b, juce::TextButton::textColourOffId, active ? pal.btnActiveText : pal.btnText);
    setColourIfChanged(b, juce::TextButton::textColourOnId, pal.btnActiveText);
    setColourIfChanged(b, juce::ComboBox::outlineColourId, active ? pal.btnActiveOutline : pal.btnOutline);
}

void OpenVirusAEditor::configureTopBar() {
    static constexpr const char* kBankTxt[5] = { "A", "B", "C", "D", "M" };
    static constexpr const char* kBankTip[5] = { "RAM Bank A", "RAM Bank B", "ROM Bank C", "ROM Bank D", "Multi Bank" };
    for (size_t i = 0; i < bankBtns_.size(); ++i) {
        styleBarButton(bankBtns_[i], kBankTxt[i], kBankTip[i]);
        bankBtns_[i].onClick = [this, bank = static_cast<int>(i)]() {
            proc_.uiSelectBankProgram(bank, proc_.currentProgram.load(std::memory_order_relaxed));
        };
        addAndMakeVisible(bankBtns_[i]);
    }

    styleBarButton(prevBtn_, "<", "Previous patch");
    styleBarButton(nextBtn_, ">", "Next patch");
    prevBtn_.setTitle("Previous Patch");
    nextBtn_.setTitle("Next Patch");
    prevBtn_.setRepeatSpeed(320, 80);
    nextBtn_.setRepeatSpeed(320, 80);
    prevBtn_.onClick = [this]() { stepProgram(-1); };
    nextBtn_.onClick = [this]() { stepProgram(1); };
    prevBtn_.onWheel = [this](int d) { stepProgram(-d); };
    nextBtn_.onWheel = [this](int d) { stepProgram(-d); };
    addAndMakeVisible(prevBtn_);
    addAndMakeVisible(nextBtn_);

    styleBarButton(patchPill_, "[A000] BA Air4Lfe", "Open Patch Browser (512 Singles + 128 Multi + User)");
    patchPill_.setColour(juce::TextButton::buttonColourId, juce::Colour(0xff141812));
    patchPill_.setColour(juce::TextButton::textColourOffId, col::lcdCenter);
    patchPill_.onClick = [this]() { togglePatchBrowser(); };
    patchPill_.onWheel = [this](int d) { stepProgram(-d); };
    addAndMakeVisible(patchPill_);

    styleBarButton(loadRomBtn_, "ROM", "Load Virus A OS 2.80 .zip / .mid / .bin ROM");
    loadRomBtn_.onClick = [this]() { promptLoadRom(); };
    addAndMakeVisible(loadRomBtn_);

    styleBarButton(importSyxBtn_, "IMP", "Import Virus A .syx patch or bank");
    importSyxBtn_.onClick = [this]() { promptImportSysex(); };
    addAndMakeVisible(importSyxBtn_);

    styleBarButton(saveSyxBtn_, "SYX", "Export current Single patch as 267-byte .syx");
    saveSyxBtn_.onClick = [this]() { promptExportSysex(); };
    addAndMakeVisible(saveSyxBtn_);

    styleBarButton(demoBtn_, "DEMO", "Play authentic OS 2.80 built-in Demo Song");
    demoBtn_.onClick = [this]() { proc_.uiTriggerDemoSong(); };
    addAndMakeVisible(demoBtn_);

    styleBarButton(abBtn_, "A/B", "Switch between A and B comparison slots");
    abBtn_.onClick = [this]() {
        proc_.selectAbSlot(1 - proc_.abActiveSlot());
        updateTopBarState();
    };
    addAndMakeVisible(abBtn_);

    styleBarButton(undoBtn_, "UNDO", "Undo last patch edit");
    undoBtn_.setEnabled(false);
    undoBtn_.onClick = [this]() { (void)proc_.performUndo(); updateTopBarState(); };
    addAndMakeVisible(undoBtn_);

    styleBarButton(redoBtn_, "REDO", "Redo last patch edit");
    redoBtn_.setEnabled(false);
    redoBtn_.onClick = [this]() { (void)proc_.performRedo(); updateTopBarState(); };
    addAndMakeVisible(redoBtn_);

    styleBarButton(deepBtn_, "DEEP EDIT", "Toggle OS 2.80 Deep Parameter & 16-Part Multi drawer");
    deepBtn_.onClick = [this]() { setDrawerMode(drawerMode_ == 1 ? 0 : 1); };
    addAndMakeVisible(deepBtn_);

    styleBarButton(siliconBtn_, "SILICON", "Toggle DSP56303 / SAB 80C535 telemetry & scope drawer");
    siliconBtn_.onClick = [this]() { setDrawerMode(drawerMode_ == 2 ? 0 : 2); };
    addAndMakeVisible(siliconBtn_);

    styleBarButton(settingsBtn_, "SETTINGS", "Audio, MIDI, Tuning, Post-FX & ROM Settings");
    settingsBtn_.onClick = [this]() { toggleSettingsDialog(); };
    addAndMakeVisible(settingsBtn_);

    styleBarButton(panicBtn_, "PANIC", "All Notes Off & reset controllers (Esc)");
    panicBtn_.setColour(juce::TextButton::textColourOffId, juce::Colour(0xffff9a8b));
    panicBtn_.onClick = [this]() {
        stopAutoAudition();
        panel_.releaseAllPerformanceInputs();
        proc_.uiPanic();
    };
    addAndMakeVisible(panicBtn_);
}

void OpenVirusAEditor::updateConstrainerForDrawer() {
    const int baseH = kHeroH + (drawerMode_ != 0 ? kDrawerH : 0);
    const double ratio = static_cast<double>(kCanvasW) / static_cast<double>(baseH);
    const int minH = juce::roundToInt(static_cast<double>(kMinEditorW) / ratio);
    const int maxH = juce::roundToInt(static_cast<double>(kMaxEditorW) / ratio);
    setResizeLimits(kMinEditorW, minH, kMaxEditorW, maxH);
    if (auto* c = getConstrainer())
        c->setFixedAspectRatio(ratio);
}

void OpenVirusAEditor::setDrawerMode(int mode, bool resizeWindow) {
    const int clamped = std::clamp(mode, 0, 2);
    drawerMode_ = clamped;
    proc_.deepEditOpen.store(clamped == 1, std::memory_order_relaxed);
    proc_.siliconOpen.store(clamped == 2, std::memory_order_relaxed);
    deepDrawer_.setVisible(clamped == 1);
    siliconDrawer_.setVisible(clamped == 2);
    if (clamped == 2)
        siliconDrawer_.setSnapshot(lastSnap_);
    updateConstrainerForDrawer();
    if (resizeWindow && getWidth() > 0) {
        const int baseH = kHeroH + (clamped != 0 ? kDrawerH : 0);
        const double ratio = static_cast<double>(kCanvasW) / static_cast<double>(baseH);
        int nextW = std::clamp(getWidth(), kMinEditorW, kMaxEditorW);
        int nextH = juce::roundToInt(static_cast<double>(nextW) / ratio);
        clampSizeToDisplay(nextW, nextH, ratio, isShowing() ? getScreenBounds() : juce::Rectangle<int>());
        setSize(nextW, nextH);
    }
    if (!resizeWindow)
        resized();
    updateTopBarState();
}

void OpenVirusAEditor::resized() {
    const int w = getWidth();
    const int h = getHeight();
    if (w <= 0 || h <= 0)
        return;
    const auto content = getLocalBounds().withTrimmedBottom(kFooterH);
    const int contentH = std::max(1, content.getHeight());
    const int contentBaseH = kTopBarH + kPanelH + (drawerMode_ != 0 ? kDrawerH : 0);
    const float sy = static_cast<float>(contentH) / static_cast<float>(contentBaseH);
    const int barH = std::max(26, juce::roundToInt(static_cast<float>(kTopBarH) * sy));
    const int panelH = juce::roundToInt(static_cast<float>(kPanelH) * sy);

    const int effectivePanelH = (drawerMode_ == 0) ? (contentH - barH) : panelH;
    panel_.setBounds(0, barH, w, std::max(0, effectivePanelH));
    const int drY = barH + panelH;
    const int drH = std::max(0, contentH - drY);
    deepDrawer_.setBounds(0, drY, w, drH);
    siliconDrawer_.setBounds(0, drY, w, drH);

    // Lay out slim top bar buttons cleanly across width `w`.
    const int padY = std::max(3, (barH - 22) / 2);
    const int bh = std::max(18, barH - padY * 2);
    const float sc = static_cast<float>(w) / static_cast<float>(kCanvasW);
    auto sx = [sc](int px) { return std::max(18, juce::roundToInt(static_cast<float>(px) * sc)); };
    const int gap = std::max(2, juce::roundToInt(4.0f * sc));

    int x = sx(184);
    for (auto& b : bankBtns_) {
        b.setBounds(x, padY, sx(28), bh);
        x += sx(28) + gap;
    }
    x += gap * 2;
    prevBtn_.setBounds(x, padY, sx(28), bh); x += sx(28) + gap;
    patchPill_.setBounds(x, padY, sx(250), bh); x += sx(250) + gap;
    nextBtn_.setBounds(x, padY, sx(28), bh); x += sx(28) + gap * 3;

    // Right-aligned utility cluster.
    int rx = w - sx(14);
    const int meterW = sx(74);
    rx -= meterW;
    meterRect_ = { rx, padY + 3, meterW, std::max(10, bh - 6) };
    rx -= gap * 2;

    auto placeRight = [&](juce::TextButton& b, int baseW) {
        const int bw = sx(baseW);
        rx -= bw;
        b.setBounds(rx, padY, bw, bh);
        rx -= gap;
    };
    placeRight(panicBtn_, 64);
    placeRight(settingsBtn_, 82);
    rx -= gap;
    placeRight(siliconBtn_, 76);
    placeRight(deepBtn_, 88);
    rx -= gap * 2;
    placeRight(redoBtn_, 54);
    placeRight(undoBtn_, 54);
    placeRight(abBtn_, 46);
    rx -= gap * 2;
    placeRight(demoBtn_, 56);
    placeRight(saveSyxBtn_, 48);
    placeRight(importSyxBtn_, 48);
    placeRight(loadRomBtn_, 48);

    if (browserOverlay_ != nullptr && browserOverlay_->isVisible())
        browserOverlay_->setBounds(content.withTrimmedTop(barH).reduced(18, 12));
    if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible())
        settingsOverlay_->setBounds(content.withTrimmedTop(barH).reduced(36, 18));

    if (!suppressingSizeSave_ && w >= kMinEditorW)
        proc_.setSavedEditorSize(w, h);
}

void OpenVirusAEditor::paint(juce::Graphics& g) {
    const int contentH = std::max(1, getHeight() - kFooterH);
    const int contentBaseH = kTopBarH + kPanelH + (drawerMode_ != 0 ? kDrawerH : 0);
    const int barH = std::max(26, juce::roundToInt(static_cast<float>(contentH) * static_cast<float>(kTopBarH) / static_cast<float>(contentBaseH)));
    const auto pal = paletteForTheme(uiTheme_);

    g.setColour(pal.barBg);
    g.fillRect(0, 0, getWidth(), barH);
    g.setColour(juce::Colours::white.withAlpha(0.06f));
    g.fillRect(0, 0, getWidth(), 1);
    g.setColour(pal.barLine);
    g.fillRect(0, barH - 1, getWidth(), 1);

    // Subtle studio brand pill on far left of top bar.
    const float cy = static_cast<float>(barH) * 0.5f;
    g.setColour(pal.btnActiveBg);
    g.fillEllipse(14.0f, cy - 4.0f, 8.0f, 8.0f);
    g.setColour(pal.brandText);
    g.setFont(look_.fontSemi(std::clamp(static_cast<float>(barH) * 0.42f, 11.0f, 14.5f), 0.08f));
    g.drawText("OpenAM-VirusA", juce::Rectangle<int>(28, 0, 148, barH),
               juce::Justification::centredLeft, false);

    // Compact stereo OUT 1 peak meter on far right.
    if (!meterRect_.isEmpty()) {
        const auto mf = meterRect_.toFloat();
        const float mh = (mf.getHeight() - 2.0f) * 0.5f;
        auto drawCh = [&](float y, float lvl) {
            const float v = std::clamp(lvl, 0.0f, 1.0f);
            g.setColour(juce::Colour(0xff090a0d));
            g.fillRoundedRectangle(mf.getX(), y, mf.getWidth(), mh, 1.5f);
            if (v > 0.005f) {
                g.setColour(v > 0.90f ? col::crimsonRim : (v > 0.70f ? col::ledAura : col::lcdMid));
                g.fillRoundedRectangle(mf.getX() + 1.0f, y + 0.5f, (mf.getWidth() - 2.0f) * v, std::max(1.5f, mh - 1.0f), 1.0f);
            }
        };
        drawCh(mf.getY(), lastSnap_.peakOut1L);
        drawCh(mf.getY() + mh + 2.0f, lastSnap_.peakOut1R);
    }

    const auto footer = getLocalBounds().removeFromBottom(kFooterH);
    g.setColour(pal.barBg);
    g.fillRect(footer);
    g.setColour(pal.barLine);
    g.fillRect(footer.getX(), footer.getY(), footer.getWidth(), 1);
    if (proc_.midiCc().isLearning()) {
        g.setColour(juce::Colour(0xFFFFB347u));
        g.setFont(look_.fontSemi(11.5f, 0.04f));
        g.drawText("MIDI LEARN: " + proc_.midiCc().learningDisplayName()
                       + " - move any MIDI CC (Esc or click banner to cancel)",
                   footer.reduced(10, 1).withTrimmedRight(80),
                   juce::Justification::centredLeft, true);
    }
    g.setColour(pal.btnText.withAlpha(0.8f));
    g.setFont(look_.fontMono(11.0f));
    g.drawText("v" JucePlugin_VersionString,
               footer.reduced(8, 1).withTrimmedRight(18),
               juce::Justification::centredRight, false);
}

void OpenVirusAEditor::paintOverChildren(juce::Graphics& g) {
    if (lastSnap_.statusToast[0] == '\0')
        return;
    const juce::String msg(lastSnap_.statusToast);
    const auto f = look_.fontSemi(12.0f, 0.04f);
    const int tw = std::clamp(static_cast<int>(msg.length()) * 7 + 28, 160, 420);
    const auto r = juce::Rectangle<float>(static_cast<float>(tw), 26.0f)
                       .withCentre({ static_cast<float>(getWidth()) * 0.5f, 52.0f });
    const auto pal = paletteForTheme(uiTheme_);
    g.setColour(pal.toastBg);
    g.fillRoundedRectangle(r, 5.0f);
    g.setColour(pal.btnActiveBg);
    g.drawRoundedRectangle(r, 5.0f, 1.2f);
    g.setColour(pal.brandText);
    g.setFont(f);
    g.drawText(msg, r.toNearestInt(), juce::Justification::centred, false);
}

void OpenVirusAEditor::updateTopBarState() {
    const int bank = std::clamp(proc_.currentBank.load(std::memory_order_relaxed), 0, 4);
    const int prog = std::clamp(proc_.currentProgram.load(std::memory_order_relaxed), 0, 127);
    const bool dirty = proc_.isPatchDirty();
    const int ab = proc_.abActiveSlot();
    const bool canU = proc_.canUndo();
    const bool canR = proc_.canRedo();

    const bool bankChanged = (bank != lastBankUi_);
    if (bankChanged) {
        for (size_t i = 0; i < bankBtns_.size(); ++i)
            styleBarButton(bankBtns_[i], bankBtns_[i].getButtonText(), bankBtns_[i].getTooltip(),
                           static_cast<int>(i) == bank);
        saveSyxBtn_.setTooltip(bank == 4
            ? "Export active Single edit buffer as 267-byte .syx"
            : "Export current Single patch as 267-byte .syx");
        lastBankUi_ = bank;
    }
    const bool nameChanged = (lastSnap_.booted != lastBootedUi_) ||
                             (std::memcmp(lastPatchName_.data(), lastSnap_.editBuffer + 240, lastPatchName_.size()) != 0) ||
                             (std::memcmp(lastMultiName_.data(), lastSnap_.multiName, lastMultiName_.size()) != 0);
    if (bankChanged || prog != lastProgUi_ || dirty != lastDirtyUi_ || lastProgUi_ < 0 || nameChanged) {
        const auto name = proc_.currentPatchDisplayName() + (dirty ? " *" : "");
        if (patchPill_.getButtonText() != name)
            patchPill_.setButtonText(name);
        lastProgUi_ = prog;
        lastDirtyUi_ = dirty;
        lastBootedUi_ = lastSnap_.booted;
        std::memcpy(lastPatchName_.data(), lastSnap_.editBuffer + 240, lastPatchName_.size());
        std::memcpy(lastMultiName_.data(), lastSnap_.multiName, lastMultiName_.size());
    }
    if (ab != lastAbSlot_) {
        abBtn_.setButtonText(ab == 0 ? "A | b" : "a | B");
        lastAbSlot_ = ab;
    }
    if (canU != lastCanUndo_) {
        undoBtn_.setEnabled(canU);
        lastCanUndo_ = canU;
    }
    if (canR != lastCanRedo_) {
        redoBtn_.setEnabled(canR);
        lastCanRedo_ = canR;
    }
    if (drawerMode_ != lastDrawerModeUi_) {
        styleBarButton(deepBtn_, "DEEP EDIT", deepBtn_.getTooltip(), drawerMode_ == 1);
        styleBarButton(siliconBtn_, "SILICON", siliconBtn_.getTooltip(), drawerMode_ == 2);
        lastDrawerModeUi_ = drawerMode_;
    }
}

bool OpenVirusAEditor::hasActiveOverlayOrModal() const {
    if (browserOverlay_ != nullptr && browserOverlay_->isVisible())
        return true;
    if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible())
        return true;
    return hasActiveModal();
}

void OpenVirusAEditor::triggerAutoAudition() {
    if (auditionNoteActive_)
        proc_.uiNoteOff(kAuditionNote);
    const uint64_t gen = ++auditionGen_;
    auditionNoteActive_ = true;
    proc_.uiNoteOn(kAuditionNote, kAuditionVelocity);

    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    juce::Timer::callAfterDelay(kAuditionDurationMs, [safe, gen]() {
        if (safe == nullptr || safe->auditionGen_ != gen || !safe->auditionNoteActive_)
            return;
        safe->auditionNoteActive_ = false;
        safe->proc_.uiNoteOff(kAuditionNote);
    });
}

void OpenVirusAEditor::stopAutoAudition() {
    ++auditionGen_;
    if (!auditionNoteActive_)
        return;
    auditionNoteActive_ = false;
    proc_.uiNoteOff(kAuditionNote);
}

void OpenVirusAEditor::timerCallback() {
    if (!hasActiveOverlayOrModal()) {
        panel_.pollLiveQwerty();
    }
    if (hasActiveOverlayOrModal()) {
        panel_.syncQwertyKeys([](int code) { return juce::KeyPress::isKeyCurrentlyDown(code); },
                              juce::ModifierKeys(juce::ModifierKeys::commandModifier));
    }

    const auto snap = proc_.getUiSnapshot();
    const bool panelChanged = panelVisualsChanged(lastSnap_, snap, reducedMotion_);
    const bool meterChanged = (std::abs(lastPaintedOut1L_ - snap.peakOut1L) > 0.01f ||
                               std::abs(lastPaintedOut1R_ - snap.peakOut1R) > 0.01f ||
                               (snap.peakOut1L == 0.0f && lastPaintedOut1L_ != 0.0f) ||
                               (snap.peakOut1R == 0.0f && lastPaintedOut1R_ != 0.0f));
    const bool toastChanged = (std::strncmp(lastSnap_.statusToast, snap.statusToast, sizeof(snap.statusToast)) != 0);
    const bool nameChanged = (std::memcmp(lastSnap_.editBuffer + 240, snap.editBuffer + 240, lastPatchName_.size()) != 0) ||
                             (std::memcmp(lastSnap_.multiName, snap.multiName, lastMultiName_.size()) != 0);
    const bool metaChanged = (lastSnap_.currentBank != snap.currentBank ||
                              lastSnap_.currentProgram != snap.currentProgram ||
                              lastSnap_.booted != snap.booted ||
                              lastSnap_.unknownOps != snap.unknownOps);
    const uint32_t ccRev = proc_.midiCc().revision();
    const bool ccChanged = (ccRev != lastMidiCcRev_);
    if (ccChanged) {
        lastMidiCcRev_ = ccRev;
        repaint(getLocalBounds().removeFromBottom(kFooterH));
    }
    const bool multiPartsChanged = (lastSnap_.hasMultiParts != snap.hasMultiParts) ||
                                   (std::memcmp(lastSnap_.multiPartVol, snap.multiPartVol, sizeof(snap.multiPartVol)) != 0) ||
                                   (std::memcmp(lastSnap_.multiPartPan, snap.multiPartPan, sizeof(snap.multiPartPan)) != 0);
    const bool editChanged = (drawerMode_ == 1) &&
                             (ccChanged || multiPartsChanged ||
                              std::memcmp(lastSnap_.editBuffer, snap.editBuffer, sizeof(snap.editBuffer)) != 0 ||
                              std::memcmp(lastSnap_.globalBuffer, snap.globalBuffer, sizeof(snap.globalBuffer)) != 0 ||
                              lastSnap_.multiPart0OutSel != snap.multiPart0OutSel);
    const bool siliconChanged = (drawerMode_ == 2) &&
                                (panelChanged || metaChanged || siliconVisualsChanged(lastSnap_, snap));
    if (panelChanged || meterChanged || toastChanged || nameChanged || metaChanged || editChanged || siliconChanged) {
        lastSnap_ = snap;
        if (panelChanged)
            panel_.setSnapshot(snap);
        if (siliconChanged)
            siliconDrawer_.setSnapshot(snap);
        if (drawerMode_ == 1 && (editChanged || metaChanged))
            deepDrawer_.refreshValues();
        if (meterChanged || toastChanged) {
            lastPaintedOut1L_ = snap.peakOut1L;
            lastPaintedOut1R_ = snap.peakOut1R;
        }
        if (meterChanged)
            repaint(meterRect_.expanded(2));
        if (toastChanged)
            repaint();
    }
    panel_.refreshKnobVisuals();
    updateTopBarState();
}

void OpenVirusAEditor::stepProgram(int delta) {
    const int bank = std::clamp(proc_.currentBank.load(std::memory_order_relaxed), 0, 4);
    const int prog = (proc_.currentProgram.load(std::memory_order_relaxed) + delta + 128) % 128;
    proc_.uiSelectBankProgram(bank, prog);
}

void OpenVirusAEditor::mouseMove(const juce::MouseEvent& e) {
    const bool overMeter = !meterRect_.isEmpty() && meterRect_.contains(e.getPosition());
    if (overMeter == hoverMeter_)
        return;
    hoverMeter_ = overMeter;
    setTooltip(hoverMeter_
                   ? (lastSnap_.clipped ? "Main Stereo Output Meter (CLIPPED)" : "Main Stereo Output Meter")
                   : juce::String{});
}

void OpenVirusAEditor::mouseExit(const juce::MouseEvent&) {
    if (!hoverMeter_)
        return;
    hoverMeter_ = false;
    setTooltip({});
}

void OpenVirusAEditor::focusLost(FocusChangeType) {
    if (!hasKeyboardFocus(true))
        panel_.releaseAllPerformanceInputs();
}

bool OpenVirusAEditor::keyPressed(const juce::KeyPress& key) {
    if (key == juce::KeyPress::escapeKey) {
        if (hasActiveModal())
            return false;
        if (proc_.midiCc().isLearning()) {
            proc_.midiCc().cancelLearn();
            return true;
        }
        if (browserOverlay_ != nullptr && browserOverlay_->isVisible()) {
            stopAutoAudition();
            panel_.releaseAllPerformanceInputs();
            browserOverlay_->setVisible(false);
            if (isShowing())
                grabKeyboardFocus();
            return true;
        }
        if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible()) {
            panel_.releaseAllPerformanceInputs();
            settingsOverlay_->setVisible(false);
            if (isShowing())
                grabKeyboardFocus();
            return true;
        }
        stopAutoAudition();
        panel_.releaseAllPerformanceInputs();
        proc_.uiPanic();
        return true;
    }
    if (isTextEditorFocused() || hasActiveOverlayOrModal())
        return false;
    const auto mods = key.getModifiers();
    const int code = key.getKeyCode();
    if (mods.isCommandDown() && !mods.isAltDown() && (code == 'Z' || code == 'z')) {
        const bool ok = mods.isShiftDown() ? proc_.performRedo() : proc_.performUndo();
        if (ok)
            updateTopBarState();
        return ok;
    }
    return panel_.keyPressed(key);
}

bool OpenVirusAEditor::isInterestedInFileDrag(const juce::StringArray& files) {
    for (const auto& f : files) {
        if (isSupportedDropFile(f))
            return true;
    }
    return false;
}

void OpenVirusAEditor::filesDropped(const juce::StringArray& files, int, int) {
    bool updated = false;
    for (const auto& path : files) {
        const juce::File f(path);
        const auto ext = f.getFileExtension().toLowerCase();
        if (ext == ".syx") {
            if (proc_.importSysexFromFile(f))
                updated = true;
            continue;
        }
        if (ext == ".zip" || ext == ".mid" || ext == ".smf" || ext == ".bin" || ext == ".rom") {
            if (proc_.loadRomFromFile(f, true))
                updated = true;
            break;
        }
    }
    if (updated) {
        if (browserOverlay_ != nullptr)
            browserOverlay_->reload();
        updateTopBarState();
    }
}

void OpenVirusAEditor::togglePatchBrowser() {
    if (settingsOverlay_ != nullptr)
        settingsOverlay_->setVisible(false);
    if (browserOverlay_ != nullptr && browserOverlay_->isVisible()) {
        stopAutoAudition();
        panel_.releaseAllPerformanceInputs();
        browserOverlay_->setVisible(false);
        if (isShowing())
            grabKeyboardFocus();
        return;
    }
    panel_.releaseAllPerformanceInputs();
    proc_.rebuildPatchManagerBanks();
    suite::PatchBrowserComponent::Callbacks cb;
    cb.onLoadPatch = [this](const suite::PatchRecord& rec) { (void)proc_.loadPatchRecord(rec); };
    cb.onAutoAudition = [this]() { triggerAutoAudition(); };
    cb.onStopAudition = [this]() { stopAutoAudition(); };
    cb.onSavePatch = [this](const juce::String& name, const juce::String& category) {
        const auto selBank = (browserOverlay_ != nullptr) ? browserOverlay_->selectedBankId() : juce::String();
        const auto bankId = selBank.startsWith("user_") ? selBank : juce::String("user_User");
        if (proc_.saveCurrentPatchToUserBank(name, bankId, category) && browserOverlay_ != nullptr)
            browserOverlay_->reload();
    };
    cb.onSavePatchAs = cb.onSavePatch;
    cb.onRevertPatch = [this]() { proc_.revertToSavedPatch(); };
    cb.onInitPatch = [this]() { proc_.initCurrentPatch(); };
    cb.onMutatePatch = [this](float amt) { proc_.mutateCurrentPatch(amt); };
    cb.onCopyPatch = [this]() { proc_.copyPatchToClipboard(); };
    cb.onPastePatch = [this]() { (void)proc_.pastePatchFromClipboard(); };
    cb.onImportFiles = [this]() { promptImportSysex(); };
    cb.onExportSyx = [this]() { promptExportSysex(); };
    cb.onExportZip = [this]() { promptExportZip(); };
    cb.onCreateUserBank = [this](const juce::String& n) { (void)proc_.createUserPatchBank(n); };
    cb.onRenameUserBank = [this](const juce::String& id, const juce::String& n) { (void)proc_.renameUserPatchBank(id, n); };
    cb.onDuplicateUserBank = [this](const juce::String& id) { (void)proc_.duplicateUserPatchBank(id); };
    cb.onDeleteUserBank = [this](const juce::String& id) { (void)proc_.deleteUserPatchBank(id); };
    cb.onRescan = [this]() { proc_.rebuildPatchManagerBanks(); };
    cb.onClose = [this]() {
        stopAutoAudition();
        panel_.releaseAllPerformanceInputs();
        if (browserOverlay_ != nullptr)
            browserOverlay_->setVisible(false);
        if (isShowing())
            grabKeyboardFocus();
    };

    browserOverlay_ = std::make_unique<suite::PatchBrowserComponent>(proc_.patchManager(), std::move(cb));
    browserOverlay_->setWantsKeyboardFocus(true);
    browserOverlay_->setTheme(suite::ToolbarTheme::forTheme(uiTheme_, col::crimsonMid));
    addAndMakeVisible(*browserOverlay_);
    resized();
    browserOverlay_->toFront(true);
}

void OpenVirusAEditor::toggleSettingsDialog() {
    if (browserOverlay_ != nullptr && browserOverlay_->isVisible()) {
        stopAutoAudition();
        browserOverlay_->setVisible(false);
    }
    if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible()) {
        settingsOverlay_->setVisible(false);
        if (isShowing())
            grabKeyboardFocus();
        return;
    }
    panel_.releaseAllPerformanceInputs();
    auto hw = proc_.buildHardwareRomInfo();
    hw.onBrowseRom = [this]() { promptLoadRom(); };
    hw.onBackupNvram = [this]() { promptBackupNvram(); };
    hw.onRestoreNvram = [this]() { promptRestoreNvram(); };

    suite::ExtendedSettingsDialog::Callbacks cb;
    cb.onSettingsChanged = [this](const suite::ExtendedSettings& next) {
        proc_.applyExtendedSettings(next);
        applyUiPreferences(next);
    };
    cb.onSaveDefaults = [this]() { proc_.getExtendedSettings().saveDefaults("OpenAM-VirusA"); };
    cb.onSaveCcProfile = [this](const juce::File& file) {
        const auto dest = file.hasFileExtension(".oamcc") ? file : file.withFileExtension(".oamcc");
        const bool ok = proc_.midiCc().saveProfile(dest);
        proc_.setToastMessage(ok ? ("Saved CC profile: " + dest.getFileName()) : "Failed to save CC profile");
    };
    cb.onLoadCcProfile = [this](const juce::File& file) {
        const bool ok = proc_.midiCc().loadProfile(file);
        proc_.setToastMessage(ok ? ("Loaded CC profile: " + file.getFileName()) : "Failed to load CC profile");
    };
    cb.onClose = [this]() {
        if (settingsOverlay_ != nullptr)
            settingsOverlay_->setVisible(false);
        if (isShowing())
            grabKeyboardFocus();
    };

    settingsOverlay_ = std::make_unique<suite::ExtendedSettingsDialog>(
        proc_.getExtendedSettings(), &proc_.midiCc(), &proc_.mtsClient(), hw, std::move(cb), "OpenAM-VirusA");
    settingsOverlay_->setTheme(suite::ToolbarTheme::forTheme(uiTheme_, col::crimsonMid));
    addAndMakeVisible(*settingsOverlay_);
    resized();
    settingsOverlay_->toFront(true);
}

void OpenVirusAEditor::promptLoadRom() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Select Virus A OS 2.80 ROM (.zip / .mid / .bin)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory),
        "*.zip;*.mid;*.smf;*.bin;*.rom");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::openMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f.existsAsFile() && safe->proc_.loadRomFromFile(f, true)) {
                                        if (safe->browserOverlay_ != nullptr)
                                            safe->browserOverlay_->reload();
                                        safe->updateTopBarState();
                                    }
                                });
}

void OpenVirusAEditor::promptImportSysex() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Import Virus A SysEx (.syx)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory),
        "*.syx");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::openMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f.existsAsFile() && safe->proc_.importSysexFromFile(f)) {
                                        if (safe->browserOverlay_ != nullptr)
                                            safe->browserOverlay_->reload();
                                        safe->updateTopBarState();
                                    }
                                });
}

void OpenVirusAEditor::promptExportSysex() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Export Virus A Single Patch (.syx)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory).getChildFile("virusa-patch.syx"),
        "*.syx");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::saveMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f != juce::File())
                                        (void)safe->proc_.exportSingleSysex(f);
                                });
}

void OpenVirusAEditor::promptExportZip() {
    const auto selBank = (browserOverlay_ != nullptr) ? browserOverlay_->selectedBankId() : juce::String();
    const juce::String safeLeaf = selBank.startsWith("user_")
        ? juce::File::createLegalFileName(selBank.substring(5)).trim()
        : juce::String();
    const juce::String defaultName = safeLeaf.isNotEmpty() ? (safeLeaf + ".zip") : "virusa-bank.zip";
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Export Virus A Patch Bank (.zip)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory).getChildFile(defaultName),
        "*.zip");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::saveMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe, selBank](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    auto f = fc.getResult();
                                    if (f == juce::File())
                                        return;
                                    if (!f.hasFileExtension(".zip"))
                                        f = f.withFileExtension(".zip");
                                    (void)safe->proc_.exportPatchPackZip(f, selBank);
                                });
}

void OpenVirusAEditor::promptBackupNvram() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Save OpenAM-VirusA NVRAM Backup (.bin)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory).getChildFile("virusa-nvram.bin"),
        "*.bin");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::saveMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f != juce::File())
                                        (void)safe->proc_.exportNvramBackup(f);
                                });
}

void OpenVirusAEditor::promptRestoreNvram() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Restore OpenAM-VirusA NVRAM Backup (.bin)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory),
        "*.bin");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::openMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f.existsAsFile() && safe->proc_.importNvramBackup(f)) {
                                        if (safe->browserOverlay_ != nullptr)
                                            safe->browserOverlay_->reload();
                                        safe->updateTopBarState();
                                    }
                                });
}
