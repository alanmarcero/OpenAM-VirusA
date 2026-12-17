/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"

#include <algorithm>
#include <cmath>
#include <cstring>

using namespace virusa::ui;

namespace {

bool isSupportedDropFile(const juce::String& path) {
    const auto ext = juce::File(path).getFileExtension().toLowerCase();
    return ext == ".zip" || ext == ".mid" || ext == ".smf" || ext == ".bin" || ext == ".rom" || ext == ".syx";
}

bool snapshotVisualsChanged(const OpenVirusAProcessor::UiSnapshotPod& a,
                            const OpenVirusAProcessor::UiSnapshotPod& b) noexcept {
    if (a.ledBits != b.ledBits || a.lcdDisplayOn != b.lcdDisplayOn ||
        a.heldNotesLo != b.heldNotesLo || a.heldNotesHi != b.heldNotesHi ||
        a.currentBank != b.currentBank || a.currentProgram != b.currentProgram ||
        a.booted != b.booted || a.unknownOps != b.unknownOps)
        return true;
    if (std::abs(a.lfo1LedPwm - b.lfo1LedPwm) > 0.004f ||
        std::abs(a.lfo2LedPwm - b.lfo2LedPwm) > 0.004f ||
        std::abs(a.pitchBend - b.pitchBend) > 0.002f ||
        std::abs(a.modWheel - b.modWheel) > 0.002f ||
        std::abs(a.peakOut1L - b.peakOut1L) > 0.01f ||
        std::abs(a.peakOut1R - b.peakOut1R) > 0.01f)
        return true;
    if (std::memcmp(a.lcdRaw0, b.lcdRaw0, 16) != 0 ||
        std::memcmp(a.lcdRaw1, b.lcdRaw1, 16) != 0 ||
        std::memcmp(a.lcdCgram, b.lcdCgram, 64) != 0 ||
        std::strcmp(a.statusToast, b.statusToast) != 0)
        return true;
    return false;
}

} // namespace

OpenVirusAEditor::OpenVirusAEditor(OpenVirusAProcessor& proc)
    : AudioProcessorEditor(proc),
      proc_(proc),
      panel_(proc, look_),
      deepDrawer_(proc, look_),
      siliconDrawer_(proc, look_) {
    setLookAndFeel(&look_);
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

    int initW = proc_.savedEditorWidth();
    if (initW < 920 || initW > 2760)
        initW = 1440; // ~0.78x of canonical 1840x760 panoramic hero
    const int baseH = kHeroH + (drawerMode_ != 0 ? kDrawerH : 0);
    int initH = juce::roundToInt(static_cast<double>(initW) * static_cast<double>(baseH) / static_cast<double>(kCanvasW));

    if (const auto* disp = juce::Desktop::getInstance().getDisplays().getPrimaryDisplay()) {
        const auto area = disp->userArea;
        const int maxW = std::max(920, static_cast<int>(area.getWidth() * 0.94));
        const int maxH = std::max(380, static_cast<int>(area.getHeight() * 0.92));
        if (initW > maxW) {
            initW = maxW;
            initH = juce::roundToInt(static_cast<double>(initW) * static_cast<double>(baseH) / static_cast<double>(kCanvasW));
        }
        if (initH > maxH) {
            initH = maxH;
            initW = juce::roundToInt(static_cast<double>(initH) * static_cast<double>(kCanvasW) / static_cast<double>(baseH));
        }
    }

    suppressingSizeSave_ = true;
    setSize(initW, initH);
    suppressingSizeSave_ = false;

    const auto& ext = proc_.getExtendedSettings();
    panel_.setQwertyEnabled(ext.qwertyCaptureEnabled);
    panel_.setScrollWheelEnabled(ext.scrollWheelEnabled);
    lastSnap_ = proc_.getUiSnapshot();
    panel_.setSnapshot(lastSnap_);
    updateTopBarState();

    startTimerHz(30);
}

OpenVirusAEditor::~OpenVirusAEditor() {
    stopTimer();
    juce::PopupMenu::dismissAllActiveMenus();
    activeChooser_.reset();
    browserOverlay_.reset();
    settingsOverlay_.reset();
    panel_.releaseAllPerformanceInputs();
    setLookAndFeel(nullptr);
}

void OpenVirusAEditor::styleBarButton(juce::TextButton& b, const juce::String& text,
                                      const juce::String& tip, bool active) {
    b.setButtonText(text);
    b.setTooltip(tip);
    b.setWantsKeyboardFocus(false);
    b.setConnectedEdges(0);
    b.setColour(juce::TextButton::buttonColourId, active ? col::crimsonMid : juce::Colour(0xff1b1d24));
    b.setColour(juce::TextButton::buttonOnColourId, col::crimsonMid);
    b.setColour(juce::TextButton::textColourOffId, active ? col::inkWhite : col::inkSilver);
    b.setColour(juce::TextButton::textColourOnId, col::inkWhite);
    b.setColour(juce::ComboBox::outlineColourId, active ? col::crimsonRim : juce::Colour(0xff2e323d));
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

    styleBarButton(prevBtn_, "<", "Previous patch (hold to repeat)");
    styleBarButton(nextBtn_, ">", "Next patch (hold to repeat)");
    prevBtn_.onClick = [this]() { stepProgram(-1); };
    nextBtn_.onClick = [this]() { stepProgram(1); };
    prevBtn_.onWheel = [this](int d) { stepProgram(-d); };
    nextBtn_.onWheel = [this](int d) { stepProgram(-d); };
    addAndMakeVisible(prevBtn_);
    addAndMakeVisible(nextBtn_);

    styleBarButton(patchPill_, "[A000] Overture K", "Open Patch Browser (512 Singles + 128 Multi + User)");
    patchPill_.setColour(juce::TextButton::buttonColourId, juce::Colour(0xff141812));
    patchPill_.setColour(juce::TextButton::textColourOffId, col::lcdCenter);
    patchPill_.onClick = [this]() { togglePatchBrowser(); };
    patchPill_.onWheel = [this](int d) { stepProgram(-d); };
    addAndMakeVisible(patchPill_);

    styleBarButton(loadRomBtn_, "ROM", "Load custom Virus A OS 2.80 .zip / .mid / .bin ROM");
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
    undoBtn_.onClick = [this]() { (void)proc_.performUndo(); updateTopBarState(); };
    addAndMakeVisible(undoBtn_);

    styleBarButton(redoBtn_, "REDO", "Redo last patch edit");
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
        panel_.releaseAllPerformanceInputs();
        proc_.uiPanic();
    };
    addAndMakeVisible(panicBtn_);
}

void OpenVirusAEditor::updateConstrainerForDrawer() {
    const int baseH = kHeroH + (drawerMode_ != 0 ? kDrawerH : 0);
    const double ratio = static_cast<double>(kCanvasW) / static_cast<double>(baseH);
    const int minW = 920;
    const int minH = juce::roundToInt(static_cast<double>(minW) / ratio);
    const int maxW = 2760;
    const int maxH = juce::roundToInt(static_cast<double>(maxW) / ratio);
    setResizeLimits(minW, minH, maxW, maxH);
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
    updateConstrainerForDrawer();
    if (resizeWindow && getWidth() > 0) {
        const int baseH = kHeroH + (clamped != 0 ? kDrawerH : 0);
        const int nextH = juce::roundToInt(static_cast<double>(getWidth()) * static_cast<double>(baseH) / static_cast<double>(kCanvasW));
        setSize(getWidth(), nextH);
    }
    if (!resizeWindow)
        resized();
    updateTopBarState();
}

void OpenVirusAEditor::resized() {
    const int w = getWidth();
    const int h = getHeight();
    const int baseH = kHeroH + (drawerMode_ != 0 ? kDrawerH : 0);
    const float sy = static_cast<float>(h) / static_cast<float>(baseH);
    const int barH = std::max(26, juce::roundToInt(static_cast<float>(kTopBarH) * sy));
    const int panelH = juce::roundToInt(static_cast<float>(kPanelH) * sy);

    panel_.setBounds(0, barH, w, (drawerMode_ == 0) ? (h - barH) : panelH);
    const int drY = barH + panelH;
    const int drH = std::max(0, h - drY);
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
        browserOverlay_->setBounds(getLocalBounds().withTrimmedTop(barH).reduced(18, 12));
    if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible())
        settingsOverlay_->setBounds(getLocalBounds().withTrimmedTop(barH).reduced(36, 18));

    if (!suppressingSizeSave_ && w >= 920)
        proc_.setSavedEditorSize(w, h);
}

void OpenVirusAEditor::paint(juce::Graphics& g) {
    const int baseH = kHeroH + (drawerMode_ != 0 ? kDrawerH : 0);
    const int barH = std::max(26, juce::roundToInt(static_cast<float>(getHeight()) * static_cast<float>(kTopBarH) / static_cast<float>(baseH)));

    g.setColour(col::topBarBg);
    g.fillRect(0, 0, getWidth(), barH);
    g.setColour(juce::Colours::white.withAlpha(0.06f));
    g.fillRect(0, 0, getWidth(), 1);
    g.setColour(col::topBarLine);
    g.fillRect(0, barH - 1, getWidth(), 1);

    // Subtle studio brand pill on far left of top bar.
    const float cy = static_cast<float>(barH) * 0.5f;
    g.setColour(col::crimsonMid);
    g.fillEllipse(14.0f, cy - 4.0f, 8.0f, 8.0f);
    g.setColour(col::inkWhite);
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
}

void OpenVirusAEditor::paintOverChildren(juce::Graphics& g) {
    if (lastSnap_.statusToast[0] == '\0')
        return;
    const juce::String msg(lastSnap_.statusToast);
    const auto f = look_.fontSemi(12.0f, 0.04f);
    const int tw = std::clamp(static_cast<int>(msg.length()) * 7 + 28, 160, 420);
    const auto r = juce::Rectangle<float>(static_cast<float>(tw), 26.0f)
                       .withCentre({ static_cast<float>(getWidth()) * 0.5f, 52.0f });
    g.setColour(juce::Colour(0xe814161c));
    g.fillRoundedRectangle(r, 5.0f);
    g.setColour(col::crimsonMid);
    g.drawRoundedRectangle(r, 5.0f, 1.2f);
    g.setColour(col::inkWhite);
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

    if (bank != lastBankUi_) {
        for (size_t i = 0; i < bankBtns_.size(); ++i)
            styleBarButton(bankBtns_[i], bankBtns_[i].getButtonText(), bankBtns_[i].getTooltip(),
                           static_cast<int>(i) == bank);
        lastBankUi_ = bank;
    }
    if (bank != lastBankUi_ || prog != lastProgUi_ || dirty != lastDirtyUi_ || lastProgUi_ < 0) {
        const auto name = proc_.currentPatchDisplayName() + (dirty ? " *" : "");
        patchPill_.setButtonText(name);
        lastProgUi_ = prog;
        lastDirtyUi_ = dirty;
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
    styleBarButton(deepBtn_, "DEEP EDIT", deepBtn_.getTooltip(), drawerMode_ == 1);
    styleBarButton(siliconBtn_, "SILICON", siliconBtn_.getTooltip(), drawerMode_ == 2);
}

void OpenVirusAEditor::timerCallback() {
    panel_.pollLiveQwerty();

    // Hold-to-repeat support for < and > patch steppers.
    const int heldDir = prevBtn_.isDown() ? -1 : (nextBtn_.isDown() ? 1 : 0);
    if (heldDir != 0) {
        if (heldDir == repeatDir_) {
            ++repeatTicks_;
            if (repeatTicks_ > 12 && (repeatTicks_ % 3) == 0)
                stepProgram(heldDir);
        }
        if (heldDir != repeatDir_) {
            repeatDir_ = heldDir;
            repeatTicks_ = 0;
        }
    }
    if (heldDir == 0) {
        repeatDir_ = 0;
        repeatTicks_ = 0;
    }

    const auto snap = proc_.getUiSnapshot();
    const bool changed = snapshotVisualsChanged(lastSnap_, snap);
    if (changed) {
        const bool toastChanged = (std::strcmp(lastSnap_.statusToast, snap.statusToast) != 0);
        const bool meterChanged = (std::abs(lastSnap_.peakOut1L - snap.peakOut1L) > 0.01f ||
                                   std::abs(lastSnap_.peakOut1R - snap.peakOut1R) > 0.01f);
        lastSnap_ = snap;
        panel_.setSnapshot(snap);
        if (drawerMode_ == 2)
            siliconDrawer_.setSnapshot(snap);
        if (drawerMode_ == 1)
            deepDrawer_.refreshValues();
        if (meterChanged)
            repaint(meterRect_.expanded(2));
        if (toastChanged)
            repaint();
    }
    updateTopBarState();
}

void OpenVirusAEditor::stepProgram(int delta) {
    const int bank = std::clamp(proc_.currentBank.load(std::memory_order_relaxed), 0, 4);
    const int prog = (proc_.currentProgram.load(std::memory_order_relaxed) + delta + 128) % 128;
    proc_.uiSelectBankProgram(bank, prog);
}

bool OpenVirusAEditor::keyPressed(const juce::KeyPress& key) {
    if (key == juce::KeyPress::escapeKey) {
        if (browserOverlay_ != nullptr && browserOverlay_->isVisible()) {
            browserOverlay_->setVisible(false);
            return true;
        }
        if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible()) {
            settingsOverlay_->setVisible(false);
            return true;
        }
        panel_.releaseAllPerformanceInputs();
        proc_.uiPanic();
        return true;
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
    for (const auto& path : files) {
        const juce::File f(path);
        const auto ext = f.getFileExtension().toLowerCase();
        if (ext == ".syx") {
            (void)proc_.importSysexFromFile(f);
            continue;
        }
        if (ext == ".zip" || ext == ".mid" || ext == ".smf" || ext == ".bin" || ext == ".rom") {
            (void)proc_.loadRomFromFile(f, true);
            break;
        }
    }
}

void OpenVirusAEditor::togglePatchBrowser() {
    if (settingsOverlay_ != nullptr)
        settingsOverlay_->setVisible(false);
    if (browserOverlay_ != nullptr && browserOverlay_->isVisible()) {
        browserOverlay_->setVisible(false);
        return;
    }
    proc_.rebuildPatchManagerBanks();
    suite::PatchBrowserComponent::Callbacks cb;
    cb.onLoadPatch = [this](const suite::PatchRecord& rec) { (void)proc_.loadPatchRecord(rec); };
    cb.onAutoAudition = [this]() { proc_.uiNoteOn(60, 104); };
    cb.onSavePatch = [this](const juce::String& name, const juce::String&) {
        (void)proc_.saveCurrentPatchToUserBank(name, "user_User");
    };
    cb.onSavePatchAs = cb.onSavePatch;
    cb.onRevertPatch = [this]() { proc_.revertToSavedPatch(); };
    cb.onInitPatch = [this]() { proc_.initCurrentPatch(); };
    cb.onMutatePatch = [this](float amt) { proc_.mutateCurrentPatch(amt); };
    cb.onCopyPatch = [this]() { proc_.copyPatchToClipboard(); };
    cb.onPastePatch = [this]() { (void)proc_.pastePatchFromClipboard(); };
    cb.onImportFiles = [this]() { promptImportSysex(); };
    cb.onExportSyx = [this]() { promptExportSysex(); };
    cb.onCreateUserBank = [this](const juce::String& n) { (void)proc_.createUserPatchBank(n); };
    cb.onRenameUserBank = [this](const juce::String& id, const juce::String& n) { (void)proc_.renameUserPatchBank(id, n); };
    cb.onDuplicateUserBank = [this](const juce::String& id) { (void)proc_.duplicateUserPatchBank(id); };
    cb.onDeleteUserBank = [this](const juce::String& id) { (void)proc_.deleteUserPatchBank(id); };
    cb.onClose = [this]() {
        if (browserOverlay_ != nullptr)
            browserOverlay_->setVisible(false);
    };

    browserOverlay_ = std::make_unique<suite::PatchBrowserComponent>(proc_.patchManager(), std::move(cb));
    browserOverlay_->setTheme(suite::ToolbarTheme::forTheme(proc_.getExtendedSettings().theme, col::crimsonMid));
    addAndMakeVisible(*browserOverlay_);
    resized();
    browserOverlay_->toFront(true);
}

void OpenVirusAEditor::toggleSettingsDialog() {
    if (browserOverlay_ != nullptr)
        browserOverlay_->setVisible(false);
    if (settingsOverlay_ != nullptr && settingsOverlay_->isVisible()) {
        settingsOverlay_->setVisible(false);
        return;
    }
    auto hw = proc_.buildHardwareRomInfo();
    hw.onBrowseRom = [this]() { promptLoadRom(); };
    hw.onBackupNvram = [this]() { promptBackupNvram(); };
    hw.onRestoreNvram = [this]() { promptRestoreNvram(); };

    suite::ExtendedSettingsDialog::Callbacks cb;
    cb.onSettingsChanged = [this](const suite::ExtendedSettings& next) {
        proc_.applyExtendedSettings(next);
        panel_.setQwertyEnabled(next.qwertyCaptureEnabled);
        panel_.setScrollWheelEnabled(next.scrollWheelEnabled);
    };
    cb.onSaveDefaults = [this]() { proc_.getExtendedSettings().saveDefaults("OpenAM-VirusA"); };
    cb.onClose = [this]() {
        if (settingsOverlay_ != nullptr)
            settingsOverlay_->setVisible(false);
    };

    settingsOverlay_ = std::make_unique<suite::ExtendedSettingsDialog>(
        proc_.getExtendedSettings(), &proc_.midiCc(), &proc_.mtsClient(), hw, std::move(cb), "OpenAM-VirusA");
    addAndMakeVisible(*settingsOverlay_);
    resized();
    settingsOverlay_->toFront(true);
}

void OpenVirusAEditor::promptLoadRom() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Select Access Virus A OS 2.80 ROM (.zip / .mid / .bin)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory),
        "*.zip;*.mid;*.smf;*.bin;*.rom");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::openMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f.existsAsFile())
                                        (void)safe->proc_.loadRomFromFile(f, true);
                                });
}

void OpenVirusAEditor::promptImportSysex() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Import Access Virus A SysEx (.syx)",
        juce::File::getSpecialLocation(juce::File::userDocumentsDirectory),
        "*.syx");
    auto safe = juce::Component::SafePointer<OpenVirusAEditor>(this);
    activeChooser_->launchAsync(juce::FileBrowserComponent::openMode | juce::FileBrowserComponent::canSelectFiles,
                                [safe](const juce::FileChooser& fc) {
                                    if (safe == nullptr)
                                        return;
                                    const auto f = fc.getResult();
                                    if (f.existsAsFile())
                                        (void)safe->proc_.importSysexFromFile(f);
                                });
}

void OpenVirusAEditor::promptExportSysex() {
    activeChooser_ = std::make_unique<juce::FileChooser>(
        "Export Access Virus A Single Patch (.syx)",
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
                                    if (f.existsAsFile())
                                        (void)safe->proc_.importNvramBackup(f);
                                });
}
