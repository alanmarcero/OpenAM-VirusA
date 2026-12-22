/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include "PluginProcessor.h"
#include "suite/ExtendedSettingsDialog.h"
#include "suite/PatchBrowserComponent.h"
#include "ui/VirusADrawers.h"
#include "ui/VirusALook.h"
#include "ui/VirusAPanel.h"

#include <array>
#include <cstdint>
#include <memory>

class OpenVirusAEditor final : public juce::AudioProcessorEditor,
                               public juce::FileDragAndDropTarget,
                               private juce::Timer {
public:
    explicit OpenVirusAEditor(OpenVirusAProcessor& proc);
    ~OpenVirusAEditor() override;

    void paint(juce::Graphics& g) override;
    void paintOverChildren(juce::Graphics& g) override;
    void resized() override;
    bool keyPressed(const juce::KeyPress& key) override;
    void focusLost(FocusChangeType cause) override;

    bool isInterestedInFileDrag(const juce::StringArray& files) override;
    void filesDropped(const juce::StringArray& files, int x, int y) override;

    // 0 = collapsed hero (1840x760), 1 = Deep OS 2.80 Editor, 2 = Silicon Inspector.
    void setDrawerMode(int mode, bool resizeWindow = true);
    int drawerMode() const noexcept { return drawerMode_; }
    void setSnapshotFrozen(bool frozen) { siliconDrawer_.setSnapshotFrozen(frozen); }
    void setTopBarSnapshot(const OpenVirusAProcessor::UiSnapshotPod& snap) {
        lastSnap_ = snap;
        repaint();
    }
    void applyUiPreferences(const suite::ExtendedSettings& settings);

    virusa::ui::VirusAPanel& panel() noexcept { return panel_; }
    virusa::ui::VirusADeepDrawer& deepDrawer() noexcept { return deepDrawer_; }
    virusa::ui::VirusASiliconDrawer& siliconDrawer() noexcept { return siliconDrawer_; }
    virusa::ui::VirusALook& look() noexcept { return look_; }

private:
    class TopBarButton final : public juce::TextButton {
    public:
        bool scrollWheelEnabled = true;
        std::function<void()> onRepeatStep;
        void mouseWheelMove(const juce::MouseEvent& e, const juce::MouseWheelDetails& w) override {
            if (scrollWheelEnabled && onWheel && std::abs(w.deltaY) > 1e-4f) {
                onWheel(w.deltaY > 0.0f ? 1 : -1);
                return;
            }
            juce::TextButton::mouseWheelMove(e, w);
        }
        std::function<void(int)> onWheel;
    };

    void timerCallback() override;
    void configureTopBar();
    void applyTopBarTheme();
    void updateTopBarState();
    bool hasActiveOverlayOrModal() const;
    void triggerAutoAudition();
    void stopAutoAudition();
    void stepProgram(int delta);
    void togglePatchBrowser();
    void toggleSettingsDialog();
    void promptLoadRom();
    void promptImportSysex();
    void promptExportSysex();
    void promptExportZip();
    void promptBackupNvram();
    void promptRestoreNvram();
    void updateConstrainerForDrawer();
    void styleBarButton(juce::TextButton& b, const juce::String& text, const juce::String& tip, bool active = false);

    OpenVirusAProcessor& proc_;
    virusa::ui::VirusALook look_;
    virusa::ui::VirusAPanel panel_;
    virusa::ui::VirusADeepDrawer deepDrawer_;
    virusa::ui::VirusASiliconDrawer siliconDrawer_;

    std::unique_ptr<suite::PatchBrowserComponent> browserOverlay_;
    std::unique_ptr<suite::ExtendedSettingsDialog> settingsOverlay_;
    std::unique_ptr<juce::FileChooser> activeChooser_;
    std::unique_ptr<juce::TooltipWindow> tooltipWindow_;

    std::array<juce::TextButton, 5> bankBtns_;
    TopBarButton prevBtn_;
    TopBarButton nextBtn_;
    TopBarButton patchPill_;
    juce::TextButton loadRomBtn_;
    juce::TextButton importSyxBtn_;
    juce::TextButton saveSyxBtn_;
    juce::TextButton demoBtn_;
    juce::TextButton abBtn_;
    juce::TextButton undoBtn_;
    juce::TextButton redoBtn_;
    juce::TextButton deepBtn_;
    juce::TextButton siliconBtn_;
    juce::TextButton settingsBtn_;
    juce::TextButton panicBtn_;

    juce::Rectangle<int> meterRect_;
    OpenVirusAProcessor::UiSnapshotPod lastSnap_{};
    suite::UiTheme uiTheme_ = suite::UiTheme::Original;
    int drawerMode_ = 0;
    int lastDrawerModeUi_ = -1;
    int lastBankUi_ = -1;
    int lastProgUi_ = -1;
    int lastAbSlot_ = -1;
    bool lastDirtyUi_ = false;
    bool lastBootedUi_ = false;
    bool lastCanUndo_ = false;
    bool lastCanRedo_ = false;
    bool reducedMotion_ = false;
    std::array<uint8_t, 10> lastPatchName_{};
    std::array<char, 10> lastMultiName_{};
    uint32_t lastMidiCcRev_ = 0xFFFFFFFFu;
    uint64_t auditionGen_ = 0;
    bool auditionNoteActive_ = false;
    bool suppressingSizeSave_ = false;
    int repeatDir_ = 0;
    int repeatTicks_ = 0;

    JUCE_DECLARE_NON_COPYABLE_WITH_LEAK_DETECTOR(OpenVirusAEditor)
};
