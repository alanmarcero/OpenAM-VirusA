/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include <juce_audio_processors/juce_audio_processors.h>
#include <juce_audio_utils/juce_audio_utils.h>

#include "VirusAParams.h"
#include "hw/VirusABoard.h"
#include "hw/VirusAHwMap.h"
#include "hw/VirusARomLoader.h"
#include "suite/AbSlots.h"
#include "suite/ExtendedSettings.h"
#include "suite/ExtendedSettingsDialog.h"
#include "suite/LastSessionState.h"
#include "suite/LockFreeQueue.h"
#include "suite/MidiCcMapping.h"
#include "suite/MidiOutFramer.h"
#include "suite/ParameterUndo.h"
#include "suite/PatchBankManager.h"
#include "suite/PostFxRack.h"
#include "suite/SafetyLimiter.h"
#include "suite/StandaloneAudioBridge.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

class OpenVirusAProcessor : public juce::AudioProcessor, private juce::Timer {
public:
    static constexpr size_t kNumKnobParams = virusa::params::kPanelKnobs.size();
    static constexpr size_t kNumDeepParams = virusa::params::kDeepParams.size();
    static constexpr size_t kNumCtrlParams = virusa::params::kControlParams.size();

    // Tear-free POD snapshot transported via TripleBuffer from Audio -> UI thread (zero heap allocs).
    struct UiSnapshotPod {
        char     lcdLine0[17]{};
        char     lcdLine1[17]{};
        uint8_t  lcdRaw0[16]{};
        uint8_t  lcdRaw1[16]{};
        uint8_t  lcdCgram[64]{};
        bool     lcdDisplayOn = true;
        uint64_t ledBits = 0;
        float    lfo1LedPwm = 0.0f;
        float    lfo2LedPwm = 0.0f;

        uint32_t dspPc = 0;
        uint16_t mcuPc = 0;
        uint64_t dspInsns = 0;
        uint64_t mcuCycles = 0;
        uint32_t unknownOps = 0;
        uint32_t essiFrames = 0;
        bool     romValid = false;
        bool     romOfficial = false;
        bool     booted = false;

        uint8_t  editBuffer[256]{};
        uint8_t  globalBuffer[128]{};
        uint64_t heldNotesLo = 0;
        uint64_t heldNotesHi = 0;
        float    pitchBend = 0.0f;   // -1..+1
        float    modWheel = 0.0f;    // 0..1
        float    masterLevel = 0.88f; // 0..1
        float    peakOut1L = 0.0f;
        float    peakOut1R = 0.0f;
        float    peakOut2L = 0.0f;
        float    peakOut2R = 0.0f;
        float    peakOut3L = 0.0f;
        float    peakOut3R = 0.0f;
        float    limiterGrDb = 0.0f;
        bool     clipped = false;
        float    cpuLoadPct = 0.0f;
        int      currentBank = 0;    // 0=A, 1=B, 2=C, 3=D, 4=Multi
        int      currentProgram = 0; // 0..127
        char     romLabel[96]{};
        char     statusToast[128]{};
        float    scopeWave[128]{};
    };

    OpenVirusAProcessor();
    ~OpenVirusAProcessor() override;

    // AudioProcessor overrides
    void prepareToPlay(double sampleRate, int samplesPerBlock) override;
    void releaseResources() override {}
    void reset() override;
    bool isBusesLayoutSupported(const BusesLayout& layouts) const override;
    void processBlock(juce::AudioBuffer<float>&, juce::MidiBuffer&) override;

    juce::AudioProcessorEditor* createEditor() override;
    bool hasEditor() const override { return true; }

    const juce::String getName() const override { return "OpenAM-VirusA"; }
    bool acceptsMidi() const override { return true; }
    bool producesMidi() const override { return true; }
    bool isMidiEffect() const override { return false; }
    double getTailLengthSeconds() const override { return 4.0; }

    int getNumPrograms() override { return 128; }
    int getCurrentProgram() override;
    void setCurrentProgram(int index) override;
    const juce::String getProgramName(int index) override;
    void changeProgramName(int index, const juce::String& newName) override;

    void getStateInformation(juce::MemoryBlock& destData) override;
    void setStateInformation(const void* data, int sizeInBytes) override;

    // Lock-free UI -> Audio thread commands
    void uiNoteOn(int midiNote, int velocity);
    void uiNoteOff(int midiNote);
    void uiPitchWheel14(int value0to16383);
    void uiPitchWheelNorm(float normMinus1To1);
    void uiModWheelCc1(int value0to127);
    void uiModWheelNorm(float norm0To1);
    void uiAftertouch(float norm0To1);
    void uiSetPot(int hwPotIdx, uint8_t value0to255);
    void uiSetSwitch(int hwSwitchIdx, bool pressed);
    void uiSendSysExParam(virusa::params::SysExPage page, uint8_t part, uint8_t paramIdx, uint8_t value);
    void uiSelectBankProgram(int bank0to4, int prog0to127);
    void uiTriggerDemoSong();
    void uiPanic();
    void uiSendMidi(const juce::MidiMessage& msg);
    void uiBeginParamGesture(const juce::String& id);
    void uiEndParamGesture(const juce::String& id);
    void uiSetParamNormalized(const juce::String& id, float norm0to1);
    void pushUndoSnapshot(const juce::String& groupTag = {});

    // ROM, SysEx & NVRAM operations (message thread)
    bool loadBundledRom();
    bool loadRomFromFile(const juce::File& file, bool persistPath = true);
    bool importSysexFromFile(const juce::File& file);
    bool exportSingleSysex(const juce::File& file);
    bool exportBankSysex(const juce::File& file, int bank0to3);
    bool exportNvramBackup(const juce::File& file);
    bool importNvramBackup(const juce::File& file);

    // Suite & Patch Manager accessors
    UiSnapshotPod getUiSnapshot() const noexcept { return snapBuf_.copyLatest(); }
    bool isSwitchDown(int hwSwitchIdx) const noexcept;
    suite::HardwareRomInfo buildHardwareRomInfo() const;
    juce::AudioProcessorValueTreeState& apvts() noexcept { return apvts_; }
    MidiCcMapping& midiCc() noexcept { return midiCc_; }
    const suite::ExtendedSettings& getExtendedSettings() const noexcept { return extSettings_; }
    void applyExtendedSettings(const suite::ExtendedSettings& next);
    suite::MtsEspClient& mtsClient() noexcept { return mtsEsp_; }
    suite::PatchBankManager& patchManager() noexcept { return patchManager_; }
    void rebuildPatchManagerBanks();
    bool loadPatchRecord(const suite::PatchRecord& rec);
    bool saveCurrentPatchToUserBank(const juce::String& name, const juce::String& bankId);
    void revertToSavedPatch();
    void initCurrentPatch();
    void mutateCurrentPatch(float amount01);
    void copyPatchToClipboard();
    bool pastePatchFromClipboard();
    bool exportPatchPackZip(const juce::File& destZip);
    bool createUserPatchBank(const juce::String& name);
    bool renameUserPatchBank(const juce::String& bankId, const juce::String& newName);
    bool duplicateUserPatchBank(const juce::String& bankId);
    bool deleteUserPatchBank(const juce::String& bankId);

    bool performUndo();
    bool performRedo();
    bool canUndo() const noexcept { return undo_.canUndo(); }
    bool canRedo() const noexcept { return undo_.canRedo(); }
    void selectAbSlot(int slot);
    void copyActiveAbSlot();
    int abActiveSlot() const noexcept { return abSlots_.activeSlot(); }
    bool isPatchDirty() const noexcept { return patchDirty_.load(std::memory_order_relaxed); }

    int savedEditorWidth() const noexcept { return savedEditorW_.load(std::memory_order_relaxed); }
    int savedEditorHeight() const noexcept { return savedEditorH_.load(std::memory_order_relaxed); }
    void setSavedEditorSize(int w, int h) noexcept {
        savedEditorW_.store(w, std::memory_order_relaxed);
        savedEditorH_.store(h, std::memory_order_relaxed);
    }

    // Read-only access for deterministic offline UI tests & snapshots
    juce::String currentPatchDisplayName() const;
    void getPanelPotRawArray(std::array<uint8_t, 32>& out) const;
    void setToastMessage(const juce::String& msg);

    // Direct relaxed atomic telemetry for fast UI/test inspection
    std::atomic<float> pitchBendNow{ 0.0f };
    std::atomic<float> modWheelNow{ 0.0f };
    std::atomic<uint64_t> heldNotesLo{ 0 };
    std::atomic<uint64_t> heldNotesHi{ 0 };
    std::atomic<uint64_t> ledBitsNow{ 0 };
    std::atomic<float> lfo1LedPwmNow{ 0.0f };
    std::atomic<float> lfo2LedPwmNow{ 0.0f };
    std::atomic<int> currentBank{ 0 };
    std::atomic<int> currentProgram{ 0 };
    std::atomic<bool> deepEditOpen{ false };
    std::atomic<bool> siliconOpen{ false };

    juce::MidiKeyboardState keyboardState;

private:
    struct PendingCmd {
        enum Type : uint8_t {
            NoteOn,
            NoteOff,
            PitchWheel14,
            ModWheel7,
            Aftertouch7,
            PotSet,
            SwitchSet,
            SysExParam,
            MidiShort,
            SelectBankProg,
            DemoTrigger,
            Panic,
        } type = Panic;
        int     a = 0;
        int     b = 0;
        int     c = 0;
        uint8_t data[3]{};
        uint8_t len = 0;
    };

    static juce::AudioProcessorValueTreeState::ParameterLayout createParameterLayout();
    void timerCallback() override;
    void loadInitialRom();
    bool installRomImage(const virusa::VirusARomImage& image, const juce::String& label, bool persistPath);
    juce::File getRomConfigFile() const;
    void saveRomPathConfig(const juce::String& path) const;

    void enqueueCmd(const PendingCmd& cmd) noexcept;
    void flushCommandsLocked(juce::MidiBuffer& midiOut);
    void advanceDemoSequenceLocked(int numSamples);
    void advanceButtonDwellLocked(int numSamples);
    void syncApvtsToBoardLocked();
    void syncBoardToApvtsMessageThread(bool forcePull = false);
    void trackMidiEventLocked(const uint8_t* bytes, int len, juce::MidiBuffer& midiOut);
    void applyMidiResetAllControllersLocked();
    void releaseTrackedNotesLocked();
    void applyPanicLocked(juce::MidiBuffer& midiOut);
    void publishSnapshotLocked();
    void setToastLocked(const juce::String& msg);
    void emitMidiClockLocked(int numSamples, double bpm, bool playing);
    void applyMasterVolumeFromSettings();

    juce::MemoryBlock captureSingleEditBlock() const;
    void applySingleEditBlock(const juce::MemoryBlock& mb, bool preserveLocked);
    void refreshLockedParamMask();

    mutable std::mutex boardMutex_;
    virusa::VirusABoard board_;

    juce::AudioProcessorValueTreeState apvts_;
    MidiCcMapping midiCc_{ apvts_ };
    suite::StateUndoManager undo_;
    suite::AbCompareSlots abSlots_;
    suite::ExtendedSettings extSettings_;
    mutable suite::TripleBuffer<suite::RtSettings> rtSettings_;
    suite::MtsEspClient mtsEsp_;
    suite::SafetyLimiter safetyLimiter_;
    suite::PostFxRack postFx_;
    suite::MidiOutFramer<8192> midiOutFramer_;
    suite::PatchBankManager patchManager_{ "OpenAM-VirusA" };
    juce::File userBanksRoot_;
    juce::MemoryBlock lastSavedBlock_;
    juce::MemoryBlock clipboardBlock_;

    suite::SpscRing<PendingCmd, 1024> cmdFifo_;
    mutable suite::TripleBuffer<UiSnapshotPod> snapBuf_;
    std::array<std::atomic<bool>, 32> switchDownAtomic_{};

    std::vector<float> monoScratchR_;
    std::vector<float> auxScratchL2_;
    std::vector<float> auxScratchR2_;
    std::vector<float> auxScratchL3_;
    std::vector<float> auxScratchR3_;
    double hostSampleRate_ = 48000.0;
    bool hostWasPlaying_ = false;
    double midiClockPhase_ = 0.0;
    float lastCpuPct_ = 0.0f;

    // Button dwell and Demo Song CTRL+EDIT -> STORE state machine (audio thread under boardMutex_)
    std::array<int, 32> switchHoldSamples_{};
    std::array<bool, 32> switchPendingRelease_{};
    int demoStage_ = 0; // 0=idle, 1=holding CTRL+EDIT, 2=gap, 3=holding STORE
    int demoSamplesLeft_ = 0;

    // Cached raw APVTS pointers (no string lookup on audio thread)
    std::array<std::atomic<float>*, kNumKnobParams> knobRawPtrs_{};
    std::array<std::atomic<float>*, kNumDeepParams> deepRawPtrs_{};
    std::array<std::atomic<float>*, kNumCtrlParams> ctrlRawPtrs_{};
    std::array<std::atomic<int>, kNumKnobParams> lastKnobSent_{};
    std::array<std::atomic<int>, kNumDeepParams> lastDeepSent_{};
    std::array<std::atomic<int>, kNumCtrlParams> lastCtrlSent_{};
    std::array<uint8_t, 256> lastBoardEdit_{};
    std::array<uint8_t, 128> lastBoardGlobal_{};
    bool hasLastBoardEdit_ = false;
    std::atomic<uint64_t> lockedPageAMaskLo_{ 0 };
    std::atomic<uint64_t> lockedPageAMaskHi_{ 0 };
    std::atomic<uint64_t> lockedPageBMaskLo_{ 0 };
    std::atomic<uint64_t> lockedPageBMaskHi_{ 0 };
    std::atomic<bool> suppressApvtsPush_{ false };

    uint64_t heldLo_ = 0;
    uint64_t heldHi_ = 0;
    std::array<uint64_t, 16> activeNotesChLo_{};
    std::array<uint64_t, 16> activeNotesChHi_{};
    float pitchBend_ = 0.0f;
    float modWheel_ = 0.0f;
    float peak1L_ = 0.0f;
    float peak1R_ = 0.0f;
    float peak2L_ = 0.0f;
    float peak2R_ = 0.0f;
    float peak3L_ = 0.0f;
    float peak3R_ = 0.0f;
    std::array<float, 128> scopeRing_{};
    size_t scopeWritePos_ = 0;

    juce::String loadedRomPath_;
    juce::String loadedRomLabel_;
    std::string loadedRomSha256_;
    std::string loadedRomVersion_;
    uint32_t loadedRomCrc32_ = 0;
    char romLabelBuf_[96]{};
    char statusToastBuf_[128]{};
    int toastFramesLeft_ = 0;
    std::atomic<bool> patchDirty_{ false };
    std::atomic<int> savedEditorW_{ 0 };
    std::atomic<int> savedEditorH_{ 0 };
    std::atomic<bool> pendingBankRebuild_{ false };
    int timerTickCount_ = 0;

    // Declared LAST per LastSessionState destruction-order invariant.
    suite::LastSessionState lastSession_{ *this, "OpenAM-VirusA" };

    JUCE_DECLARE_NON_COPYABLE_WITH_LEAK_DETECTOR(OpenVirusAProcessor)
};
