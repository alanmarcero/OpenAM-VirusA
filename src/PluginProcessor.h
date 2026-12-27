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
#include "suite/AnalogUnisonEnsemble.h"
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
    static constexpr int kNumBoards = 2;
    static constexpr int kVoicesPerBoard = 12;
    static constexpr int kTotalPolyphony = kNumBoards * kVoicesPerBoard;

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
        uint32_t romCrc32 = 0;
        bool     romValid = false;
        bool     romOfficial = false;
        bool     booted = false;

        uint8_t  editBuffer[256]{};
        uint8_t  globalBuffer[128]{};
        char     multiName[11]{};
        uint8_t  multiPart0OutSel = 1;
        uint8_t  multiPartVol[16]{};
        uint8_t  multiPartPan[16]{};
        bool     hasMultiParts = false;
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
    void releaseResources() override;
    void reset() override;
    bool isBusesLayoutSupported(const BusesLayout& layouts) const override;
    void processBlock(juce::AudioBuffer<float>&, juce::MidiBuffer&) override;
    void processBlockBypassed(juce::AudioBuffer<float>&, juce::MidiBuffer&) override;

    juce::AudioProcessorEditor* createEditor() override;
    bool hasEditor() const override { return true; }

    const juce::String getName() const override { return "OpenAM-VirusA"; }
    bool acceptsMidi() const override { return true; }
    bool producesMidi() const override { return true; }
    bool isMidiEffect() const override { return false; }
    // Release 127, chorus, delay and Post-FX at maximum fall below -60 dBFS 868.2 s after note-off, plus 10%.
    double getTailLengthSeconds() const override { return 956.0; }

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
    UiSnapshotPod getUiSnapshot() const;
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
    bool saveCurrentPatchToUserBank(const juce::String& name, const juce::String& bankId,
                                    const juce::String& category = {});
    void revertToSavedPatch();
    void initCurrentPatch();
    void mutateCurrentPatch(float amount01);
    void copyPatchToClipboard();
    bool pastePatchFromClipboard();
    bool exportPatchPackZip(const juce::File& destZip, const juce::String& bankId = {});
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
    void setUserBanksRootForTesting(const juce::File& root) { userBanksRoot_ = root; }
    suite::LastSessionState& lastSessionForTesting() { return lastSession_; }
    int boardLatchedNoteCountForTesting(int boardIdx) const noexcept {
        if (boardIdx < 0 || boardIdx >= kNumBoards)
            return 0;
        return boardLatchedCountAtomic_[static_cast<size_t>(boardIdx)].load(std::memory_order_relaxed);
    }
    bool isSecondaryBoardActiveForTesting() const noexcept {
        return board2ActiveAtomic_.load(std::memory_order_relaxed);
    }
    uint64_t secondaryBoardSteppedBlocksForTesting() const noexcept {
        return board2SteppedBlocksAtomic_.load(std::memory_order_relaxed);
    }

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

    struct PendingEditPod {
        std::array<uint8_t, 256> patch{};
        bool preserveLocked = false;
        uint64_t seq = 0;
    };

    struct PendingToastPod {
        char text[128]{};
        uint32_t seq = 0;
    };

    // Even/odd generation bracket serializing message-thread APVTS pulls against processBlock reads.
    class ScopedApvtsSync final {
    public:
        explicit ScopedApvtsSync(std::atomic<uint64_t>& gen) noexcept;
        ~ScopedApvtsSync() noexcept;
        uint64_t generation() const noexcept { return oddGen_; }

        ScopedApvtsSync(const ScopedApvtsSync&) = delete;
        ScopedApvtsSync& operator=(const ScopedApvtsSync&) = delete;

    private:
        std::atomic<uint64_t>& gen_;
        uint64_t oddGen_ = 0;
    };

    static constexpr size_t kMidiOutReserveBytes = 16384;

    static juce::AudioProcessorValueTreeState::ParameterLayout createParameterLayout();
    void timerCallback() override;
    bool loadInitialRom();
    void swapBoardLocked(const virusa::VirusABoard& next, const char* romLabel = nullptr);
    bool installBootedBoard(const virusa::VirusABoard& booted, const juce::String& label,
                            const juce::String& path, bool persistPath);
    bool installRomImage(const virusa::VirusARomImage& image, const juce::String& label,
                         const juce::String& path, bool persistPath);
    juce::File getRomConfigFile() const;
    void saveRomPathConfig(const juce::String& path) const;
    juce::File resolveSafeUserBankDir(const juce::String& bankId) const;
    bool exportMultiBankSysex(const juce::File& file);

    int msToSamplesLocked(int ms) const noexcept;
    float currentMasterNorm() const noexcept;
    float currentMasterGain() const noexcept;
    bool isBoardInMultiLocked() const noexcept;
    void resetModeAndEditStateLocked() noexcept;
    void enqueueCmd(const PendingCmd& cmd) noexcept;
    void flushPendingToastLocked();
    void flushPendingEditLocked();
    void flushCommandsLocked(const suite::RtSettings& rt);
    int boardTailHoldSamplesLocked() const noexcept;
    bool isBoard2AwakeLocked() const noexcept;
    void resetVoiceRoutingLocked() noexcept;
    void updateBoardLatchedTelemetryLocked() noexcept;
    void bumpBoard2SyncLocked(int settleMs) noexcept;
    void pushMirrorMidiLocked(const uint8_t* bytes, size_t len, int settleMs = 40);
    bool shouldForcePrimaryBoardLocked(uint8_t ch) const noexcept;
    int countBoardLatchedVoicesLocked(int boardIdx) const noexcept;
    int selectBoardForNoteLocked(uint8_t ch, uint8_t note) noexcept;
    void routeNoteOnLocked(uint8_t ch, uint8_t note, uint8_t vel);
    void routeNoteOffLocked(uint8_t ch, uint8_t note, uint8_t vel);
    void handleSustainPedalLocked(uint8_t ch, uint8_t effVal);
    void dispatchMidiMessageLocked(const uint8_t* raw, int len, const suite::RtSettings& rt, bool fromHost);
    void resetMultiPcStateLocked() noexcept;
    void sendUiMultiProgramChangeLocked(int prog);
    void advanceModeSwitchLocked(int numSamples);
    void advanceMultiPcRestoreLocked(int numSamples);
    void advanceEditSettleLocked(int numSamples);
    void advanceButtonDwellLocked(int numSamples);
    void advanceDemoSequenceLocked(int numSamples);
    void syncApvtsToBoardLocked(int numSamples);
    void applyBoardBuffersToApvtsLocked(const std::array<uint8_t, 256>& edit,
                                        const std::array<uint8_t, 128>& glob,
                                        uint8_t part0OutSel,
                                        bool includeGlobal, bool forcePull,
                                        bool respectLocks);
    void syncBoardToApvtsMessageThread(bool forcePull = false);
    void trackMidiEventLocked(const uint8_t* bytes, int len);
    void recomputeHeldNotesLocked() noexcept;
    void applyMidiResetAllControllersLocked();
    void releaseTrackedNotesLocked(int channel0to15 = -1);
    void applyChannelPanicLocked(uint8_t channel0to15, int cc);
    void applyPanicLocked();
    void publishSnapshotLocked();
    void setToastLocked(const char* msg) noexcept;
    void emitMidiClockLocked(int numSamples, double bpm, bool playing);
    void applyMasterVolumeFromSettings();
    int totalLatencySamples(suite::SafetyLimiter::Mode mode) const noexcept {
        return boardLatencySamples_.load(std::memory_order_relaxed) +
               suite::SafetyLimiter::latencyForMode(mode);
    }

    juce::MemoryBlock captureSingleEditBlock() const;
    void applySingleEditBlock(const juce::MemoryBlock& mb, bool preserveLocked);
    void refreshLockedParamMask();
    void refreshBankNameCacheLocked() noexcept;
    uint32_t lastLockedMaskRev_ = 0xFFFFFFFFu;

    mutable std::mutex boardMutex_;
    std::atomic<bool> boardSwapBusy_{ false };
    mutable juce::SpinLock bankNamesLock_;
    std::array<std::array<std::array<char, 11>, 128>, 5> cachedBankNames_{};
    bool bankNamesValid_ = false;
    virusa::VirusABoard board_;
    virusa::VirusABoard board2_;

    juce::AudioProcessorValueTreeState apvts_;
    MidiCcMapping midiCc_{ apvts_ };
    suite::StateUndoManager undo_;
    suite::AbCompareSlots abSlots_;
    suite::ExtendedSettings extSettings_;
    mutable suite::TripleBuffer<suite::RtSettings> rtSettings_;
    suite::MtsEspClient mtsEsp_;
    suite::AnalogUnisonEnsemble analogUnison_;
    suite::SafetyLimiter safetyLimiter_;
    suite::PostFxRack postFx_;
    suite::MidiOutFramer<8192> midiOutFramer_;
    suite::PatchBankManager patchManager_{ "OpenAM-VirusA" };
    juce::File userBanksRoot_;
    juce::MemoryBlock lastSavedBlock_;
    juce::MemoryBlock clipboardBlock_;

    suite::SpscRing<PendingCmd, 1024> cmdFifo_;
    mutable std::mutex snapReadMutex_; // Non-audio readers only (never acquired on audio thread).
    mutable suite::TripleBuffer<UiSnapshotPod> snapBuf_;
    std::array<std::atomic<bool>, 32> switchDownAtomic_{};
    std::array<std::atomic<uint8_t>, 32> potRawAtomic_{};

    mutable std::mutex editWriteMutex_; // Message thread only (never acquired on audio thread).
    suite::TripleBuffer<PendingEditPod> pendingEditBuf_;
    std::array<uint8_t, 256> pendingEditShadow_{};
    std::atomic<uint64_t> pendingEditSeq_{ 0 };
    std::atomic<uint64_t> appliedEditSeq_{ 0 };
    uint64_t lastQueuedEditSeq_ = 0;
    uint64_t lastAppliedEditSeq_ = 0;
    bool editSettleActive_ = false;
    int editSettleSamples_ = 0;
    int paramPaceSamples_ = 0;

    mutable std::mutex uiToastMutex_; // Non-audio threads only (never acquired on audio thread).
    suite::TripleBuffer<PendingToastPod> pendingToastBuf_;
    char uiToastShadow_[128]{};
    std::atomic<uint32_t> uiToastSeq_{ 0 };
    std::atomic<uint32_t> appliedUiToastSeq_{ 0 };
    uint32_t lastAppliedUiToastSeq_ = 0;

    juce::MidiBuffer midiOut_;
    size_t midiOutBytesUsed_ = 0;
    juce::SmoothedValue<float> masterGainSmooth_{ 0.88f * 3.1622777f };
    bool lastTurboMidi_ = true;
    bool midiOutWasEnabled_ = true;

    std::vector<float> monoScratchR_;
    std::vector<float> auxScratchL2_;
    std::vector<float> auxScratchR2_;
    std::vector<float> auxScratchL3_;
    std::vector<float> auxScratchR3_;
    std::vector<float> board2ScratchL1_;
    std::vector<float> board2ScratchR1_;
    std::vector<float> board2ScratchL2_;
    std::vector<float> board2ScratchR2_;
    std::vector<float> board2ScratchL3_;
    std::vector<float> board2ScratchR3_;
    struct AuxDelayLine {
        std::array<float, suite::SafetyLimiter::kRingSize> ringL{};
        std::array<float, suite::SafetyLimiter::kRingSize> ringR{};
        int pos = 0;

        void reset() noexcept {
            ringL.fill(0.0f);
            ringR.fill(0.0f);
            pos = 0;
        }

        void process(float* left, float* right, int numSamples) noexcept {
            if (left == nullptr && right == nullptr)
                return;
            for (int i = 0; i < numSamples; ++i) {
                const auto w = static_cast<size_t>(pos);
                const auto r = static_cast<size_t>((pos - suite::SafetyLimiter::kLookaheadSamples) &
                                                   suite::SafetyLimiter::kRingMask);
                if (left != nullptr) {
                    ringL[w] = left[i];
                    left[i] = ringL[r];
                }
                if (right != nullptr) {
                    ringR[w] = right[i];
                    right[i] = ringR[r];
                }
                pos = (pos + 1) & suite::SafetyLimiter::kRingMask;
            }
        }
    };
    AuxDelayLine auxDelay2_{};
    AuxDelayLine auxDelay3_{};
    bool auxDelayWasLookahead_ = false;
    std::atomic<int> boardLatencySamples_{ 0 };
    double hostSampleRate_ = 48000.0;
    bool hostWasPlaying_ = false;
    double midiClockPhase_ = 0.0;
    int lastLcdBank_ = -1;
    int lastLcdProg_ = -1;
    float lastCpuPct_ = 0.0f;

    // Non-blocking OS 2.80 Single/Multi mode-switch scheduler (audio thread under boardMutex_).
    bool inMultiMode_ = false;
    int modeCooldownSamples_ = 0;
    bool pendingModeSwitch_ = false;
    bool pendingProgramAfterMode_ = false;
    int pendingTargetBank_ = 0;
    int pendingTargetProg_ = 0;
    int pendingProgDelaySamples_ = 0;
    enum class MultiPcState : uint8_t { Idle, PendingEnable, PendingRestore, SettlingRestore };
    MultiPcState multiPcState_ = MultiPcState::Idle;
    int multiPcRestoreSamples_ = 0;
    int multiPcTargetProg_ = -1;

    // Button dwell and Demo Song CTRL+EDIT -> STORE state machine (audio thread under boardMutex_)
    std::array<int, 32> switchHoldSamples_{};
    std::array<bool, 32> switchPendingRelease_{};
    int demoStage_ = 0; // 0=idle, 1=holding CTRL+EDIT, 2=gap, 3=holding STORE
    int demoSamplesLeft_ = 0;

    // Cached raw APVTS pointers and MidiCcMapping entries (no lookup on audio thread).
    std::array<std::atomic<float>*, kNumKnobParams> knobRawPtrs_{};
    std::array<std::atomic<float>*, kNumDeepParams> deepRawPtrs_{};
    std::array<std::atomic<float>*, kNumCtrlParams> ctrlRawPtrs_{};
    std::array<const MidiCcMapping::Entry*, kNumKnobParams> knobCcEntries_{};
    std::array<const MidiCcMapping::Entry*, kNumDeepParams> deepCcEntries_{};
    std::array<const MidiCcMapping::Entry*, kNumCtrlParams> ctrlCcEntries_{};
    const MidiCcMapping::Entry* ccUnisonOn_ = nullptr;
    const MidiCcMapping::Entry* ccUnisonModel_ = nullptr;
    const MidiCcMapping::Entry* ccUnisonVoices_ = nullptr;
    const MidiCcMapping::Entry* ccUnisonDetune_ = nullptr;
    const MidiCcMapping::Entry* ccUnisonSpread_ = nullptr;
    const MidiCcMapping::Entry* ccUnisonBody_ = nullptr;
    const MidiCcMapping::Entry* ccUnisonVintage_ = nullptr;
    // Written exclusively by audio thread; read atomically by message thread for lock checks.
    std::array<std::atomic<int>, kNumKnobParams> lastKnobSent_{};
    std::array<std::atomic<int>, kNumDeepParams> lastDeepSent_{};
    std::array<std::atomic<int>, kNumCtrlParams> lastCtrlSent_{};
    // Packed (oddGen << 16) | uint16(val) baselines written by message thread during ScopedApvtsSync.
    std::array<std::atomic<uint64_t>, kNumKnobParams> pendingKnobSync_{};
    std::array<std::atomic<uint64_t>, kNumDeepParams> pendingDeepSync_{};
    std::array<std::atomic<uint64_t>, kNumCtrlParams> pendingCtrlSync_{};
    std::mutex apvtsSyncMutex_; // Message thread only (never acquired on audio thread).
    std::atomic<uint64_t> apvtsSyncGen_{ 0 };
    std::atomic<uint64_t> lastObservedSyncGen_{ 0 };
    struct ParamDirtyListener final : juce::AudioProcessorParameter::Listener {
        explicit ParamDirtyListener(std::atomic<uint64_t>& seq) noexcept : seq_(seq) {}
        void parameterValueChanged(int, float) override {
            seq_.fetch_add(1, std::memory_order_relaxed);
        }
        void parameterGestureChanged(int, bool) override {}
        std::atomic<uint64_t>& seq_;
    };
    std::atomic<uint64_t> paramDirtySeq_{ 1 };
    ParamDirtyListener paramDirtyListener_{ paramDirtySeq_ };
    uint64_t lastScannedParamDirtySeq_ = 0;
    uint32_t lastScannedCcRev_ = 0xFFFFFFFFu;
    int cachedMultiPreviewProg_ = -1;
    std::array<uint8_t, 16> cachedMultiVol_{};
    std::array<uint8_t, 16> cachedMultiPan_{};
    std::array<uint8_t, 256> lastBoardEdit_{};
    std::array<uint8_t, 128> lastBoardGlobal_{};
    uint8_t lastBoardPart0OutSel_ = 1;
    bool hasLastBoardEdit_ = false;
    std::atomic<uint64_t> lockedPageAMaskLo_{ 0 };
    std::atomic<uint64_t> lockedPageAMaskHi_{ 0 };
    std::atomic<uint64_t> lockedPageBMaskLo_{ 0 };
    std::atomic<uint64_t> lockedPageBMaskHi_{ 0 };

    uint64_t heldLo_ = 0;
    uint64_t heldHi_ = 0;
    std::array<uint64_t, 16> activeNotesChLo_{};
    std::array<uint64_t, 16> activeNotesChHi_{};
    std::array<std::array<int8_t, 128>, 16> noteOwner_{};
    std::array<std::array<uint64_t, 16>, kNumBoards> boardHeldLo_{};
    std::array<std::array<uint64_t, 16>, kNumBoards> boardHeldHi_{};
    std::array<std::array<uint64_t, 16>, kNumBoards> boardSustainedLo_{};
    std::array<std::array<uint64_t, 16>, kNumBoards> boardSustainedHi_{};
    std::array<bool, 16> sustainDown_{};
    std::array<uint8_t, 16> nextBoardCh_{};
    int board0TailSamples_ = 0;
    int board2TailSamples_ = 0;
    int board2SyncSamples_ = 0;
    bool board2ClockPlaying_ = false;
    std::atomic<bool> board2ActiveAtomic_{ false };
    std::atomic<uint64_t> board2SteppedBlocksAtomic_{ 0 };
    std::array<std::atomic<int>, kNumBoards> boardLatchedCountAtomic_{};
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
    juce::MidiBuffer deferredMidi_;
    bool bypassReleased_ = false;

    // Declared LAST per LastSessionState destruction-order invariant.
    suite::LastSessionState lastSession_{ *this, "OpenAM-VirusA" };

    JUCE_DECLARE_NON_COPYABLE_WITH_LEAK_DETECTOR(OpenVirusAProcessor)
};
