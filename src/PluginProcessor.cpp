/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginProcessor.h"
#include "PluginEditor.h"
#include "VirusAParamText.h"

#if defined(OPENAM_VIRUSA_BUNDLED_ROM) && OPENAM_VIRUSA_BUNDLED_ROM
 #include "VirusARoms.h"
#endif
#include "VirusAPresets.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#endif

namespace {

inline void rtSpinPause() noexcept {
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
    _mm_pause();
#elif defined(__aarch64__) || defined(_M_ARM64)
    __asm__ volatile("yield" ::: "memory");
#else
    std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

// Refcounted work-stealing helper pool so dual-board renders run concurrently without
// blocking DLL unload or stalling the host audio thread if the OS delays waking a worker.
class DualBoardPool {
public:
    static DualBoardPool& instance() {
        static DualBoardPool pool;
        return pool;
    }

    void acquire() {
        std::lock_guard<std::mutex> lk(lifecycleMutex_);
        if (refCount_++ > 0)
            return;
        stop_.store(false, std::memory_order_release);
        const unsigned hw = std::max(1u, std::thread::hardware_concurrency());
        numWorkers_ = (hw >= 4u) ? 2 : ((hw >= 2u) ? 1 : 0);
        for (int i = 0; i < numWorkers_; ++i) {
            slots_[i].state.store(Slot::kIdle, std::memory_order_relaxed);
            slots_[i].awake.store(true, std::memory_order_relaxed);
            workers_[i] = std::make_unique<Worker>(*this, i);
            if (!workers_[i]->startRealtimeThread(juce::Thread::RealtimeOptions{}.withPriority(10)))
                workers_[i]->startThread(juce::Thread::Priority::highest);
        }
    }

    void release() {
        std::unique_ptr<Worker> toStop[kMaxWorkers];
        int count = 0;
        {
            std::lock_guard<std::mutex> lk(lifecycleMutex_);
            if (refCount_ <= 0 || --refCount_ > 0)
                return;
            stop_.store(true, std::memory_order_release);
            count = numWorkers_;
            numWorkers_ = 0;
            for (int i = 0; i < count; ++i) {
                if (workers_[i])
                    workers_[i]->signalThreadShouldExit();
                slots_[i].wake.signal();
                toStop[i] = std::move(workers_[i]);
            }
        }
        for (int i = 0; i < count; ++i) {
            if (toStop[i])
                toStop[i]->stopThread(-1);
        }
    }

    int tryDispatch(void (*fn)(void*), void* ctx) noexcept {
        for (int i = 0; i < numWorkers_; ++i) {
            auto& slot = slots_[i];
            int expected = Slot::kIdle;
            if (!slot.state.compare_exchange_strong(expected, Slot::kPreparing,
                                                    std::memory_order_acquire,
                                                    std::memory_order_relaxed))
                continue;
            slot.fn = fn;
            slot.ctx = ctx;
            slot.state.store(Slot::kQueued, std::memory_order_release);
            if (!slot.awake.load(std::memory_order_acquire))
                slot.wake.signal();
            return i;
        }
        return -1;
    }

    void completeOrSteal(int slotIdx, void (*fn)(void*), void* ctx) noexcept {
        if (slotIdx < 0) {
            fn(ctx);
            return;
        }
        auto& slot = slots_[slotIdx];
        int expected = Slot::kQueued;
        if (slot.state.compare_exchange_strong(expected, Slot::kPreparing,
                                               std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
            slot.state.store(Slot::kIdle, std::memory_order_release);
            fn(ctx);
            return;
        }
        while (slot.state.load(std::memory_order_acquire) != Slot::kDone)
            rtSpinPause();
        slot.state.store(Slot::kIdle, std::memory_order_release);
    }

private:
    static constexpr int kMaxWorkers = 2;
    struct alignas(64) Slot {
        enum State : int { kIdle = 0, kPreparing = 1, kQueued = 2, kRunning = 3, kDone = 4 };
        std::atomic<int> state{ kIdle };
        std::atomic<bool> awake{ false };
        void (*fn)(void*) = nullptr;
        void* ctx = nullptr;
        juce::WaitableEvent wake{ false };
    };

    class Worker final : public juce::Thread {
    public:
        Worker(DualBoardPool& owner, int idx)
            : juce::Thread("OpenAM-VirusA-DSP"), owner_(owner), idx_(idx) {}
        void run() override { owner_.workerLoop(idx_, *this); }

    private:
        DualBoardPool& owner_;
        int idx_ = 0;
    };

    void workerLoop(int idx, juce::Thread& self) {
        auto& slot = slots_[idx];
        auto hotUntil = std::chrono::steady_clock::now();
        while (!stop_.load(std::memory_order_acquire) && !self.threadShouldExit()) {
            if (slot.state.load(std::memory_order_acquire) == Slot::kQueued) {
                int expected = Slot::kQueued;
                if (slot.state.compare_exchange_strong(expected, Slot::kRunning,
                                                       std::memory_order_acq_rel,
                                                       std::memory_order_relaxed)) {
                    slot.fn(slot.ctx);
                    slot.state.store(Slot::kDone, std::memory_order_release);
                    hotUntil = std::chrono::steady_clock::now() + std::chrono::milliseconds(4);
                    continue;
                }
            }
            for (int spin = 0; spin < 128; ++spin) {
                if (slot.state.load(std::memory_order_relaxed) == Slot::kQueued
                    || stop_.load(std::memory_order_relaxed))
                    break;
                rtSpinPause();
            }
            if (slot.state.load(std::memory_order_acquire) == Slot::kQueued
                || stop_.load(std::memory_order_acquire)
                || self.threadShouldExit())
                continue;
            if (std::chrono::steady_clock::now() < hotUntil)
                continue;
            slot.awake.store(false, std::memory_order_seq_cst);
            if (slot.state.load(std::memory_order_acquire) != Slot::kQueued
                && !stop_.load(std::memory_order_acquire)
                && !self.threadShouldExit()) {
                slot.wake.wait(-1);
            }
            slot.awake.store(true, std::memory_order_release);
            hotUntil = std::chrono::steady_clock::now() + std::chrono::milliseconds(4);
        }
    }

    std::mutex lifecycleMutex_;
    int refCount_ = 0;
    int numWorkers_ = 0;
    std::atomic<bool> stop_{ false };
    Slot slots_[kMaxWorkers];
    std::unique_ptr<Worker> workers_[kMaxWorkers];
};

using namespace virusa::params;

constexpr const char* kStateRootTag = "OpenAMVirusAState";
constexpr int kStateVersion = 2;
constexpr float kDefaultMasterNorm = 0.88f;
constexpr float kMasterMakeupGain = 3.1622777f; // +10 dB nominal post-DAC headroom
constexpr int kModeCooldownMs = 100;            // Clears OS 2.80 post-boot and Multi->Single settle
constexpr int kModeToSingleDelayMs = 60;        // Settle gap after PageC 0x7A=0 before Bank/PC
constexpr int kModeToMultiDelayMs = 400;        // OS 2.80 loads all 16 Multi parts (~335 ms) after PageC 0x7A=2
constexpr size_t kSysRamModeOffset = 0x7F02u;   // Live OS 2.80 mode: 0=Single, 1=Multi-Single, 2=Multi
constexpr size_t kSysRamPart0OutSelOffset = 0x12B0u; // Multi edit buffer Part 1 Output Select (PageC #41)
constexpr size_t kSysRamMultiPrgChgOffset = 0x2456u; // Global MIDI MultiPrgChg (PageC #86)
constexpr uint8_t kPageCPartOutputSelIdx = 41u;
constexpr uint8_t kPageCMultiPrgChgIdx = 86u;
constexpr int kMultiPcEnableTimeoutMs = 200;    // Max wait for OS 2.80 to commit PageC #86=1 before sending 0xC0
constexpr int kMultiPcRestoreTurboMs = 200;     // Drain delay after UI Multi PC before restoring MultiPrgChg=0
constexpr int kMultiPcRestoreSlowMs = 450;
constexpr int16_t kForceResendSyncVal = -2;

template <size_t N>
void copyCString(char (&dst)[N], const char* src) noexcept {
    if (src == nullptr) {
        dst[0] = '\0';
        return;
    }
    const size_t n = std::min(std::strlen(src), N - 1);
    std::memcpy(dst, src, n);
    dst[n] = '\0';
}

bool writeBytesAtomicSafe(const juce::File& file, const void* data, size_t size) {
    if (file == juce::File() || data == nullptr || size == 0)
        return false;
    if (!file.getParentDirectory().createDirectory().wasOk())
        return false;
    juce::TemporaryFile tmp(file);
    {
        auto stream = tmp.getFile().createOutputStream();
        if (stream == nullptr || !stream->openedOk())
            return false;
        if (!stream->write(data, size))
            return false;
        stream->flush();
    }
    return tmp.overwriteTargetFileWithTemporary();
}

void writeAsciiName(uint8_t* dst, size_t len, const juce::String& name) {
    const juce::String trimmed = name.trim();
    for (size_t i = 0; i < len; ++i) {
        uint8_t ch = ' ';
        if (static_cast<int>(i) < trimmed.length()) {
            const juce::juce_wchar wc = trimmed[static_cast<int>(i)];
            if (wc >= 0x20 && wc <= 0x7E)
                ch = static_cast<uint8_t>(wc);
        }
        dst[i] = ch;
    }
}

int mapCategoryToNativeIndex(const juce::String& category) {
    const juce::String lc = category.trim().toLowerCase();
    if (lc.isEmpty() || lc == "all" || lc == "init/other")
        return -1;
    for (int i = 0; i < 17; ++i) {
        if (lc == juce::String(kCategoryNames[i]).toLowerCase())
            return i;
    }
    if (lc == "arp/seq") return 8;          // Arpeggiator
    if (lc == "fx" || lc == "effects") return 9; // EFX
    if (lc == "kit") return 10;             // Drums
    if (lc == "percussion/drum") return 11; // Percussion
    return -1;
}

bool isValidParamPage(SysExPage page) noexcept {
    return page == SysExPage::PageA || page == SysExPage::PageB || page == SysExPage::PageC;
}

bool isValidNvramSize(size_t size) noexcept {
    return size == virusa::VirusABoard::kNvramSize ||
           size == (virusa::VirusABoard::kNvramSize + virusa::VirusABoard::kSysRamSize);
}

constexpr uint64_t packSync(uint64_t gen, int16_t val) noexcept {
    return (gen << 16) | static_cast<uint64_t>(static_cast<uint16_t>(val));
}

constexpr uint64_t unpackSyncGen(uint64_t packed) noexcept {
    return packed >> 16;
}

constexpr int16_t unpackSyncVal(uint64_t packed) noexcept {
    return static_cast<int16_t>(static_cast<uint16_t>(packed & 0xFFFFu));
}

bool hasPathTraversalChars(const juce::String& s) {
    return s.isEmpty() || s == "." || s == ".." || s.containsAnyOf("/\\") ||
           s.containsChar(static_cast<juce::juce_wchar>(0));
}

struct ScopedMidiOutCallback final {
    virusa::VirusABoard& board;
    ~ScopedMidiOutCallback() { board.setMidiOutCallback(nullptr); }
};

std::string extractAsciiName(const uint8_t* ptr, size_t len) {
    std::string out(len, ' ');
    for (size_t i = 0; i < len; ++i) {
        const uint8_t c = ptr[i] & 0x7Fu;
        out[i] = (c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : ' ';
    }
    while (!out.empty() && out.back() == ' ')
        out.pop_back();
    if (out.empty())
        return "Init";
    return out;
}

bool parseVirusALcdPatchHeader(const char line0[17], int& outBank, int& outProg) noexcept {
    int i = 0;
    while (i < 6 && line0[i] == ' ')
        ++i;
    if (i >= 5)
        return false;
    int bank = -1;
    switch (line0[i]) {
        case 'A': case 'a': bank = 0; break;
        case 'B': case 'b': bank = 1; break;
        case 'C': case 'c': bank = 2; break;
        case 'D': case 'd': bank = 3; break;
        case 'M': case 'm': bank = 4; break;
        default: return false;
    }
    ++i;
    if (i >= 6 || line0[i] < '0' || line0[i] > '9')
        return false;
    int prog = 0;
    int digits = 0;
    while (i < 6 && line0[i] >= '0' && line0[i] <= '9' && digits < 3) {
        prog = prog * 10 + (line0[i] - '0');
        ++i;
        ++digits;
    }
    if (prog < 0 || prog > 127)
        return false;
    // Must be followed by a space (cols 0..5 are the slot prefix; cols 6..15 are the 10-char name).
    if (i < 6 && line0[i] != ' ')
        return false;
    outBank = bank;
    outProg = prog;
    return true;
}

constexpr size_t kSingleDumpBytes = 267u;
constexpr int kSlotsPerBank = 128;

struct BundledBankSpec {
    const char* id;
    const char* name;
    const char* syxData;
    int syxSize;
    int bankIndex;
};

const std::array<BundledBankSpec, 2>& bundledBanks() noexcept {
    // Negative bankIndex keeps bundled banks first in default order and outside hardware 0..4 dispatch.
    static const std::array<BundledBankSpec, 2> kBanks = {{
        {
            "alan_m_all_stars",
            "Alan M: All-Stars",
            virusapresets::Alan_M_VirusA_Bank_A_AllStars_syx,
            virusapresets::Alan_M_VirusA_Bank_A_AllStars_syxSize,
            -2,
        },
        {
            "alan_m_phatty_ti",
            "Alan M: Phatty + TI",
            virusapresets::Alan_M_VirusA_Bank_B_Phatty_TI_syx,
            virusapresets::Alan_M_VirusA_Bank_B_Phatty_TI_syxSize,
            -1,
        },
    }};
    return kBanks;
}

const BundledBankSpec* findBundledBank(const juce::String& bankId) {
    for (const auto& spec : bundledBanks()) {
        if (bankId == spec.id)
            return &spec;
    }
    return nullptr;
}

bool readBundledPatch(const BundledBankSpec& spec, int slot, uint8_t outPatch[256]) noexcept {
    if (spec.syxData == nullptr || spec.syxSize <= 0 || slot < 0 || slot >= kSlotsPerBank)
        return false;
    const size_t offset = static_cast<size_t>(slot) * kSingleDumpBytes;
    if (offset + kSingleDumpBytes > static_cast<size_t>(spec.syxSize))
        return false;
    uint8_t bank = 0;
    uint8_t prog = 0;
    const auto* frame = reinterpret_cast<const uint8_t*>(spec.syxData) + offset;
    return parseSingleDumpSysex(frame, kSingleDumpBytes, bank, prog, outPatch);
}

bool decodeBundledBank(const BundledBankSpec& spec, std::vector<uint8_t>& outPayloads) {
    outPayloads.assign(static_cast<size_t>(kSlotsPerBank) * 256u, 0u);
    for (int p = 0; p < kSlotsPerBank; ++p) {
        if (!readBundledPatch(spec, p, outPayloads.data() + static_cast<size_t>(p) * 256u))
            return false;
    }
    return true;
}

void seedBundledNvram(virusa::VirusABoard& board) {
    if (board.nvram.size() < virusa::VirusABoard::kNvramSize)
        return;
    const auto& banks = bundledBanks();
    std::vector<uint8_t> bankBuf;
    const bool seededA = decodeBundledBank(banks[0], bankBuf) && bankBuf.size() == 0x8000u;
    if (seededA)
        std::memcpy(board.nvram.data() + 0x10000u, bankBuf.data(), 0x8000u);
    const bool seededB = decodeBundledBank(banks[1], bankBuf) && bankBuf.size() == 0x8000u;
    if (seededB)
        std::memcpy(board.nvram.data() + 0x18000u, bankBuf.data(), 0x8000u);
    if (!seededA && !seededB)
        return;
    // Remap factory Multi part bank bytes from RAM A/B (0/1) to ROM C/D (2/3) so they keep referencing factory Singles.
    for (size_t m = 0; m < static_cast<size_t>(kSlotsPerBank); ++m) {
        uint8_t* partBanks = board.nvram.data() + 0x08000u + m * 256u + 32u;
        for (size_t p = 0; p < 16u; ++p) {
            if ((seededA && partBanks[p] == 0u) || (seededB && partBanks[p] == 1u))
                partBanks[p] = static_cast<uint8_t>(partBanks[p] + 2u);
        }
    }
}

float* safeWritePtr(juce::AudioBuffer<float>& buf, int chIdx) noexcept {
    if (chIdx < 0 || chIdx >= buf.getNumChannels())
        return nullptr;
    return buf.getWritePointer(chIdx);
}

const float* safeReadPtr(const juce::AudioBuffer<float>& buf, int chIdx) noexcept {
    if (chIdx < 0 || chIdx >= buf.getNumChannels())
        return nullptr;
    return buf.getReadPointer(chIdx);
}

bool isParamBitSet(uint64_t lo, uint64_t hi, uint8_t idx) noexcept {
    if (idx < 64)
        return ((lo >> idx) & 1ULL) != 0;
    if (idx < 128)
        return ((hi >> (idx - 64)) & 1ULL) != 0;
    return false;
}

void applyLockedBytes(uint8_t patch[256], const uint8_t cur[256],
                      uint64_t aLo, uint64_t aHi, uint64_t bLo, uint64_t bHi) noexcept {
    for (uint8_t i = 0; i < 128; ++i) {
        if (isParamBitSet(aLo, aHi, i))
            patch[i] = cur[i] & 0x7Fu;
        if (isParamBitSet(bLo, bHi, i))
            patch[128u + i] = cur[128u + i] & 0x7Fu;
    }
}

bool readSysexBytesFromFile(const juce::File& file, juce::MemoryBlock& out) {
    static constexpr juce::int64 kMaxFileBytes = 16LL * 1024LL * 1024LL;
    out.reset();
    if (!file.existsAsFile() || file.isSymbolicLink() || file.getSize() <= 0 || file.getSize() > kMaxFileBytes)
        return false;
    if (!file.hasFileExtension(".mid"))
        return file.loadFileAsData(out) && out.getSize() > 0 && static_cast<juce::int64>(out.getSize()) <= kMaxFileBytes;
    auto in = file.createInputStream();
    if (in == nullptr)
        return false;
    juce::MidiFile mf;
    if (!mf.readFrom(*in, false))
        return false;
    for (int t = 0; t < mf.getNumTracks(); ++t) {
        const auto* track = mf.getTrack(t);
        if (track == nullptr)
            continue;
        for (int e = 0; e < track->getNumEvents(); ++e) {
            const auto& msg = track->getEventPointer(e)->message;
            if (!msg.isSysEx())
                continue;
            const auto* raw = msg.getRawData();
            const int len = msg.getRawDataSize();
            if (raw == nullptr || len < 267 || raw[0] != 0xF0 || raw[len - 1] != 0xF7)
                continue;
            if (static_cast<juce::int64>(out.getSize()) + len > kMaxFileBytes)
                return out.getSize() > 0;
            out.append(raw, static_cast<size_t>(len));
        }
    }
    return out.getSize() > 0;
}

struct ParsedVirusADump {
    uint8_t bank = 0;
    uint8_t prog = 0;
    std::array<uint8_t, 256> patch{};
};

std::vector<ParsedVirusADump> parseAllSingleDumps(const uint8_t* bytes, size_t n) {
    std::vector<ParsedVirusADump> out;
    size_t i = 0;
    while (i < n) {
        if (bytes[i] != 0xF0) { ++i; continue; }
        size_t end = i + 1;
        while (end < n && bytes[end] != 0xF7 && (bytes[end] & 0x80u) == 0) ++end;
        if (end >= n) break;
        if (bytes[end] != 0xF7) { i = end; continue; }
        ParsedVirusADump d;
        if (parseSingleDumpSysex(bytes + i, end - i + 1, d.bank, d.prog, d.patch.data()))
            out.push_back(d);
        i = end + 1;
    }
    return out;
}

void setParamBit(uint64_t& lo, uint64_t& hi, uint8_t idx) noexcept {
    if (idx < 64) {
        lo |= (1ULL << idx);
        return;
    }
    if (idx < 128)
        hi |= (1ULL << (idx - 64));
}

void clearParamBit(uint64_t& lo, uint64_t& hi, uint8_t idx) noexcept {
    if (idx < 64) {
        lo &= ~(1ULL << idx);
        return;
    }
    if (idx < 128)
        hi &= ~(1ULL << (idx - 64));
}

int popcount64(uint64_t x) noexcept {
    int count = 0;
    while (x != 0ULL) {
        x &= (x - 1ULL);
        ++count;
    }
    return count;
}

bool isVirusDumpRequestSysex(const uint8_t* data, size_t len) noexcept {
    if (data == nullptr || len < 8u)
        return false;
    if (data[0] != 0xF0u || data[1] != 0x00u || data[2] != 0x20u ||
        data[3] != 0x33u || data[4] != 0x01u || data[len - 1u] != 0xF7u)
        return false;
    return data[6] >= 0x30u && data[6] <= 0x36u;
}

bool isZeroDefaultParam(const KnobDef& k) noexcept {
    return k.page == SysExPage::None || k.paramIdx >= 128;
}

std::unique_ptr<virusa::VirusABoard> bootBoardWithNvram(const virusa::VirusARomImage& rom,
                                                        const void* nvramData, size_t nvramSize,
                                                        double sampleRate, bool turboMidi,
                                                        bool* outLoadFailed = nullptr) {
    if (outLoadFailed != nullptr)
        *outLoadFailed = false;
    auto fresh = std::make_unique<virusa::VirusABoard>();
    if (!fresh->loadRom(rom) || !fresh->restoreNvramState(static_cast<const uint8_t*>(nvramData), nvramSize)) {
        if (outLoadFailed != nullptr)
            *outLoadFailed = true;
        return nullptr;
    }
    fresh->reset(true);
    fresh->setHostSampleRate(sampleRate);
    fresh->setTurboMidi(turboMidi);
    if (!fresh->boot(8000))
        return nullptr;
    return fresh;
}

} // namespace

juce::AudioProcessorValueTreeState::ParameterLayout OpenVirusAProcessor::createParameterLayout() {
    juce::AudioProcessorValueTreeState::ParameterLayout layout;

    auto addGroup = [&](const juce::String& groupId, const char* groupName,
                        std::vector<std::unique_ptr<juce::RangedAudioParameter>>&& items) {
        auto grp = std::make_unique<juce::AudioProcessorParameterGroup>(groupId, groupName, "|");
        for (auto& p : items)
            grp->addChild(std::move(p));
        layout.add(std::move(grp));
    };

    // Host text is the value that the OS 2.80 LCD shows. Typed text that matches a shown value gets that value.
    const auto lcdText = [](const DeepParamDef d) {
        return juce::AudioParameterIntAttributes()
            .withStringFromValueFunction([d](int v, int) { return formatParamValue(d, v); })
            .withValueFromStringFunction([d](const juce::String& text) {
                const auto typed = text.trim();
                const auto plusTyped = (typed.isNotEmpty() && typed[0] >= '0' && typed[0] <= '9')
                    ? ("+" + typed)
                    : juce::String{};
                for (int v = d.minVal; v <= d.maxVal; ++v) {
                    const auto shown = formatParamValue(d, v).trim();
                    if (shown.equalsIgnoreCase(typed) ||
                        (plusTyped.isNotEmpty() && shown.equalsIgnoreCase(plusTyped)))
                        return v;
                }
                return std::clamp(typed.getIntValue(), static_cast<int>(d.minVal), static_cast<int>(d.maxVal));
            });
    };

    const char* knobGroups[] = { "Master", "LFO 1", "LFO 2", "OSC 1", "OSC 2", "Mixer", "Edit", "Filters", "Amplifier" };
    for (const char* gName : knobGroups) {
        std::vector<std::unique_ptr<juce::RangedAudioParameter>> items;
        for (const auto& k : kPanelKnobs) {
            if (std::strcmp(k.group, gName) != 0)
                continue;
            if (std::strcmp(k.id, "master_volume") == 0) {
                items.push_back(std::make_unique<juce::AudioParameterFloat>(
                    juce::ParameterID{ k.id, 1 }, k.name,
                    juce::NormalisableRange<float>(0.0f, 1.0f, 0.001f),
                    static_cast<float>(k.defaultVal) / 127.0f,
                    juce::AudioParameterFloatAttributes()
                        .withStringFromValueFunction([](float v, int) {
                            return juce::String(juce::roundToInt(v * 100.0f)) + "%";
                        })
                        .withValueFromStringFunction([](const juce::String& s) {
                            const auto t = s.trim();
                            if (t.endsWithChar('%'))
                                return std::clamp(t.dropLastCharacters(1).trim().getFloatValue() * 0.01f, 0.0f, 1.0f);
                            const float f = t.getFloatValue();
                            return std::clamp(f > 1.0f ? (f * 0.01f) : f, 0.0f, 1.0f);
                        })));
                continue;
            }
            items.push_back(std::make_unique<juce::AudioParameterInt>(
                juce::ParameterID{ k.id, 1 }, k.name, 0, 127, static_cast<int>(k.defaultVal),
                lcdText({ k.id, k.name, k.group, k.page, k.paramIdx, 0, 127, k.defaultVal, k.bipolar })));
        }
        if (!items.empty())
            addGroup(juce::String("grp_") + gName, gName, std::move(items));
    }

    auto deepGrp = std::make_unique<juce::AudioProcessorParameterGroup>("grp_deep", "Deep OS 2.80", "|");
    for (const auto& d : kDeepParams) {
        deepGrp->addChild(std::make_unique<juce::AudioParameterInt>(
            juce::ParameterID{ d.id, 1 }, d.name,
            static_cast<int>(d.minVal), static_cast<int>(d.maxVal), static_cast<int>(d.defaultVal), lcdText(d)));
    }
    for (const auto& c : kControlParams) {
        deepGrp->addChild(std::make_unique<juce::AudioParameterInt>(
            juce::ParameterID{ c.id, 1 }, c.name,
            static_cast<int>(c.minVal), static_cast<int>(c.maxVal), static_cast<int>(c.defaultVal), lcdText(c)));
    }
    layout.add(std::move(deepGrp));

    auto unisonGrp = std::make_unique<juce::AudioProcessorParameterGroup>("grp_unison", "Analog Unison", "|");
    unisonGrp->addChild(std::make_unique<juce::AudioParameterBool>(
        juce::ParameterID{ "openam_unison_on", 1 }, "Analog Unison", false));
    unisonGrp->addChild(std::make_unique<juce::AudioParameterChoice>(
        juce::ParameterID{ "openam_unison_model", 1 }, "Unison Model",
        juce::StringArray{ "Classic", "Analog 60%", "Analog Full" }, 1));
    unisonGrp->addChild(std::make_unique<juce::AudioParameterInt>(
        juce::ParameterID{ "openam_unison_voices", 1 }, "Unison Voices", 2, 12, 4));
    unisonGrp->addChild(std::make_unique<juce::AudioParameterFloat>(
        juce::ParameterID{ "openam_unison_detune", 1 }, "Unison Detune",
        juce::NormalisableRange<float>(0.0f, 50.0f, 0.1f), 14.0f,
        juce::AudioParameterFloatAttributes()
            .withStringFromValueFunction([](float v, int) { return juce::String(v, 1) + " ct"; })
            .withValueFromStringFunction([](const juce::String& s) {
                return std::clamp(s.trim().upToFirstOccurrenceOf("ct", false, true).trim().getFloatValue(),
                                  0.0f, 50.0f);
            })));
    unisonGrp->addChild(std::make_unique<juce::AudioParameterFloat>(
        juce::ParameterID{ "openam_unison_spread", 1 }, "Unison Spread",
        juce::NormalisableRange<float>(0.0f, 100.0f, 0.1f), 75.0f,
        juce::AudioParameterFloatAttributes()
            .withStringFromValueFunction([](float v, int) { return juce::String(juce::roundToInt(v)) + "%"; })
            .withValueFromStringFunction([](const juce::String& s) {
                return std::clamp(s.trim().trimCharactersAtEnd("%").trim().getFloatValue(), 0.0f, 100.0f);
            })));
    unisonGrp->addChild(std::make_unique<juce::AudioParameterBool>(
        juce::ParameterID{ "openam_unison_body", 1 }, "Unison Body Anchor", true));
    unisonGrp->addChild(std::make_unique<juce::AudioParameterBool>(
        juce::ParameterID{ "openam_unison_vintage", 1 }, "Unison Vintage Drift", true));
    layout.add(std::move(unisonGrp));
    return layout;
}

OpenVirusAProcessor::OpenVirusAProcessor()
    : AudioProcessor(BusesProperties()
                         .withOutput("OUT 1 (Main)", juce::AudioChannelSet::stereo(), true)
                         .withOutput("OUT 2", juce::AudioChannelSet::stereo(), false)
                         .withOutput("OUT 3", juce::AudioChannelSet::stereo(), false)
                         .withInput("EXT IN", juce::AudioChannelSet::stereo(), false)),
      apvts_(*this, nullptr, "PARAMS", createParameterLayout()) {
    DualBoardPool::instance().acquire();
    for (auto* p : getParameters())
        p->addListener(&paramDirtyListener_);
    (void)suite::StandaloneAudioBridge::instance();
    for (auto& a : switchDownAtomic_)
        a.store(false, std::memory_order_relaxed);
    for (auto& p : potRawAtomic_)
        p.store(128, std::memory_order_relaxed);
    resetVoiceRoutingLocked();

    for (size_t i = 0; i < kNumKnobParams; ++i) {
        knobRawPtrs_[i] = apvts_.getRawParameterValue(kPanelKnobs[i].id);
        knobCcEntries_[i] = midiCc_.findEntry(knobRawPtrs_[i]);
        const int initV = isZeroDefaultParam(kPanelKnobs[i]) ? static_cast<int>(kPanelKnobs[i].defaultVal) : -1;
        lastKnobSent_[i].store(initV, std::memory_order_relaxed);
        pendingKnobSync_[i].store(0, std::memory_order_relaxed);
    }
    for (size_t i = 0; i < kNumDeepParams; ++i) {
        deepRawPtrs_[i] = apvts_.getRawParameterValue(kDeepParams[i].id);
        deepCcEntries_[i] = midiCc_.findEntry(deepRawPtrs_[i]);
        lastDeepSent_[i].store(-1, std::memory_order_relaxed);
        pendingDeepSync_[i].store(0, std::memory_order_relaxed);
    }
    for (size_t i = 0; i < kNumCtrlParams; ++i) {
        ctrlRawPtrs_[i] = apvts_.getRawParameterValue(kControlParams[i].id);
        ctrlCcEntries_[i] = midiCc_.findEntry(ctrlRawPtrs_[i]);
        lastCtrlSent_[i].store(-1, std::memory_order_relaxed);
        pendingCtrlSync_[i].store(0, std::memory_order_relaxed);
    }
    ccUnisonOn_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_on"));
    ccUnisonModel_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_model"));
    ccUnisonVoices_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_voices"));
    ccUnisonDetune_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_detune"));
    ccUnisonSpread_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_spread"));
    ccUnisonBody_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_body"));
    ccUnisonVintage_ = midiCc_.findEntry(apvts_.getRawParameterValue("openam_unison_vintage"));

    userBanksRoot_ = juce::File::getSpecialLocation(juce::File::userDocumentsDirectory)
                         .getChildFile("Alan Marcero")
                         .getChildFile("OpenAM-VirusA")
                         .getChildFile("UserBanks");

    if (wrapperType != wrapperType_Undefined) {
        extSettings_.loadDefaults("OpenAM-VirusA");
        patchManager_.loadDatabase();
    }
    if (wrapperType == wrapperType_Standalone)
        extSettings_.qwertyCaptureEnabled = true;

    lastTurboMidi_ = extSettings_.rt.turboMidi;
    midiOutWasEnabled_ = extSettings_.rt.midiOutEnabled;
    rtSettings_.publish(extSettings_.rt);
    analogUnison_.prepare(hostSampleRate_);
    safetyLimiter_.prepare(hostSampleRate_);
    postFx_.prepare(hostSampleRate_);
    masterGainSmooth_.reset(hostSampleRate_, 0.005);
    masterGainSmooth_.setCurrentAndTargetValue(currentMasterGain());
    applyMasterVolumeFromSettings();

    // installBootedBoard already applies turboMidi, publishes a snapshot, syncs APVTS, and rebuilds banks.
    if (!loadInitialRom()) {
        {
            std::lock_guard<std::mutex> lk(boardMutex_);
            board_.setTurboMidi(extSettings_.rt.turboMidi);
            board2_.setTurboMidi(extSettings_.rt.turboMidi);
            publishSnapshotLocked();
        }
        rebuildPatchManagerBanks();
    }

    lastSavedBlock_ = captureSingleEditBlock();
    abSlots_.captureCurrentIntoActive(lastSavedBlock_);
    undo_.reset(lastSavedBlock_);
    refreshLockedParamMask();

    lastSession_.initialize();
    if (juce::MessageManager::getInstanceWithoutCreating() != nullptr)
        startTimerHz(10);
}

OpenVirusAProcessor::~OpenVirusAProcessor() {
    stopTimer();
    lastSession_.shutdown();
    for (auto* p : getParameters())
        p->removeListener(&paramDirtyListener_);
    DualBoardPool::instance().release();
}

void OpenVirusAProcessor::prepareToPlay(double sampleRate, int samplesPerBlock) {
    const double sr = (sampleRate > 8000.0 && std::isfinite(sampleRate)) ? sampleRate : 48000.0;
    const size_t cap = static_cast<size_t>(std::max(512, samplesPerBlock));
    const auto prepMode = suite::SafetyLimiter::effectiveMode(extSettings_.rt.limiterMode, extSettings_.rt.zeroLatencyMode);

    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        hostSampleRate_ = sr;
        monoScratchR_.assign(cap, 0.0f);
        auxScratchL2_.assign(cap, 0.0f);
        auxScratchR2_.assign(cap, 0.0f);
        auxScratchL3_.assign(cap, 0.0f);
        auxScratchR3_.assign(cap, 0.0f);
        board2ScratchL1_.assign(cap, 0.0f);
        board2ScratchR1_.assign(cap, 0.0f);
        board2ScratchL2_.assign(cap, 0.0f);
        board2ScratchR2_.assign(cap, 0.0f);
        board2ScratchL3_.assign(cap, 0.0f);
        board2ScratchR3_.assign(cap, 0.0f);
        midiOut_.clear();
        midiOut_.ensureSize(kMidiOutReserveBytes);
        deferredMidi_.ensureSize(4096);
        midiOutBytesUsed_ = 0;

        analogUnison_.prepare(hostSampleRate_);
        safetyLimiter_.prepare(hostSampleRate_);
        auxDelay2_.reset();
        auxDelay3_.reset();
        auxDelayWasLookahead_ = false;
        applyMasterVolumeFromSettings();
        postFx_.prepare(hostSampleRate_);
        masterGainSmooth_.reset(hostSampleRate_, 0.005);
        masterGainSmooth_.setCurrentAndTargetValue(currentMasterGain());

        board_.setHostSampleRate(hostSampleRate_);
        board2_.setHostSampleRate(hostSampleRate_);
        boardLatencySamples_.store(board_.latencyHostSamples(), std::memory_order_relaxed);
        midiOutFramer_.reset();
        publishSnapshotLocked();
    }
    setLatencySamples(totalLatencySamples(prepMode));
}

void OpenVirusAProcessor::releaseResources() {
    std::lock_guard<std::mutex> lk(boardMutex_);
    analogUnison_.reset();
    safetyLimiter_.reset();
    postFx_.reset();
}

void OpenVirusAProcessor::reset() {
    std::lock_guard<std::mutex> lk(boardMutex_);
    analogUnison_.reset();
    safetyLimiter_.reset();
    auxDelay2_.reset();
    auxDelay3_.reset();
    auxDelayWasLookahead_ = false;
    postFx_.reset();
    masterGainSmooth_.setCurrentAndTargetValue(currentMasterGain());
    const bool hadBoard2Activity = isBoard2AwakeLocked() ||
                                   std::any_of(sustainDown_.begin(), sustainDown_.end(), [](bool s) { return s; });
    releaseTrackedNotesLocked(-1);
    for (uint8_t ch = 0; ch < 16; ++ch) {
        const uint8_t cc64[3]  = { static_cast<uint8_t>(0xB0 | ch), 64, 0 };
        const uint8_t cc123[3] = { static_cast<uint8_t>(0xB0 | ch), 123, 0 };
        board_.pushMidiMessage(cc64, 3);
        board_.pushMidiMessage(cc123, 3);
        if (hadBoard2Activity) {
            board2_.pushMidiMessage(cc64, 3);
            board2_.pushMidiMessage(cc123, 3);
        }
    }
    board0TailSamples_ = 0;
    board2TailSamples_ = 0;
    board2ClockPlaying_ = false;
    nextBoardCh_.fill(0);
    if (hadBoard2Activity)
        bumpBoard2SyncLocked(80);
    keyboardState.reset();
    midiOutFramer_.reset();
    midiOut_.clear();
    midiOutBytesUsed_ = 0;
    publishSnapshotLocked();
}

bool OpenVirusAProcessor::isBusesLayoutSupported(const BusesLayout& layouts) const {
    const auto mainOut = layouts.getMainOutputChannelSet();
    if (mainOut != juce::AudioChannelSet::stereo() && mainOut != juce::AudioChannelSet::mono())
        return false;
    for (int i = 1; i < layouts.outputBuses.size(); ++i) {
        const auto bus = layouts.outputBuses.getReference(i);
        if (!bus.isDisabled() && bus != juce::AudioChannelSet::stereo() && bus != juce::AudioChannelSet::mono())
            return false;
    }
    for (int i = 0; i < layouts.inputBuses.size(); ++i) {
        const auto bus = layouts.inputBuses.getReference(i);
        if (!bus.isDisabled() && bus != juce::AudioChannelSet::stereo() && bus != juce::AudioChannelSet::mono())
            return false;
    }
    return true;
}

OpenVirusAProcessor::ScopedApvtsSync::ScopedApvtsSync(std::atomic<uint64_t>& gen) noexcept
    : gen_(gen), oddGen_(gen.fetch_add(1, std::memory_order_acq_rel) + 1) {
    // Prevent subsequent APVTS/pendingSync writes from moving ahead of the odd generation publish.
    std::atomic_thread_fence(std::memory_order_seq_cst);
}

OpenVirusAProcessor::ScopedApvtsSync::~ScopedApvtsSync() noexcept {
    gen_.store(oddGen_ + 1, std::memory_order_release);
}

int OpenVirusAProcessor::msToSamplesLocked(int ms) const noexcept {
    return std::max(1, static_cast<int>(std::lround(hostSampleRate_ * static_cast<double>(ms) / 1000.0)));
}

float OpenVirusAProcessor::currentMasterNorm() const noexcept {
    if (knobCcEntries_[0] == nullptr && knobRawPtrs_[0] == nullptr)
        return kDefaultMasterNorm;
    return std::clamp(MidiCcMapping::valueFor(knobCcEntries_[0], knobRawPtrs_[0]), 0.0f, 1.0f);
}

float OpenVirusAProcessor::currentMasterGain() const noexcept {
    return currentMasterNorm() * kMasterMakeupGain;
}

bool OpenVirusAProcessor::isBoardInMultiLocked() const noexcept {
    if (inMultiMode_)
        return true;
    return board_.sysRam.size() > kSysRamModeOffset && (board_.sysRam[kSysRamModeOffset] & 0x7Fu) != 0u;
}

void OpenVirusAProcessor::resetModeAndEditStateLocked() noexcept {
    inMultiMode_ = board_.sysRam.size() > kSysRamModeOffset && (board_.sysRam[kSysRamModeOffset] & 0x7Fu) != 0u;
    modeCooldownSamples_ = msToSamplesLocked(kModeCooldownMs);
    pendingModeSwitch_ = false;
    pendingProgramAfterMode_ = false;
    pendingProgDelaySamples_ = 0;
    lastLcdBank_ = -1;
    lastLcdProg_ = -1;
    resetMultiPcStateLocked();

    const uint64_t curEditSeq = pendingEditSeq_.load(std::memory_order_acquire);
    lastQueuedEditSeq_ = curEditSeq;
    lastAppliedEditSeq_ = curEditSeq;
    editSettleActive_ = false;
    editSettleSamples_ = 0;
    lastScannedParamDirtySeq_ = 0;
    lastScannedCcRev_ = 0xFFFFFFFFu;
    cachedMultiPreviewProg_ = -1;
}

OpenVirusAProcessor::UiSnapshotPod OpenVirusAProcessor::getUiSnapshot() const {
    // Check applied seq before copyLatest so a newly-applied toast cannot be missed between reads.
    const uint32_t appliedToast = appliedUiToastSeq_.load(std::memory_order_acquire);
    const bool toastPending = (appliedToast != uiToastSeq_.load(std::memory_order_acquire));
    UiSnapshotPod snap;
    {
        std::lock_guard<std::mutex> lk(snapReadMutex_);
        snap = snapBuf_.copyLatest();
    }
    if (toastPending) {
        std::lock_guard<std::mutex> lk(uiToastMutex_);
        std::memcpy(snap.statusToast, uiToastShadow_, sizeof(snap.statusToast));
    }
    return snap;
}

void OpenVirusAProcessor::processBlockBypassed(juce::AudioBuffer<float>& buffer, juce::MidiBuffer&) {
    buffer.clear();
    if (bypassReleased_)
        return;
    std::unique_lock<std::mutex> lk(boardMutex_, std::try_to_lock);
    if (!lk.owns_lock())
        return;
    deferredMidi_.clear();
    const bool hadBoard2Activity = board2_.isBooted() &&
                                   (countBoardLatchedVoicesLocked(1) > 0 || board2TailSamples_ > 0 ||
                                    std::any_of(sustainDown_.begin(), sustainDown_.end(), [](bool s) { return s; }));
    for (uint8_t ch = 0; ch < 16; ++ch) {
        const uint8_t susOff[3] = { static_cast<uint8_t>(0xB0u | ch), 64u, 0u };
        board_.pushMidiMessage(susOff, 3);
        if (hadBoard2Activity)
            board2_.pushMidiMessage(susOff, 3);
    }
    releaseTrackedNotesLocked(-1);
    if (hadBoard2Activity)
        bumpBoard2SyncLocked(80);
    bypassReleased_ = true;
}

void OpenVirusAProcessor::processBlock(juce::AudioBuffer<float>& buffer, juce::MidiBuffer& midiMessages) {
    juce::ScopedNoDenormals noDenormals;
    bypassReleased_ = false;
    const int numSamples = buffer.getNumSamples();
    const int totalCh = buffer.getNumChannels();

    if (numSamples <= 0) {
        for (const auto meta : midiMessages)
            deferredMidi_.addEvent(meta.data, meta.numBytes, 0);
        midiMessages.clear();
        return;
    }

    const auto rt = rtSettings_.copyLatest();
    std::unique_lock<std::mutex> lk(boardMutex_, std::try_to_lock);
    if (!lk.owns_lock() && !boardSwapBusy_.load(std::memory_order_relaxed)) {
        for (int spin = 0; spin < 512 && !lk.owns_lock(); ++spin) {
            rtSpinPause();
            (void)lk.try_lock();
        }
    }
    if (!lk.owns_lock()) {
        // Keep MIDI for the next locked block so a note-off is never lost.
        buffer.clear();
        for (const auto meta : midiMessages)
            deferredMidi_.addEvent(meta.data, meta.numBytes, 0);
        midiMessages.clear();
        return;
    }
    if (!deferredMidi_.isEmpty()) {
        deferredMidi_.addEvents(midiMessages, 0, -1, 0);
        midiMessages.swapWith(deferredMidi_);
        deferredMidi_.clear();
    }

    const size_t minScratch = std::min({ monoScratchR_.size(), auxScratchL2_.size(),
                                         auxScratchR2_.size(), auxScratchL3_.size(),
                                         auxScratchR3_.size(),
                                         board2ScratchL1_.size(), board2ScratchR1_.size(),
                                         board2ScratchL2_.size(), board2ScratchR2_.size(),
                                         board2ScratchL3_.size(), board2ScratchR3_.size() });
    if (minScratch == 0) {
        // Host called processBlock before prepareToPlay; avoid dereferencing empty scratch buffers.
        buffer.clear();
        midiMessages.clear();
        return;
    }

    const auto tStart = std::chrono::steady_clock::now();

    if (rt.turboMidi != lastTurboMidi_) {
        lastTurboMidi_ = rt.turboMidi;
        board_.setTurboMidi(rt.turboMidi);
        board2_.setTurboMidi(rt.turboMidi);
    }
    flushPendingToastLocked();

    keyboardState.processNextMidiBuffer(midiMessages, 0, numSamples, true);

    const bool wantMidiOut = rt.midiOutEnabled;
    if (wantMidiOut != midiOutWasEnabled_) {
        midiOutFramer_.reset();
        midiOutWasEnabled_ = wantMidiOut;
    }
    midiOut_.clear();
    midiOutBytesUsed_ = 0;
    if (wantMidiOut) {
        board_.setMidiOutCallback([this](uint8_t byte) {
            midiOutFramer_.pushByte(byte, 0, [this](const uint8_t* data, int n, int pos) {
                if (data == nullptr || n <= 0)
                    return;
                const size_t needed = static_cast<size_t>(n) + 16u;
                if (midiOutBytesUsed_ + needed > kMidiOutReserveBytes)
                    return;
                midiOut_.addEvent(data, n, pos);
                midiOutBytesUsed_ += needed;
            });
        });
    }
    const ScopedMidiOutCallback clearMidiOut{ board_ };

    // Push any queued 267-byte Single dump before UI commands so audition notes/edits follow the new patch.
    flushPendingEditLocked();
    flushCommandsLocked(rt);

    for (const auto meta : midiMessages)
        dispatchMidiMessageLocked(meta.data, meta.numBytes, rt, true);

    syncApvtsToBoardLocked(numSamples);
    advanceButtonDwellLocked(numSamples);
    advanceDemoSequenceLocked(numSamples);

    double bpm = 120.0;
    bool hasHostBpm = false;
    bool isPlaying = false;
    if (auto* ph = getPlayHead()) {
        if (const auto pos = ph->getPosition()) {
            if (const auto b = pos->getBpm(); b && std::isfinite(*b)) {
                bpm = std::clamp(*b, 30.0, 300.0);
                hasHostBpm = true;
            }
            isPlaying = pos->getIsPlaying();
        }
    }
    emitMidiClockLocked(numSamples, bpm, isPlaying);

    // Resolve output and optional sidechain channel indices safely bounded by totalCh.
    const int out1LIdx = (getBusCount(false) > 0 && getBus(false, 0)->isEnabled())
                       ? getChannelIndexInProcessBlockBuffer(false, 0, 0) : -1;
    const int out1RIdx = (getBusCount(false) > 0 && getBus(false, 0)->isEnabled() &&
                          getBus(false, 0)->getNumberOfChannels() > 1)
                       ? getChannelIndexInProcessBlockBuffer(false, 0, 1) : -1;
    const int out2LIdx = (getBusCount(false) > 1 && getBus(false, 1)->isEnabled())
                       ? getChannelIndexInProcessBlockBuffer(false, 1, 0) : -1;
    const int out2RIdx = (getBusCount(false) > 1 && getBus(false, 1)->isEnabled() &&
                          getBus(false, 1)->getNumberOfChannels() > 1)
                       ? getChannelIndexInProcessBlockBuffer(false, 1, 1) : -1;
    const int out3LIdx = (getBusCount(false) > 2 && getBus(false, 2)->isEnabled())
                       ? getChannelIndexInProcessBlockBuffer(false, 2, 0) : -1;
    const int out3RIdx = (getBusCount(false) > 2 && getBus(false, 2)->isEnabled() &&
                          getBus(false, 2)->getNumberOfChannels() > 1)
                       ? getChannelIndexInProcessBlockBuffer(false, 2, 1) : -1;
    const int inLIdx = (getBusCount(true) > 0 && getBus(true, 0)->isEnabled())
                     ? getChannelIndexInProcessBlockBuffer(true, 0, 0) : -1;
    const int inRIdx = (getBusCount(true) > 0 && getBus(true, 0)->isEnabled() &&
                        getBus(true, 0)->getNumberOfChannels() > 1)
                     ? getChannelIndexInProcessBlockBuffer(true, 0, 1) : -1;

    float* const dst1L = safeWritePtr(buffer, out1LIdx);
    float* const dst1R = (out1RIdx != out1LIdx) ? safeWritePtr(buffer, out1RIdx) : nullptr;
    float* const dst2L = (out2LIdx != out1LIdx && out2LIdx != out1RIdx) ? safeWritePtr(buffer, out2LIdx) : nullptr;
    float* const dst2R = (out2RIdx != out2LIdx && out2RIdx != out1LIdx && out2RIdx != out1RIdx)
                       ? safeWritePtr(buffer, out2RIdx) : nullptr;
    float* const dst3L = (out3LIdx != out1LIdx && out3LIdx != out1RIdx &&
                          out3LIdx != out2LIdx && out3LIdx != out2RIdx)
                       ? safeWritePtr(buffer, out3LIdx) : nullptr;
    float* const dst3R = (out3RIdx != out3LIdx && out3RIdx != out1LIdx && out3RIdx != out1RIdx &&
                          out3RIdx != out2LIdx && out3RIdx != out2RIdx)
                       ? safeWritePtr(buffer, out3RIdx) : nullptr;
    const float* const srcInL = safeReadPtr(buffer, inLIdx);
    const float* const srcInR = (inRIdx >= 0) ? safeReadPtr(buffer, inRIdx) : srcInL;

    const int scratchCap = static_cast<int>(minScratch);
    float blkP1L = 0.0f, blkP1R = 0.0f;
    float blkP2L = 0.0f, blkP2R = 0.0f, blkP3L = 0.0f, blkP3R = 0.0f;
    auto& bridge = suite::StandaloneAudioBridge::instance();
    if (hasHostBpm && bridge.isStandaloneRuntime())
        bridge.setMetronomeBpm(bpm);

    masterGainSmooth_.setTargetValue(currentMasterGain());
    suite::AnalogUnisonEnsemble::Params uniP;
    uniP.enabled = midiCc_.valueFor(ccUnisonOn_) > 0.5f;
    uniP.model = std::clamp(static_cast<int>(std::lround(midiCc_.valueFor(ccUnisonModel_))), 0, 2);
    uniP.voices = std::clamp(static_cast<int>(std::lround(midiCc_.valueFor(ccUnisonVoices_))), 2, 12);
    uniP.detuneCents = std::clamp(midiCc_.valueFor(ccUnisonDetune_), 0.0f, 50.0f);
    uniP.spread = std::clamp(midiCc_.valueFor(ccUnisonSpread_) * 0.01f, 0.0f, 1.0f);
    uniP.body = midiCc_.valueFor(ccUnisonBody_) > 0.5f ? 1.0f : 0.0f;
    uniP.vintage = midiCc_.valueFor(ccUnisonVintage_) > 0.5f ? 1.0f : 0.0f;

    const bool canRender = (totalCh > 0 && dst1L != nullptr && board_.isBooted());
    if (canRender) {
        const bool board2Latched = (countBoardLatchedVoicesLocked(1) > 0);
        const bool board2AudioActive = board2_.isBooted() && (board2Latched || board2TailSamples_ > 0);
        const bool board2SyncActive = board2_.isBooted() &&
                                      (board2_.mcu.pendingRxCount() > 0 || board2SyncSamples_ > 0);
        const bool stepBoard2 = board2AudioActive || board2SyncActive;
        if (stepBoard2)
            board2SteppedBlocksAtomic_.fetch_add(1u, std::memory_order_relaxed);
        if (!stepBoard2)
            board2ClockPlaying_ = false;

        const bool hasOut2 = (dst2L != nullptr || dst2R != nullptr);
        const bool hasOut3 = (dst3L != nullptr || dst3R != nullptr);
        float b0BlkPeak = 0.0f;
        float b2BlkPeak = 0.0f;
        int offset = 0;
        while (offset < numSamples) {
            const int chunk = std::min(numSamples - offset, scratchCap);
            float* c1L = dst1L + offset;
            float* c1R = monoScratchR_.data();
            if (dst1R != nullptr)
                c1R = dst1R + offset;
            float* c2L = nullptr;
            if (dst2L != nullptr)
                c2L = dst2L + offset;
            if (dst2L == nullptr && hasOut2)
                c2L = auxScratchL2_.data();
            float* c2R = nullptr;
            if (dst2R != nullptr)
                c2R = dst2R + offset;
            if (dst2R == nullptr && hasOut2)
                c2R = auxScratchR2_.data();
            float* c3L = nullptr;
            if (dst3L != nullptr)
                c3L = dst3L + offset;
            if (dst3L == nullptr && hasOut3)
                c3L = auxScratchL3_.data();
            float* c3R = nullptr;
            if (dst3R != nullptr)
                c3R = dst3R + offset;
            if (dst3R == nullptr && hasOut3)
                c3R = auxScratchR3_.data();
            const float* ciL = (srcInL != nullptr) ? (srcInL + offset) : nullptr;
            const float* ciR = (srcInR != nullptr) ? (srcInR + offset) : nullptr;

            float* b2L1 = board2ScratchL1_.data();
            float* b2R1 = board2ScratchR1_.data();
            float* b2L2 = nullptr;
            float* b2R2 = nullptr;
            if (hasOut2) {
                b2L2 = board2ScratchL2_.data();
                b2R2 = board2ScratchR2_.data();
            }
            float* b2L3 = nullptr;
            float* b2R3 = nullptr;
            if (hasOut3) {
                b2L3 = board2ScratchL3_.data();
                b2R3 = board2ScratchR3_.data();
            }

            if (!stepBoard2) {
                board_.renderHostBlock(c1L, c1R, c2L, c2R, c3L, c3R, ciL, ciR, chunk);
            }
            if (stepBoard2) {
                // EXT IN feeds primary board only so static/thru external input never doubles in level.
                struct Board2Job {
                    virusa::VirusABoard* board;
                    float* o1L; float* o1R;
                    float* o2L; float* o2R;
                    float* o3L; float* o3R;
                    int frames;
                } job{ &board2_, b2L1, b2R1, b2L2, b2R2, b2L3, b2R3, chunk };
                const auto runB2 = [](void* p) noexcept {
                    auto* j = static_cast<Board2Job*>(p);
                    j->board->renderHostBlock(j->o1L, j->o1R, j->o2L, j->o2R, j->o3L, j->o3R, nullptr, nullptr, j->frames);
                };
                const int workerSlot = (chunk >= 16) ? DualBoardPool::instance().tryDispatch(runB2, &job) : -1;
                board_.renderHostBlock(c1L, c1R, c2L, c2R, c3L, c3R, ciL, ciR, chunk);
                DualBoardPool::instance().completeOrSteal(workerSlot, runB2, &job);
            }

            constexpr float kRawDacScale = 1.0f / 8388608.0f;
            b0BlkPeak = std::max({ b0BlkPeak,
                                   std::abs(static_cast<float>(board_.dsp.essi0.out2[0])) * kRawDacScale,
                                   std::abs(static_cast<float>(board_.dsp.essi0.out2[1])) * kRawDacScale,
                                   std::abs(static_cast<float>(board_.dsp.essi0.out3[0])) * kRawDacScale,
                                   std::abs(static_cast<float>(board_.dsp.essi0.out3[1])) * kRawDacScale });
            for (int i = 0; i < chunk; ++i) {
                b0BlkPeak = std::max({ b0BlkPeak, std::abs(c1L[i]), std::abs(c1R[i]) });
                if (hasOut2) b0BlkPeak = std::max({ b0BlkPeak, std::abs(c2L[i]), std::abs(c2R[i]) });
                if (hasOut3) b0BlkPeak = std::max({ b0BlkPeak, std::abs(c3L[i]), std::abs(c3R[i]) });
            }

            if (stepBoard2 && board2AudioActive) {
                b2BlkPeak = std::max({ b2BlkPeak,
                                       std::abs(static_cast<float>(board2_.dsp.essi0.out2[0])) * kRawDacScale,
                                       std::abs(static_cast<float>(board2_.dsp.essi0.out2[1])) * kRawDacScale,
                                       std::abs(static_cast<float>(board2_.dsp.essi0.out3[0])) * kRawDacScale,
                                       std::abs(static_cast<float>(board2_.dsp.essi0.out3[1])) * kRawDacScale });
                for (int i = 0; i < chunk; ++i) {
                    b2BlkPeak = std::max({ b2BlkPeak, std::abs(b2L1[i]), std::abs(b2R1[i]) });
                    c1L[i] += b2L1[i];
                    c1R[i] += b2R1[i];
                    if (hasOut2) {
                        b2BlkPeak = std::max({ b2BlkPeak, std::abs(b2L2[i]), std::abs(b2R2[i]) });
                        c2L[i] += b2L2[i];
                        c2R[i] += b2R2[i];
                    }
                    if (hasOut3) {
                        b2BlkPeak = std::max({ b2BlkPeak, std::abs(b2L3[i]), std::abs(b2R3[i]) });
                        c3L[i] += b2L3[i];
                        c3R[i] += b2R3[i];
                    }
                }
            }

            for (int i = 0; i < chunk; ++i) {
                const float gain = masterGainSmooth_.getNextValue();
                c1L[i] *= gain;
                c1R[i] *= gain;
                if (dst2L != nullptr) c2L[i] *= kMasterMakeupGain;
                if (dst2R != nullptr) c2R[i] *= kMasterMakeupGain;
                if (dst3L != nullptr) c3L[i] *= kMasterMakeupGain;
                if (dst3R != nullptr) c3R[i] *= kMasterMakeupGain;
            }

            analogUnison_.process(c1L, c1R, chunk, uniP);
            postFx_.process(c1L, c1R, chunk, rt.postFx, bpm);
            const bool lookahead = (safetyLimiter_.mode() == suite::SafetyLimiter::Mode::Lookahead);
            safetyLimiter_.process(c1L, c1R, chunk);
            blkP1L = std::max(blkP1L, safetyLimiter_.peakL());
            blkP1R = std::max(blkP1R, safetyLimiter_.peakR());

            if (lookahead && !auxDelayWasLookahead_) {
                auxDelay2_.reset();
                auxDelay3_.reset();
            }
            auxDelayWasLookahead_ = lookahead;
            if (lookahead) {
                auxDelay2_.process(dst2L != nullptr ? c2L : nullptr,
                                   dst2R != nullptr ? c2R : nullptr, chunk);
                auxDelay3_.process(dst3L != nullptr ? c3L : nullptr,
                                   dst3R != nullptr ? c3R : nullptr, chunk);
            }
            if (hasOut2) {
                for (int i = 0; i < chunk; ++i) {
                    if (dst2L != nullptr) blkP2L = std::max(blkP2L, std::abs(c2L[i]));
                    if (dst2R != nullptr) blkP2R = std::max(blkP2R, std::abs(c2R[i]));
                }
            }
            if (hasOut3) {
                for (int i = 0; i < chunk; ++i) {
                    if (dst3L != nullptr) blkP3L = std::max(blkP3L, std::abs(c3L[i]));
                    if (dst3R != nullptr) blkP3R = std::max(blkP3R, std::abs(c3R[i]));
                }
            }

            // Tap post-limiter stereo audio and capture scope before metronome and mono folddown.
            const float* tapPtrs[2] = { c1L, c1R };
            bridge.tapAudioBlock(tapPtrs, 2, chunk);

            const int stride = std::max(1, chunk / 32);
            for (int i = 0; i < chunk; i += stride) {
                scopeRing_[scopeWritePos_] = 0.5f * (c1L[i] + c1R[i]);
                scopeWritePos_ = (scopeWritePos_ + 1) & 127u;
            }

            bridge.mixMetronomeIfEnabled(c1L, c1R, chunk, hostSampleRate_);

            if (dst1R == nullptr) {
                for (int i = 0; i < chunk; ++i)
                    c1L[i] = 0.5f * (c1L[i] + c1R[i]);
            }
            offset += chunk;
        }
        // Clear any host buffer channels not driven by active output buses (after reading EXT IN).
        for (int ch = 0; ch < totalCh; ++ch) {
            if (ch != out1LIdx && ch != out1RIdx && ch != out2LIdx &&
                ch != out2RIdx && ch != out3LIdx && ch != out3RIdx)
                buffer.clear(ch, 0, numSamples);
        }
        constexpr float kTailSilenceThreshold = 1.0e-5f; // -100 dBFS
        const int tailHold = boardTailHoldSamplesLocked();
        const bool board0Latched = (countBoardLatchedVoicesLocked(0) > 0);
        if (board0Latched || b0BlkPeak > kTailSilenceThreshold)
            board0TailSamples_ = tailHold;
        if (!board0Latched && b0BlkPeak <= kTailSilenceThreshold)
            board0TailSamples_ = std::max(0, board0TailSamples_ - numSamples);
        if (board2Latched || (board2AudioActive && b2BlkPeak > kTailSilenceThreshold))
            board2TailSamples_ = tailHold;
        if (!board2Latched && (!board2AudioActive || b2BlkPeak <= kTailSilenceThreshold))
            board2TailSamples_ = std::max(0, board2TailSamples_ - numSamples);
        if (board2SyncSamples_ > 0 && board2_.mcu.pendingRxCount() == 0)
            board2SyncSamples_ = std::max(0, board2SyncSamples_ - numSamples);

        advanceModeSwitchLocked(numSamples);
        advanceMultiPcRestoreLocked(numSamples);
        advanceEditSettleLocked(numSamples);

        board2ActiveAtomic_.store(isBoard2AwakeLocked(), std::memory_order_relaxed);
    }
    if (!canRender) {
        masterGainSmooth_.skip(numSamples);
        buffer.clear();
    }

    board_.setMidiOutCallback(nullptr);
    midiMessages.clear();
    if (wantMidiOut && !midiOut_.isEmpty())
        midiMessages.addEvents(midiOut_, 0, -1, 0);

    peak1L_ = std::max(blkP1L, peak1L_ * 0.88f);
    peak1R_ = std::max(blkP1R, peak1R_ * 0.88f);
    peak2L_ = std::max(blkP2L, peak2L_ * 0.88f);
    peak2R_ = std::max(blkP2R, peak2R_ * 0.88f);
    peak3L_ = std::max(blkP3L, peak3L_ * 0.88f);
    peak3R_ = std::max(blkP3R, peak3R_ * 0.88f);

    if (toastFramesLeft_ > 0) {
        toastFramesLeft_ -= numSamples;
        if (toastFramesLeft_ <= 0)
            statusToastBuf_[0] = '\0';
    }

    const auto tEnd = std::chrono::steady_clock::now();
    const double blockMs = (1000.0 * static_cast<double>(numSamples)) / hostSampleRate_;
    const double procMs = std::chrono::duration<double, std::milli>(tEnd - tStart).count();
    const float instPct = (blockMs > 1e-4) ? static_cast<float>(100.0 * procMs / blockMs) : 0.0f;
    lastCpuPct_ = 0.85f * lastCpuPct_ + 0.15f * std::clamp(instPct, 0.0f, 100.0f);

    publishSnapshotLocked();
}

void OpenVirusAProcessor::flushPendingToastLocked() {
    const uint32_t seq = uiToastSeq_.load(std::memory_order_acquire);
    if (seq == lastAppliedUiToastSeq_)
        return;
    const auto pod = pendingToastBuf_.copyLatest();
    std::memcpy(statusToastBuf_, pod.text, sizeof(statusToastBuf_));
    statusToastBuf_[sizeof(statusToastBuf_) - 1] = '\0';
    toastFramesLeft_ = (statusToastBuf_[0] != '\0') ? msToSamplesLocked(2500) : 0;
    lastAppliedUiToastSeq_ = pod.seq;
}

void OpenVirusAProcessor::flushPendingEditLocked() {
    if (!board_.isBooted())
        return;
    const uint64_t latestSeq = pendingEditSeq_.load(std::memory_order_acquire);
    if (latestSeq == lastQueuedEditSeq_)
        return;
    auto req = pendingEditBuf_.copyLatest();
    if (req.preserveLocked && board_.sysRam.size() >= 256) {
        applyLockedBytes(req.patch.data(), board_.sysRam.data(),
                         lockedPageAMaskLo_.load(std::memory_order_relaxed),
                         lockedPageAMaskHi_.load(std::memory_order_relaxed),
                         lockedPageBMaskLo_.load(std::memory_order_relaxed),
                         lockedPageBMaskHi_.load(std::memory_order_relaxed));
    }
    uint8_t syx[267]{};
    writeSingleDumpSysex(0x00, 0x40, req.patch.data(), syx);
    if (board_.mcu.pendingRxCount() + sizeof(syx) >= virusa::Sab80c535::kUartQueueCap)
        return; // Retry on next block; never truncate a 267-byte Single dump.
    if (board2_.isBooted() && board2_.mcu.pendingRxCount() + sizeof(syx) >= virusa::Sab80c535::kUartQueueCap)
        return;
    if (!board_.mcu.queueUartRxMessage(syx, sizeof(syx)))
        return;
    if (board2_.isBooted()) {
        (void)board2_.mcu.queueUartRxMessage(syx, sizeof(syx));
        bumpBoard2SyncLocked(lastTurboMidi_ ? 120 : 260);
    }
    lastQueuedEditSeq_ = req.seq;
    editSettleActive_ = true;
    editSettleSamples_ = msToSamplesLocked(lastTurboMidi_ ? 60 : 160);
}

int OpenVirusAProcessor::boardTailHoldSamplesLocked() const noexcept {
    const bool delayOffInSingle = !isBoardInMultiLocked() &&
                                  board_.sysRam.size() >= 128u &&
                                  (board_.sysRam[113] & 0x7Fu) == 0u;
    return msToSamplesLocked(delayOffInSingle ? 250 : 1000);
}

bool OpenVirusAProcessor::isBoard2AwakeLocked() const noexcept {
    if (!board2_.isBooted())
        return false;
    return countBoardLatchedVoicesLocked(1) > 0 || board2TailSamples_ > 0 ||
           board2SyncSamples_ > 0 || board2_.mcu.pendingRxCount() > 0;
}

void OpenVirusAProcessor::resetVoiceRoutingLocked() noexcept {
    for (auto& chOwners : noteOwner_)
        chOwners.fill(-1);
    for (int b = 0; b < kNumBoards; ++b) {
        boardHeldLo_[static_cast<size_t>(b)].fill(0);
        boardHeldHi_[static_cast<size_t>(b)].fill(0);
        boardSustainedLo_[static_cast<size_t>(b)].fill(0);
        boardSustainedHi_[static_cast<size_t>(b)].fill(0);
        boardLatchedCountAtomic_[static_cast<size_t>(b)].store(0, std::memory_order_relaxed);
    }
    activeNotesChLo_.fill(0);
    activeNotesChHi_.fill(0);
    sustainDown_.fill(false);
    nextBoardCh_.fill(0);
    heldLo_ = 0;
    heldHi_ = 0;
    heldNotesLo.store(0, std::memory_order_relaxed);
    heldNotesHi.store(0, std::memory_order_relaxed);
    board0TailSamples_ = 0;
    board2TailSamples_ = 0;
    board2SyncSamples_ = 0;
    board2ClockPlaying_ = false;
    board2ActiveAtomic_.store(false, std::memory_order_relaxed);
}

void OpenVirusAProcessor::updateBoardLatchedTelemetryLocked() noexcept {
    for (int b = 0; b < kNumBoards; ++b)
        boardLatchedCountAtomic_[static_cast<size_t>(b)].store(countBoardLatchedVoicesLocked(b), std::memory_order_relaxed);
}

void OpenVirusAProcessor::bumpBoard2SyncLocked(int settleMs) noexcept {
    if (!board2_.isBooted() || settleMs <= 0)
        return;
    board2SyncSamples_ = std::max(board2SyncSamples_, msToSamplesLocked(settleMs));
}

void OpenVirusAProcessor::pushMirrorMidiLocked(const uint8_t* bytes, size_t len, int settleMs) {
    if (bytes == nullptr || len == 0)
        return;
    board_.pushMidiMessage(bytes, len);
    if (!board2_.isBooted())
        return;
    board2_.pushMidiMessage(bytes, len);
    bumpBoard2SyncLocked(settleMs);
}

bool OpenVirusAProcessor::shouldForcePrimaryBoardLocked(uint8_t ch) const noexcept {
    if (!board2_.isBooted())
        return true;
    if (!isBoardInMultiLocked()) {
        if (board_.sysRam.size() < 256u)
            return false;
        const uint8_t keyMode = board_.sysRam[94] & 0x7Fu;
        const uint8_t arpMode = board_.sysRam[128u + 1u] & 0x7Fu;
        return keyMode != 0u || arpMode != 0u;
    }
    if (board_.sysRam.size() < 0x1300u || (board_.sysRam[0x0200u] & 0x80u) != 0u)
        return false;
    const uint8_t chMask = ch & 0x0Fu;
    for (size_t p = 0; p < 16u; ++p) {
        const uint8_t partCh = board_.sysRam[0x1200u + 64u + p] & 0x0Fu;
        const bool partEnabled = (board_.sysRam[0x1200u + 240u + p] & 0x01u) != 0u;
        if (!partEnabled || partCh != chMask)
            continue;
        const size_t partBase = 0x0200u + p * 0x100u;
        const uint8_t keyMode = board_.sysRam[partBase + 94u] & 0x7Fu;
        const uint8_t arpMode = board_.sysRam[partBase + 128u + 1u] & 0x7Fu;
        if (keyMode != 0u || arpMode != 0u)
            return true;
    }
    return false;
}

int OpenVirusAProcessor::countBoardLatchedVoicesLocked(int boardIdx) const noexcept {
    if (boardIdx < 0 || boardIdx >= kNumBoards)
        return 0;
    const size_t b = static_cast<size_t>(boardIdx);
    int total = 0;
    for (size_t ch = 0; ch < 16u; ++ch) {
        total += popcount64(boardHeldLo_[b][ch] | boardSustainedLo_[b][ch]);
        total += popcount64(boardHeldHi_[b][ch] | boardSustainedHi_[b][ch]);
    }
    return total;
}

int OpenVirusAProcessor::selectBoardForNoteLocked(uint8_t ch, uint8_t note) noexcept {
    if (!board2_.isBooted())
        return 0;
    const int8_t existing = noteOwner_[ch][note];
    if (existing >= 0 && existing < kNumBoards)
        return existing;
    if (isParamBitSet(boardSustainedLo_[0][ch], boardSustainedHi_[0][ch], note))
        return 0;
    if (isParamBitSet(boardSustainedLo_[1][ch], boardSustainedHi_[1][ch], note))
        return 1;
    if (shouldForcePrimaryBoardLocked(ch))
        return 0;
    const int load0 = countBoardLatchedVoicesLocked(0);
    const int load1 = countBoardLatchedVoicesLocked(1);
    if (load0 < load1) {
        nextBoardCh_[ch] = 1u;
        return 0;
    }
    if (load1 < load0) {
        nextBoardCh_[ch] = 0u;
        return 1;
    }
    if (load0 == 0 && board0TailSamples_ <= 0) {
        nextBoardCh_[ch] = 1u;
        return 0;
    }
    const int picked = static_cast<int>(nextBoardCh_[ch] & 1u);
    nextBoardCh_[ch] = static_cast<uint8_t>(1u - picked);
    return picked;
}

void OpenVirusAProcessor::routeNoteOnLocked(uint8_t ch, uint8_t note, uint8_t vel) {
    const uint8_t c = ch & 0x0Fu;
    const uint8_t n = note & 0x7Fu;
    const uint8_t v = static_cast<uint8_t>(std::clamp(static_cast<int>(vel & 0x7Fu), 1, 127));
    const int target = selectBoardForNoteLocked(c, n);
    const size_t bIdx = static_cast<size_t>(target);

    noteOwner_[c][n] = static_cast<int8_t>(target);
    setParamBit(boardHeldLo_[bIdx][c], boardHeldHi_[bIdx][c], n);
    clearParamBit(boardSustainedLo_[bIdx][c], boardSustainedHi_[bIdx][c], n);
    setParamBit(activeNotesChLo_[c], activeNotesChHi_[c], n);
    setParamBit(heldLo_, heldHi_, n);
    heldNotesLo.store(heldLo_, std::memory_order_relaxed);
    heldNotesHi.store(heldHi_, std::memory_order_relaxed);
    updateBoardLatchedTelemetryLocked();

    const uint8_t msg[3] = { static_cast<uint8_t>(0x90u | c), n, v };
    if (target == 1) {
        board2_.pushMidiMessage(msg, 3);
        board2TailSamples_ = std::max(board2TailSamples_, boardTailHoldSamplesLocked());
        return;
    }
    board_.pushMidiMessage(msg, 3);
    board0TailSamples_ = std::max(board0TailSamples_, boardTailHoldSamplesLocked());
}

void OpenVirusAProcessor::routeNoteOffLocked(uint8_t ch, uint8_t note, uint8_t vel) {
    const uint8_t c = ch & 0x0Fu;
    const uint8_t n = note & 0x7Fu;
    const uint8_t msg[3] = { static_cast<uint8_t>(0x80u | c), n, static_cast<uint8_t>(vel & 0x7Fu) };

    const int8_t owner = noteOwner_[c][n];
    noteOwner_[c][n] = -1;
    clearParamBit(activeNotesChLo_[c], activeNotesChHi_[c], n);
    recomputeHeldNotesLocked();

    if (owner >= 0 && owner < kNumBoards) {
        const size_t bIdx = static_cast<size_t>(owner);
        clearParamBit(boardHeldLo_[bIdx][c], boardHeldHi_[bIdx][c], n);
        if (sustainDown_[c])
            setParamBit(boardSustainedLo_[bIdx][c], boardSustainedHi_[bIdx][c], n);
        updateBoardLatchedTelemetryLocked();
        if (owner == 1) {
            board2_.pushMidiMessage(msg, 3);
            board2TailSamples_ = std::max(board2TailSamples_, boardTailHoldSamplesLocked());
            return;
        }
        board_.pushMidiMessage(msg, 3);
        board0TailSamples_ = std::max(board0TailSamples_, boardTailHoldSamplesLocked());
        return;
    }

    board_.pushMidiMessage(msg, 3);
    if (isBoard2AwakeLocked())
        board2_.pushMidiMessage(msg, 3);
}

void OpenVirusAProcessor::handleSustainPedalLocked(uint8_t ch, uint8_t effVal) {
    const uint8_t c = ch & 0x0Fu;
    const uint8_t v = effVal & 0x7Fu;
    const bool down = (v >= 64u);
    const bool wasDown = sustainDown_[c];
    sustainDown_[c] = down;
    if (wasDown && !down) {
        const bool b2HadSustained = (boardSustainedLo_[1][c] != 0ULL || boardSustainedHi_[1][c] != 0ULL);
        boardSustainedLo_[0][c] = 0;
        boardSustainedHi_[0][c] = 0;
        boardSustainedLo_[1][c] = 0;
        boardSustainedHi_[1][c] = 0;
        updateBoardLatchedTelemetryLocked();
        if (b2HadSustained)
            board2TailSamples_ = std::max(board2TailSamples_, boardTailHoldSamplesLocked());
    }
    const uint8_t msg[3] = { static_cast<uint8_t>(0xB0u | c), 64u, v };
    pushMirrorMidiLocked(msg, 3, 40);
}

void OpenVirusAProcessor::dispatchMidiMessageLocked(const uint8_t* raw, int len,
                                                    const suite::RtSettings& rt, bool fromHost) {
    if (raw == nullptr || len <= 0)
        return;
    const uint8_t stByte = raw[0];
    const bool isChanMsg = (stByte >= 0x80u && stByte <= 0xEFu);
    const uint8_t ch = stByte & 0x0Fu;
    if (fromHost && rt.midiChannelFilter > 0 && isChanMsg && (static_cast<int>(ch) + 1) != rt.midiChannelFilter)
        return;

    const uint8_t status = stByte & 0xF0u;
    // OS 2.80 maps CC 6/38/98/99 directly to Page A (no NRPN), so only gate Virus SysEx param changes.
    if (isVirusParamChangeSysex(raw, static_cast<size_t>(len))) {
        if (fromHost && !rt.nrpnEnabled)
            return;
        if (raw[6] == static_cast<uint8_t>(SysExPage::PageC) && raw[8] == kPageCMultiPrgChgIdx)
            resetMultiPcStateLocked();
        int settleMs = 40;
        if (raw[6] == static_cast<uint8_t>(SysExPage::PageC) && raw[8] == 0x7Au)
            settleMs = (raw[9] == 0x02u) ? 500 : 200;
        pushMirrorMidiLocked(raw, static_cast<size_t>(len), settleMs);
        return;
    }
    if (isVirusDumpRequestSysex(raw, static_cast<size_t>(len))) {
        board_.pushMidiMessage(raw, static_cast<size_t>(len));
        return;
    }
    if (fromHost && rt.ignoreProgramChange && status == 0xC0u && len >= 2)
        return;

    if (status == 0xB0u && len >= 3) {
        const int cc = static_cast<int>(raw[1] & 0x7Fu);
        const int val = static_cast<int>(raw[2] & 0x7Fu);
        if (fromHost)
            midiCc_.applyCc(cc, val);
        if (cc == 121) {
            applyMidiResetAllControllersLocked();
            pushMirrorMidiLocked(raw, static_cast<size_t>(len), 40);
            return;
        }
        if (cc == 120 || cc == 123) {
            applyChannelPanicLocked(ch, cc);
            return;
        }
        if (cc == 1) {
            modWheel_ = static_cast<float>(val) / 127.0f;
            modWheelNow.store(modWheel_, std::memory_order_relaxed);
        }
        if (cc == 64) {
            const uint8_t effVal = static_cast<uint8_t>((fromHost && rt.sustainInverted) ? (127 - val) : val);
            handleSustainPedalLocked(ch, effVal);
            return;
        }
        trackMidiEventLocked(raw, len);
        pushMirrorMidiLocked(raw, static_cast<size_t>(len), (cc == 0x20) ? 60 : 40);
        return;
    }
    if (status == 0x90u && len >= 3) {
        const uint8_t note = raw[1] & 0x7Fu;
        const uint8_t rawVel = raw[2] & 0x7Fu;
        if (rawVel == 0u) {
            routeNoteOffLocked(ch, note, 0u);
            return;
        }
        uint8_t vel = rawVel;
        if (fromHost && std::abs(rt.velocityCurve) > 1e-4f)
            vel = static_cast<uint8_t>(suite::shapeVelocity127(rawVel, rt.velocityCurve));
        routeNoteOnLocked(ch, note, vel);
        return;
    }
    if (status == 0x80u && len >= 3) {
        routeNoteOffLocked(ch, raw[1] & 0x7Fu, raw[2] & 0x7Fu);
        return;
    }
    if (status == 0xD0u && len >= 2) {
        const uint8_t rawAt = raw[1] & 0x7Fu;
        uint8_t shapedAt = rawAt;
        if (fromHost && std::abs(rt.aftertouchCurve) > 1e-4f)
            shapedAt = static_cast<uint8_t>(suite::shapeVelocity127(rawAt, rt.aftertouchCurve));
        const uint8_t msg[2] = { stByte, shapedAt };
        pushMirrorMidiLocked(msg, 2, 40);
        return;
    }
    if (status == 0xA0u && len >= 3) {
        const uint8_t note = raw[1] & 0x7Fu;
        const uint8_t rawAt = raw[2] & 0x7Fu;
        uint8_t shapedAt = rawAt;
        if (fromHost && std::abs(rt.aftertouchCurve) > 1e-4f)
            shapedAt = static_cast<uint8_t>(suite::shapeVelocity127(rawAt, rt.aftertouchCurve));
        const uint8_t msg[3] = { stByte, note, shapedAt };
        board_.pushMidiMessage(msg, 3);
        const bool sendToBoard2 = board2_.isBooted() &&
            (noteOwner_[ch][note] == 1 ||
             isParamBitSet(boardSustainedLo_[1][ch], boardSustainedHi_[1][ch], note) ||
             board2TailSamples_ > 0);
        if (sendToBoard2)
            board2_.pushMidiMessage(msg, 3);
        return;
    }
    if (stByte >= 0xF8u) {
        board_.pushMidiMessage(raw, static_cast<size_t>(len));
        if ((stByte == 0xFFu && board2_.isBooted()) || isBoard2AwakeLocked())
            board2_.pushMidiMessage(raw, static_cast<size_t>(len));
        return;
    }
    trackMidiEventLocked(raw, len);
    int settleMs = 40;
    if (status == 0xC0u)
        settleMs = 220;
    if (stByte == 0xF0u)
        settleMs = lastTurboMidi_ ? 140 : 260;
    pushMirrorMidiLocked(raw, static_cast<size_t>(len), settleMs);
}

void OpenVirusAProcessor::flushCommandsLocked(const suite::RtSettings& rt) {
    PendingCmd cmd;
    while (cmdFifo_.pop(cmd)) {
        switch (cmd.type) {
            case PendingCmd::NoteOn:
                routeNoteOnLocked(0u, static_cast<uint8_t>(cmd.a & 0x7F),
                                  static_cast<uint8_t>(std::clamp(cmd.b, 1, 127)));
                break;
            case PendingCmd::NoteOff:
                routeNoteOffLocked(0u, static_cast<uint8_t>(cmd.a & 0x7F), 0u);
                break;
            case PendingCmd::PitchWheel14: {
                const int v = std::clamp(cmd.a, 0, 16383);
                const uint8_t m[3] = { 0xE0, static_cast<uint8_t>(v & 0x7F),
                                       static_cast<uint8_t>((v >> 7) & 0x7F) };
                pitchBend_ = static_cast<float>(v - 8192) / 8192.0f;
                pitchBendNow.store(pitchBend_, std::memory_order_relaxed);
                pushMirrorMidiLocked(m, 3, 40);
                break;
            }
            case PendingCmd::ModWheel7: {
                const int v = std::clamp(cmd.a, 0, 127);
                const uint8_t m[3] = { 0xB0, 1, static_cast<uint8_t>(v) };
                modWheel_ = static_cast<float>(v) / 127.0f;
                modWheelNow.store(modWheel_, std::memory_order_relaxed);
                pushMirrorMidiLocked(m, 3, 40);
                break;
            }
            case PendingCmd::Aftertouch7: {
                const int v = std::clamp(cmd.a, 0, 127);
                const uint8_t m[2] = { 0xD0, static_cast<uint8_t>(v) };
                pushMirrorMidiLocked(m, 2, 40);
                break;
            }
            case PendingCmd::PotSet:
                if (cmd.a >= 0 && cmd.a < 32) {
                    const uint8_t potVal = static_cast<uint8_t>(std::clamp(cmd.b, 0, 255));
                    board_.setPotRaw(cmd.a, potVal);
                    if (board2_.isBooted()) {
                        board2_.setPotRaw(cmd.a, potVal);
                        bumpBoard2SyncLocked(60);
                    }
                }
                break;
            case PendingCmd::SwitchSet: {
                const int sw = cmd.a;
                if (sw < 0 || sw >= 32)
                    break;
                const bool down = (cmd.b != 0);
                if (down) {
                    board_.setSwitch(sw, true);
                    if (board2_.isBooted()) {
                        board2_.setSwitch(sw, true);
                        bumpBoard2SyncLocked(120);
                    }
                    switchDownAtomic_[static_cast<size_t>(sw)].store(true, std::memory_order_relaxed);
                    switchHoldSamples_[static_cast<size_t>(sw)] = msToSamplesLocked(45);
                    switchPendingRelease_[static_cast<size_t>(sw)] = false;
                    break;
                }
                if (switchHoldSamples_[static_cast<size_t>(sw)] > 0) {
                    switchPendingRelease_[static_cast<size_t>(sw)] = true;
                    break;
                }
                board_.setSwitch(sw, false);
                if (board2_.isBooted()) {
                    board2_.setSwitch(sw, false);
                    bumpBoard2SyncLocked(80);
                }
                switchDownAtomic_[static_cast<size_t>(sw)].store(false, std::memory_order_relaxed);
                break;
            }
            case PendingCmd::SysExParam: {
                const auto page = static_cast<SysExPage>(cmd.a);
                if (!isValidParamPage(page) || cmd.c < 0 || cmd.c >= 128)
                    break;
                if (page == SysExPage::PageC && cmd.c == kPageCMultiPrgChgIdx)
                    resetMultiPcStateLocked();
                const auto syx = makeParamSysex(page,
                                                static_cast<uint8_t>(cmd.b),
                                                static_cast<uint8_t>(cmd.c),
                                                cmd.data[0]);
                int settleMs = 40;
                if (page == SysExPage::PageC && cmd.c == 0x7A)
                    settleMs = (cmd.data[0] == 0x02u) ? 500 : 200;
                pushMirrorMidiLocked(syx.data(), syx.size(), settleMs);
                break;
            }
            case PendingCmd::MidiShort:
                if (cmd.len > 0 && cmd.len <= 3)
                    dispatchMidiMessageLocked(cmd.data, static_cast<int>(cmd.len), rt, false);
                break;
            case PendingCmd::SelectBankProg: {
                const int bank = std::clamp(cmd.a, 0, 4);
                const int prog = std::clamp(cmd.b, 0, 127);
                currentBank.store(bank, std::memory_order_relaxed);
                currentProgram.store(prog, std::memory_order_relaxed);
                lastLcdBank_ = -1;
                lastLcdProg_ = -1;
                const bool wasWaitingSingle = !inMultiMode_ && pendingProgramAfterMode_ && pendingTargetBank_ < 4;
                const bool wasWaitingMulti = inMultiMode_ && pendingProgramAfterMode_ && pendingTargetBank_ == 4;
                const int prevProgDelay = pendingProgDelaySamples_;
                pendingModeSwitch_ = false;
                pendingProgramAfterMode_ = false;
                pendingProgDelaySamples_ = 0;

                if (bank < 4) {
                    multiPcTargetProg_ = -1;
                    if (multiPcState_ == MultiPcState::PendingEnable) {
                        multiPcState_ = MultiPcState::PendingRestore;
                        multiPcRestoreSamples_ = 0;
                    }
                    if (wasWaitingSingle) {
                        pendingProgramAfterMode_ = true;
                        pendingTargetBank_ = bank;
                        pendingTargetProg_ = prog;
                        pendingProgDelaySamples_ = std::max(1, prevProgDelay);
                        break;
                    }
                    if (!isBoardInMultiLocked()) {
                        const uint8_t msg[5] = { 0xB0, 0x20, static_cast<uint8_t>(bank),
                                                 0xC0, static_cast<uint8_t>(prog) };
                        pushMirrorMidiLocked(msg, 5, 220);
                        break;
                    }
                    // OS 2.80 PageC part=0x00 idx=0x7A: 0=Single, 1=Multi-Single, 2=Multi.
                    const auto syx = makeParamSysex(SysExPage::PageC, 0x00, 0x7A, 0x00);
                    pushMirrorMidiLocked(syx.data(), syx.size(), 200);
                    inMultiMode_ = false;
                    modeCooldownSamples_ = msToSamplesLocked(kModeCooldownMs);
                    pendingProgramAfterMode_ = true;
                    pendingTargetBank_ = bank;
                    pendingTargetProg_ = prog;
                    pendingProgDelaySamples_ = msToSamplesLocked(kModeToSingleDelayMs);
                    break;
                }
                if (wasWaitingMulti) {
                    pendingProgramAfterMode_ = true;
                    pendingTargetBank_ = 4;
                    pendingTargetProg_ = prog;
                    pendingProgDelaySamples_ = std::max(1, prevProgDelay);
                    break;
                }
                // Wait out post-boot / post-7A=0 cooldown before trusting sysRam[0x7F02] == 2.
                const bool alreadyMulti = (modeCooldownSamples_ == 0) &&
                                          board_.sysRam.size() > kSysRamModeOffset &&
                                          (board_.sysRam[kSysRamModeOffset] & 0x7Fu) == 2u;
                if (alreadyMulti) {
                    inMultiMode_ = true;
                    sendUiMultiProgramChangeLocked(prog);
                    break;
                }
                if (modeCooldownSamples_ > 0) {
                    pendingModeSwitch_ = true;
                    pendingTargetBank_ = 4;
                    pendingTargetProg_ = prog;
                    break;
                }
                const auto syx = makeParamSysex(SysExPage::PageC, 0x00, 0x7A, 0x02);
                pushMirrorMidiLocked(syx.data(), syx.size(), 500);
                inMultiMode_ = true;
                pendingProgramAfterMode_ = true;
                pendingTargetBank_ = 4;
                pendingTargetProg_ = prog;
                pendingProgDelaySamples_ = msToSamplesLocked(kModeToMultiDelayMs);
                break;
            }
            case PendingCmd::DemoTrigger:
                board_.setSwitch(virusa::hw::kSwCtrl, true);
                board_.setSwitch(virusa::hw::kSwEdit, true);
                demoStage_ = 1;
                demoSamplesLeft_ = msToSamplesLocked(80);
                setToastLocked("Starting OS 2.80 Demo Song...");
                break;
            case PendingCmd::Panic:
                applyPanicLocked();
                break;
        }
    }
}

void OpenVirusAProcessor::advanceModeSwitchLocked(int numSamples) {
    if (!board_.isBooted())
        return;
    if (modeCooldownSamples_ > 0)
        modeCooldownSamples_ = std::max(0, modeCooldownSamples_ - numSamples);
    if (pendingModeSwitch_ && modeCooldownSamples_ <= 0) {
        pendingModeSwitch_ = false;
        const auto syx = makeParamSysex(SysExPage::PageC, 0x00, 0x7A, 0x02);
        pushMirrorMidiLocked(syx.data(), syx.size(), 500);
        inMultiMode_ = true;
        pendingProgramAfterMode_ = true;
        pendingProgDelaySamples_ = msToSamplesLocked(kModeToMultiDelayMs);
        return;
    }
    if (!pendingProgramAfterMode_)
        return;
    pendingProgDelaySamples_ -= numSamples;
    if (pendingProgDelaySamples_ > 0)
        return;
    pendingProgramAfterMode_ = false;
    pendingProgDelaySamples_ = 0;
    if (pendingTargetBank_ < 4) {
        const uint8_t msg[5] = { 0xB0, 0x20, static_cast<uint8_t>(pendingTargetBank_),
                                 0xC0, static_cast<uint8_t>(pendingTargetProg_) };
        pushMirrorMidiLocked(msg, 5, 220);
        return;
    }
    sendUiMultiProgramChangeLocked(pendingTargetProg_);
}

void OpenVirusAProcessor::resetMultiPcStateLocked() noexcept {
    multiPcState_ = MultiPcState::Idle;
    multiPcRestoreSamples_ = 0;
    multiPcTargetProg_ = -1;
}

void OpenVirusAProcessor::sendUiMultiProgramChangeLocked(int prog) {
    const int clamped = std::clamp(prog, 0, 127);
    if (multiPcState_ == MultiPcState::PendingEnable || multiPcState_ == MultiPcState::SettlingRestore) {
        multiPcTargetProg_ = clamped;
        return;
    }
    const bool multiPcEnabled = board_.sysRam.size() <= kSysRamMultiPrgChgOffset ||
                                (board_.sysRam[kSysRamMultiPrgChgOffset] & 0x7Fu) != 0u;
    if (multiPcState_ == MultiPcState::PendingRestore || multiPcEnabled) {
        if (multiPcState_ == MultiPcState::PendingRestore)
            multiPcRestoreSamples_ = msToSamplesLocked(lastTurboMidi_ ? kMultiPcRestoreTurboMs : kMultiPcRestoreSlowMs);
        const uint8_t pc[2] = { 0xC0u, static_cast<uint8_t>(clamped) };
        pushMirrorMidiLocked(pc, 2, 220);
        return;
    }
    // OS 2.80 commits PageC #86 asynchronously (~2-4 ms); wait for sysRam[0x2456] before sending 0xC0.
    const auto enable = makeParamSysex(SysExPage::PageC, 0x00, kPageCMultiPrgChgIdx, 1u);
    if (!board_.mcu.queueUartRxMessage(enable.data(), enable.size()))
        return;
    if (board2_.isBooted()) {
        (void)board2_.mcu.queueUartRxMessage(enable.data(), enable.size());
        bumpBoard2SyncLocked(kMultiPcEnableTimeoutMs + 50);
    }
    multiPcState_ = MultiPcState::PendingEnable;
    multiPcTargetProg_ = clamped;
    multiPcRestoreSamples_ = msToSamplesLocked(kMultiPcEnableTimeoutMs);
}

void OpenVirusAProcessor::advanceMultiPcRestoreLocked(int numSamples) {
    if (!board_.isBooted() || multiPcState_ == MultiPcState::Idle ||
        pendingModeSwitch_ || pendingProgramAfterMode_) {
        return;
    }
    const bool multiPcEnabled = board_.sysRam.size() > kSysRamMultiPrgChgOffset &&
                                (board_.sysRam[kSysRamMultiPrgChgOffset] & 0x7Fu) != 0u;
    multiPcRestoreSamples_ -= numSamples;
    if (multiPcState_ == MultiPcState::PendingEnable) {
        if (!multiPcEnabled && multiPcRestoreSamples_ > 0)
            return;
        if (multiPcEnabled && multiPcTargetProg_ >= 0 && inMultiMode_) {
            const uint8_t pc[2] = { 0xC0u, static_cast<uint8_t>(multiPcTargetProg_) };
            pushMirrorMidiLocked(pc, 2, 220);
        }
        multiPcTargetProg_ = -1;
        multiPcState_ = MultiPcState::PendingRestore;
        multiPcRestoreSamples_ = multiPcEnabled
            ? msToSamplesLocked(lastTurboMidi_ ? kMultiPcRestoreTurboMs : kMultiPcRestoreSlowMs)
            : 0;
        return;
    }
    if (multiPcState_ == MultiPcState::SettlingRestore) {
        if (multiPcEnabled && multiPcRestoreSamples_ > 0)
            return;
        const int nextProg = multiPcTargetProg_;
        resetMultiPcStateLocked();
        if (nextProg >= 0 && inMultiMode_)
            sendUiMultiProgramChangeLocked(nextProg);
        return;
    }
    if (multiPcRestoreSamples_ > 0)
        return;
    if (board_.mcu.pendingRxCount() != 0 && multiPcRestoreSamples_ > -msToSamplesLocked(250))
        return;
    const auto restore = makeParamSysex(SysExPage::PageC, 0x00, kPageCMultiPrgChgIdx, 0u);
    if (!board_.mcu.queueUartRxMessage(restore.data(), restore.size()))
        return;
    if (board2_.isBooted()) {
        (void)board2_.mcu.queueUartRxMessage(restore.data(), restore.size());
        bumpBoard2SyncLocked(lastTurboMidi_ ? 60 : 120);
    }
    multiPcState_ = MultiPcState::SettlingRestore;
    multiPcRestoreSamples_ = msToSamplesLocked(lastTurboMidi_ ? 30 : 80);
}

void OpenVirusAProcessor::advanceEditSettleLocked(int numSamples) {
    if (!editSettleActive_)
        return;
    editSettleSamples_ -= numSamples;
    if (editSettleSamples_ > 0)
        return;
    if (board_.mcu.pendingRxCount() != 0 && editSettleSamples_ > -msToSamplesLocked(250))
        return;
    editSettleActive_ = false;
    editSettleSamples_ = 0;
    lastAppliedEditSeq_ = lastQueuedEditSeq_;
}

void OpenVirusAProcessor::advanceButtonDwellLocked(int numSamples) {
    for (int sw = 0; sw < 32; ++sw) {
        const size_t idx = static_cast<size_t>(sw);
        if (switchHoldSamples_[idx] <= 0)
            continue;
        switchHoldSamples_[idx] -= numSamples;
        if (switchHoldSamples_[idx] <= 0 && switchPendingRelease_[idx]) {
            switchPendingRelease_[idx] = false;
            board_.setSwitch(sw, false);
            if (board2_.isBooted()) {
                board2_.setSwitch(sw, false);
                bumpBoard2SyncLocked(80);
            }
            switchDownAtomic_[idx].store(false, std::memory_order_relaxed);
        }
    }
}

void OpenVirusAProcessor::advanceDemoSequenceLocked(int numSamples) {
    if (demoStage_ == 0)
        return;
    demoSamplesLeft_ -= numSamples;
    if (demoSamplesLeft_ > 0)
        return;
    if (demoStage_ == 1) {
        board_.setSwitch(virusa::hw::kSwCtrl, false);
        board_.setSwitch(virusa::hw::kSwEdit, false);
        demoStage_ = 2;
        demoSamplesLeft_ = static_cast<int>(hostSampleRate_ * 0.08);
        return;
    }
    if (demoStage_ == 2) {
        board_.setSwitch(virusa::hw::kSwStore, true);
        demoStage_ = 3;
        demoSamplesLeft_ = static_cast<int>(hostSampleRate_ * 0.08);
        return;
    }
    board_.setSwitch(virusa::hw::kSwStore, false);
    demoStage_ = 0;
}

void OpenVirusAProcessor::syncApvtsToBoardLocked(int numSamples) {
    if (!board_.isBooted())
        return;
    // OS 2.80 loses values when host changes come faster than a 31,250 baud MIDI line, also with turbo MIDI.
    // After each batch, wait the line time of its bytes (3,125 bytes/s).
    paramPaceSamples_ = std::max(0, paramPaceSamples_ - numSamples);
    if (paramPaceSamples_ > 0)
        return;
    const size_t queuedBefore = board_.mcu.pendingRxCount();
    const uint64_t gen0 = apvtsSyncGen_.load(std::memory_order_acquire);
    if ((gen0 & 1ULL) != 0ULL)
        return; // Message thread is mid-sync; retry on next block.

    const uint64_t observedGen = lastObservedSyncGen_.load(std::memory_order_relaxed);
    const bool syncChanged = (gen0 != observedGen);
    const uint64_t dirtyNow = paramDirtySeq_.load(std::memory_order_relaxed);
    const uint32_t ccRevNow = midiCc_.revision();
    if (!syncChanged && dirtyNow == lastScannedParamDirtySeq_ && ccRevNow == lastScannedCcRev_)
        return;
    std::array<int, kNumKnobParams> knobVals{};
    std::array<int, kNumDeepParams> deepVals{};
    std::array<int, kNumCtrlParams> ctrlVals{};
    std::array<uint64_t, kNumKnobParams> knobSync{};
    std::array<uint64_t, kNumDeepParams> deepSync{};
    std::array<uint64_t, kNumCtrlParams> ctrlSync{};

    for (size_t i = 0; i < kNumKnobParams; ++i) {
        if (kPanelKnobs[i].hwPot < 0 || (knobCcEntries_[i] == nullptr && knobRawPtrs_[i] == nullptr))
            continue;
        knobVals[i] = std::clamp(juce::roundToInt(MidiCcMapping::valueFor(knobCcEntries_[i], knobRawPtrs_[i])), 0, 127);
        if (syncChanged)
            knobSync[i] = pendingKnobSync_[i].load(std::memory_order_relaxed);
    }
    for (size_t i = 0; i < kNumDeepParams; ++i) {
        if (deepCcEntries_[i] == nullptr && deepRawPtrs_[i] == nullptr)
            continue;
        const auto& d = kDeepParams[i];
        deepVals[i] = std::clamp(juce::roundToInt(MidiCcMapping::valueFor(deepCcEntries_[i], deepRawPtrs_[i])),
                                 static_cast<int>(d.minVal), static_cast<int>(d.maxVal));
        if (syncChanged)
            deepSync[i] = pendingDeepSync_[i].load(std::memory_order_relaxed);
    }
    for (size_t i = 0; i < kNumCtrlParams; ++i) {
        if (ctrlCcEntries_[i] == nullptr && ctrlRawPtrs_[i] == nullptr)
            continue;
        const auto& c = kControlParams[i];
        ctrlVals[i] = std::clamp(juce::roundToInt(MidiCcMapping::valueFor(ctrlCcEntries_[i], ctrlRawPtrs_[i])),
                                 static_cast<int>(c.minVal), static_cast<int>(c.maxVal));
        if (syncChanged)
            ctrlSync[i] = pendingCtrlSync_[i].load(std::memory_order_relaxed);
    }

    // Seqlock validation: discard staged snapshot if a message-thread sync started concurrently.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    if (apvtsSyncGen_.load(std::memory_order_acquire) != gen0)
        return;

    auto resolveLastSent = [syncChanged, observedGen](std::atomic<int>& lastAtom, uint64_t packed) noexcept -> int {
        int last = lastAtom.load(std::memory_order_relaxed);
        if (syncChanged && unpackSyncGen(packed) > observedGen) {
            const int16_t ov = unpackSyncVal(packed);
            last = (ov == kForceResendSyncVal) ? -1 : static_cast<int>(ov);
            lastAtom.store(last, std::memory_order_relaxed);
        }
        return last;
    };

    for (size_t i = 0; i < kNumKnobParams; ++i) {
        const auto& k = kPanelKnobs[i];
        if (k.hwPot < 0 || (knobCcEntries_[i] == nullptr && knobRawPtrs_[i] == nullptr))
            continue;
        const int v = knobVals[i];
        if (v == resolveLastSent(lastKnobSent_[i], knobSync[i]))
            continue;
        lastKnobSent_[i].store(v, std::memory_order_relaxed);
        if (k.page == SysExPage::PageA || k.page == SysExPage::PageB) {
            const auto syx = makeParamSysex(k.page, 0x40, k.paramIdx, static_cast<uint8_t>(v));
            pushMirrorMidiLocked(syx.data(), syx.size(), 40);
            continue;
        }
        const uint8_t potVal = static_cast<uint8_t>(std::min(255, v * 2 + (v > 63 ? 1 : 0)));
        board_.setPotRaw(k.hwPot, potVal);
        if (board2_.isBooted()) {
            board2_.setPotRaw(k.hwPot, potVal);
            bumpBoard2SyncLocked(60);
        }
    }

    for (size_t i = 0; i < kNumDeepParams; ++i) {
        if (deepCcEntries_[i] == nullptr && deepRawPtrs_[i] == nullptr)
            continue;
        const int v = deepVals[i];
        if (v == resolveLastSent(lastDeepSent_[i], deepSync[i]))
            continue;
        lastDeepSent_[i].store(v, std::memory_order_relaxed);
        const auto& d = kDeepParams[i];
        const int boardV = (std::strstr(d.id, "assign_dest") != nullptr) ? std::min(v, kLastAssignDest) : v;
        const auto syx = makeParamSysex(d.page, 0x40, d.paramIdx, static_cast<uint8_t>(boardV));
        pushMirrorMidiLocked(syx.data(), syx.size(), 40);
    }

    for (size_t i = 0; i < kNumCtrlParams; ++i) {
        if (ctrlCcEntries_[i] == nullptr && ctrlRawPtrs_[i] == nullptr)
            continue;
        const int v = ctrlVals[i];
        if (v == resolveLastSent(lastCtrlSent_[i], ctrlSync[i]))
            continue;
        lastCtrlSent_[i].store(v, std::memory_order_relaxed);
        const auto& c = kControlParams[i];
        const uint8_t part = (c.page == SysExPage::PageC) ? 0x00 : 0x40;
        const auto syx = makeParamSysex(c.page, part, c.paramIdx, static_cast<uint8_t>(v));
        pushMirrorMidiLocked(syx.data(), syx.size(), 40);
    }

    paramPaceSamples_ = static_cast<int>(static_cast<double>(board_.mcu.pendingRxCount() - queuedBefore) * hostSampleRate_ / 3125.0);
    lastScannedParamDirtySeq_ = dirtyNow;
    lastScannedCcRev_ = ccRevNow;
    if (syncChanged)
        lastObservedSyncGen_.store(gen0, std::memory_order_release);
}

void OpenVirusAProcessor::recomputeHeldNotesLocked() noexcept {
    uint64_t lo = 0;
    uint64_t hi = 0;
    for (uint8_t ch = 0; ch < 16; ++ch) {
        lo |= activeNotesChLo_[ch];
        hi |= activeNotesChHi_[ch];
    }
    heldLo_ = lo;
    heldHi_ = hi;
    heldNotesLo.store(lo, std::memory_order_relaxed);
    heldNotesHi.store(hi, std::memory_order_relaxed);
}

void OpenVirusAProcessor::trackMidiEventLocked(const uint8_t* bytes, int len) {
    if (bytes == nullptr || len < 2)
        return;
    const uint8_t status = bytes[0] & 0xF0u;
    const uint8_t ch = bytes[0] & 0x0Fu;
    if (status == 0x90 && len >= 3 && (bytes[2] & 0x7Fu) > 0) {
        const uint8_t note = bytes[1] & 0x7Fu;
        setParamBit(activeNotesChLo_[ch], activeNotesChHi_[ch], note);
        setParamBit(heldLo_, heldHi_, note);
        heldNotesLo.store(heldLo_, std::memory_order_relaxed);
        heldNotesHi.store(heldHi_, std::memory_order_relaxed);
        return;
    }
    if (status == 0x80 || (status == 0x90 && len >= 3 && (bytes[2] & 0x7Fu) == 0)) {
        const uint8_t note = bytes[1] & 0x7Fu;
        if (note < 64) activeNotesChLo_[ch] &= ~(1ULL << note);
        if (note >= 64) activeNotesChHi_[ch] &= ~(1ULL << (note - 64));
        recomputeHeldNotesLocked();
        return;
    }
    if (status == 0xE0 && len >= 3) {
        const int v = (static_cast<int>(bytes[1] & 0x7Fu)) | (static_cast<int>(bytes[2] & 0x7Fu) << 7);
        pitchBend_ = static_cast<float>(v - 8192) / 8192.0f;
        pitchBendNow.store(pitchBend_, std::memory_order_relaxed);
        return;
    }
    if (status == 0xC0) {
        currentProgram.store(bytes[1] & 0x7Fu, std::memory_order_relaxed);
        pendingBankRebuild_.store(true, std::memory_order_relaxed);
        return;
    }
    if (status == 0xB0 && len >= 3 && (bytes[1] & 0x7Fu) == 0x20) {
        currentBank.store(std::clamp(static_cast<int>(bytes[2] & 0x7Fu), 0, 3), std::memory_order_relaxed);
    }
}

void OpenVirusAProcessor::applyMidiResetAllControllersLocked() {
    pitchBend_ = 0.0f;
    modWheel_ = 0.0f;
    pitchBendNow.store(0.0f, std::memory_order_relaxed);
    modWheelNow.store(0.0f, std::memory_order_relaxed);
    midiCc_.clearPerformance();
}

void OpenVirusAProcessor::releaseTrackedNotesLocked(int channel0to15) {
    const uint8_t firstCh = (channel0to15 >= 0 && channel0to15 < 16) ? static_cast<uint8_t>(channel0to15) : 0u;
    const uint8_t lastCh = (channel0to15 >= 0 && channel0to15 < 16) ? static_cast<uint8_t>(channel0to15) : 15u;
    bool releasedOnBoard2 = false;
    for (uint8_t ch = firstCh; ch <= lastCh; ++ch) {
        for (int n = 0; n < 128; ++n) {
            const int8_t owner = noteOwner_[ch][static_cast<size_t>(n)];
            if (owner < 0)
                continue;
            noteOwner_[ch][static_cast<size_t>(n)] = -1;
            const uint8_t off[3] = { static_cast<uint8_t>(0x80u | ch), static_cast<uint8_t>(n), 0 };
            if (owner == 1 && board2_.isBooted()) {
                board2_.pushMidiMessage(off, 3);
                releasedOnBoard2 = true;
                continue;
            }
            board_.pushMidiMessage(off, 3);
        }
        activeNotesChLo_[ch] = 0;
        activeNotesChHi_[ch] = 0;
        for (size_t b = 0; b < static_cast<size_t>(kNumBoards); ++b) {
            boardHeldLo_[b][ch] = 0;
            boardHeldHi_[b][ch] = 0;
            boardSustainedLo_[b][ch] = 0;
            boardSustainedHi_[b][ch] = 0;
        }
        sustainDown_[ch] = false;
    }
    if (releasedOnBoard2)
        board2TailSamples_ = std::max(board2TailSamples_, boardTailHoldSamplesLocked());
    recomputeHeldNotesLocked();
    updateBoardLatchedTelemetryLocked();
}

void OpenVirusAProcessor::applyChannelPanicLocked(uint8_t channel0to15, int cc) {
    const uint8_t ch = channel0to15 & 0x0Fu;
    releaseTrackedNotesLocked(static_cast<int>(ch));
    const uint8_t cc64[3] = { static_cast<uint8_t>(0xB0u | ch), 64, 0 };
    const uint8_t ccMsg[3] = { static_cast<uint8_t>(0xB0u | ch), static_cast<uint8_t>(cc & 0x7F), 0 };
    pushMirrorMidiLocked(cc64, 3, 60);
    pushMirrorMidiLocked(ccMsg, 3, 60);
    if (cc == 120)
        analogUnison_.reset();
}

void OpenVirusAProcessor::applyPanicLocked() {
    analogUnison_.reset();
    releaseTrackedNotesLocked(-1);
    applyMidiResetAllControllersLocked();
    // Use reset() rather than allNotesOff(0) so post-panic notes are never killed on the next block.
    keyboardState.reset();
    for (uint8_t ch = 0; ch < 16; ++ch) {
        const uint8_t cc64[3]  = { static_cast<uint8_t>(0xB0 | ch), 64, 0 };
        const uint8_t cc120[3] = { static_cast<uint8_t>(0xB0 | ch), 120, 0 };
        const uint8_t cc123[3] = { static_cast<uint8_t>(0xB0 | ch), 123, 0 };
        const uint8_t pb[3] = { static_cast<uint8_t>(0xE0 | ch), 0x00, 0x40 };
        pushMirrorMidiLocked(cc64, 3, 80);
        pushMirrorMidiLocked(cc120, 3, 80);
        pushMirrorMidiLocked(cc123, 3, 80);
        pushMirrorMidiLocked(pb, 3, 80);
    }
    setToastLocked("MIDI Panic: all notes off");
}

void OpenVirusAProcessor::emitMidiClockLocked(int numSamples, double bpm, bool playing) {
    const bool b2Awake = isBoard2AwakeLocked();
    if (!playing) {
        if (hostWasPlaying_) {
            board_.pushMidiByte(0xFC);
            hostWasPlaying_ = false;
        }
        if (board2ClockPlaying_) {
            if (b2Awake)
                board2_.pushMidiByte(0xFC);
            board2ClockPlaying_ = false;
        }
        return;
    }
    if (!hostWasPlaying_) {
        board_.pushMidiByte(0xFA);
        midiClockPhase_ = 0.0;
        hostWasPlaying_ = true;
    }
    if (b2Awake && !board2ClockPlaying_) {
        board2_.pushMidiByte(0xFA);
        board2ClockPlaying_ = true;
    }
    if (!b2Awake)
        board2ClockPlaying_ = false;
    const double ticksPerSample = (bpm * 24.0) / (60.0 * hostSampleRate_);
    midiClockPhase_ += ticksPerSample * static_cast<double>(numSamples);
    while (midiClockPhase_ >= 1.0) {
        board_.pushMidiByte(0xF8);
        if (b2Awake)
            board2_.pushMidiByte(0xF8);
        midiClockPhase_ -= 1.0;
    }
}

void OpenVirusAProcessor::publishSnapshotLocked() {
    const auto tel = board_.captureTelemetry();
    auto& dst = snapBuf_.writeSlot();
    std::memcpy(dst.lcdLine0, tel.lcdLine0, 17);
    std::memcpy(dst.lcdLine1, tel.lcdLine1, 17);
    std::memcpy(dst.lcdRaw0, board_.lcd.ddram.data(), 16);
    std::memcpy(dst.lcdRaw1, board_.lcd.ddram.data() + 0x40, 16);
    std::memcpy(dst.lcdCgram, board_.lcd.cgram.data(), 64);
    dst.lcdDisplayOn = board_.lcd.displayOn;
    dst.ledBits = tel.ledBits;
    dst.lfo1LedPwm = tel.lfo1LedPwm;
    dst.lfo2LedPwm = tel.lfo2LedPwm;
    dst.dspPc = tel.dspPc;
    dst.mcuPc = tel.mcuPc;
    dst.dspInsns = tel.dspInsns;
    dst.mcuCycles = tel.mcuCycles;
    dst.unknownOps = tel.unknownOps;
    dst.essiFrames = tel.essiFrames;
    dst.romCrc32 = board_.rom.crc32;
    dst.romValid = tel.romValid;
    dst.romOfficial = board_.rom.officialV280g;
    dst.booted = tel.booted;

    if (board_.sysRam.size() >= 0x2500) {
        std::memcpy(dst.editBuffer, board_.sysRam.data(), 256);
        std::memcpy(dst.globalBuffer, board_.sysRam.data() + 0x2400, 128);
        dst.multiPart0OutSel = board_.sysRam[kSysRamPart0OutSelOffset] & 0x7Fu;
    }

    int lcdBank = -1;
    int lcdProg = -1;
    const bool hasLcdPatch = tel.booted && parseVirusALcdPatchHeader(tel.lcdLine0, lcdBank, lcdProg);
    if (hasLcdPatch && !pendingModeSwitch_ && !pendingProgramAfterMode_ && multiPcState_ == MultiPcState::Idle) {
        if (lastLcdBank_ >= 0 && (lcdBank != lastLcdBank_ || lcdProg != lastLcdProg_)) {
            currentBank.store(lcdBank, std::memory_order_relaxed);
            currentProgram.store(lcdProg, std::memory_order_relaxed);
            inMultiMode_ = (lcdBank == 4);
        }
        lastLcdBank_ = lcdBank;
        lastLcdProg_ = lcdProg;
    }

    const int curProg = std::clamp(currentProgram.load(std::memory_order_relaxed), 0, 127);
    if (hasLcdPatch && lcdBank == 4) {
        std::memcpy(dst.multiName, tel.lcdLine0 + 6, 10);
        dst.multiName[10] = '\0';
    } else if (board_.nvram.size() >= 0x10000) {
        std::memcpy(dst.multiName, board_.nvram.data() + 0x08000u + size_t(curProg) * 256u + 4u, 10);
        dst.multiName[10] = '\0';
    } else {
        std::memset(dst.multiName, ' ', 10);
        dst.multiName[10] = '\0';
    }

    if (board_.sysRam.size() >= 0x1200u && (board_.sysRam[0x0200u] & 0x80u) == 0u) {
        dst.hasMultiParts = true;
        for (size_t p = 0; p < 16u; ++p) {
            dst.multiPartVol[p] = board_.sysRam[0x0200u + p * 0x100u + 7u] & 0x7Fu;
            dst.multiPartPan[p] = board_.sysRam[0x0200u + p * 0x100u + 10u] & 0x7Fu;
        }
    } else if (board_.nvram.size() >= 0x20000u) {
        dst.hasMultiParts = true;
        if (curProg != cachedMultiPreviewProg_) {
            cachedMultiPreviewProg_ = curProg;
            const uint8_t* multi = board_.nvram.data() + 0x08000u + size_t(curProg) * 256u;
            for (size_t p = 0; p < 16u; ++p) {
                cachedMultiVol_[p] = multi[144u + p] & 0x7Fu;
                const uint8_t pBank = multi[32u + p] & 0x03u;
                const uint8_t pProg = multi[48u + p] & 0x7Fu;
                uint8_t pan = 64u;
                const size_t sOff = static_cast<size_t>(pProg) * 256u + 10u;
                if (pBank < 2u)
                    pan = board_.nvram[0x10000u + static_cast<size_t>(pBank) * 0x8000u + sOff] & 0x7Fu;
                if (pBank >= 2u && board_.rom.valid && board_.rom.flash.size() >= 0x40000u) {
                    const size_t romBase = (pBank == 2u) ? 0x30000u : 0x38000u;
                    pan = board_.rom.flash[romBase + sOff] & 0x7Fu;
                }
                cachedMultiPan_[p] = pan;
            }
        }
        std::memcpy(dst.multiPartVol, cachedMultiVol_.data(), 16u);
        std::memcpy(dst.multiPartPan, cachedMultiPan_.data(), 16u);
    } else {
        dst.hasMultiParts = false;
    }
    dst.heldNotesLo = heldLo_;
    dst.heldNotesHi = heldHi_;
    dst.pitchBend = pitchBend_;
    dst.modWheel = modWheel_;
    dst.masterLevel = currentMasterNorm();
    dst.peakOut1L = peak1L_;
    dst.peakOut1R = peak1R_;
    dst.peakOut2L = peak2L_;
    dst.peakOut2R = peak2R_;
    dst.peakOut3L = peak3L_;
    dst.peakOut3R = peak3R_;
    dst.limiterGrDb = safetyLimiter_.gainReductionDb();
    dst.clipped = safetyLimiter_.clipped();
    dst.cpuLoadPct = lastCpuPct_;
    dst.currentBank = currentBank.load(std::memory_order_relaxed);
    dst.currentProgram = currentProgram.load(std::memory_order_relaxed);
    std::memcpy(dst.romLabel, romLabelBuf_, sizeof(dst.romLabel));
    std::memcpy(dst.statusToast, statusToastBuf_, sizeof(dst.statusToast));
    std::memcpy(dst.scopeWave, scopeRing_.data(), sizeof(dst.scopeWave));

    for (int i = 0; i < 32; ++i)
        potRawAtomic_[static_cast<size_t>(i)].store(board_.getPotRaw(i), std::memory_order_relaxed);
    ledBitsNow.store(tel.ledBits, std::memory_order_relaxed);
    lfo1LedPwmNow.store(tel.lfo1LedPwm, std::memory_order_relaxed);
    lfo2LedPwmNow.store(tel.lfo2LedPwm, std::memory_order_relaxed);
    snapBuf_.publish();
    // Publish applied seq markers only after the snapshot containing them is visible to readers.
    if (appliedEditSeq_.load(std::memory_order_relaxed) != lastAppliedEditSeq_)
        appliedEditSeq_.store(lastAppliedEditSeq_, std::memory_order_release);
    if (appliedUiToastSeq_.load(std::memory_order_relaxed) != lastAppliedUiToastSeq_)
        appliedUiToastSeq_.store(lastAppliedUiToastSeq_, std::memory_order_release);
}

void OpenVirusAProcessor::setToastLocked(const char* msg) noexcept {
    copyCString(statusToastBuf_, msg);
    toastFramesLeft_ = (statusToastBuf_[0] != '\0') ? msToSamplesLocked(2500) : 0;
}

void OpenVirusAProcessor::setToastMessage(const juce::String& msg) {
    std::lock_guard<std::mutex> lk(uiToastMutex_);
    copyCString(uiToastShadow_, msg.toRawUTF8());
    const uint32_t nextSeq = uiToastSeq_.load(std::memory_order_relaxed) + 1u;
    auto& slot = pendingToastBuf_.writeSlot();
    std::memcpy(slot.text, uiToastShadow_, sizeof(slot.text));
    slot.seq = nextSeq;
    pendingToastBuf_.publish();
    uiToastSeq_.store(nextSeq, std::memory_order_release);
}

void OpenVirusAProcessor::enqueueCmd(const PendingCmd& cmd) noexcept {
    (void)cmdFifo_.push(cmd);
}

void OpenVirusAProcessor::uiNoteOn(int midiNote, int velocity) {
    PendingCmd c;
    c.type = PendingCmd::NoteOn;
    c.a = std::clamp(midiNote, 0, 127);
    c.b = std::clamp(velocity, 1, 127);
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiNoteOff(int midiNote) {
    PendingCmd c;
    c.type = PendingCmd::NoteOff;
    c.a = std::clamp(midiNote, 0, 127);
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiPitchWheel14(int value0to16383) {
    const int v = std::clamp(value0to16383, 0, 16383);
    pitchBendNow.store(static_cast<float>(v - 8192) / 8192.0f, std::memory_order_relaxed);
    PendingCmd c;
    c.type = PendingCmd::PitchWheel14;
    c.a = v;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiPitchWheelNorm(float normMinus1To1) {
    const float n = std::clamp(normMinus1To1, -1.0f, 1.0f);
    const int v = std::clamp(static_cast<int>(std::lround(n * 8192.0f)) + 8192, 0, 16383);
    uiPitchWheel14(v);
}

void OpenVirusAProcessor::uiModWheelCc1(int value0to127) {
    const int v = std::clamp(value0to127, 0, 127);
    modWheelNow.store(static_cast<float>(v) / 127.0f, std::memory_order_relaxed);
    PendingCmd c;
    c.type = PendingCmd::ModWheel7;
    c.a = v;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiModWheelNorm(float norm0To1) {
    uiModWheelCc1(static_cast<int>(std::lround(std::clamp(norm0To1, 0.0f, 1.0f) * 127.0f)));
}

void OpenVirusAProcessor::uiAftertouch(float norm0To1) {
    PendingCmd c;
    c.type = PendingCmd::Aftertouch7;
    c.a = static_cast<int>(std::lround(std::clamp(norm0To1, 0.0f, 1.0f) * 127.0f));
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiSetPot(int hwPotIdx, uint8_t value0to255) {
    PendingCmd c;
    c.type = PendingCmd::PotSet;
    c.a = hwPotIdx;
    c.b = value0to255;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiSetSwitch(int hwSwitchIdx, bool pressed) {
    PendingCmd c;
    c.type = PendingCmd::SwitchSet;
    c.a = hwSwitchIdx;
    c.b = pressed ? 1 : 0;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiSendSysExParam(SysExPage page, uint8_t part, uint8_t paramIdx, uint8_t value) {
    if (!isValidParamPage(page) || paramIdx >= 128)
        return;
    PendingCmd c;
    c.type = PendingCmd::SysExParam;
    c.a = static_cast<int>(page);
    c.b = part;
    c.c = paramIdx;
    c.data[0] = value & 0x7Fu;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiSelectBankProgram(int bank0to4, int prog0to127) {
    PendingCmd c;
    c.type = PendingCmd::SelectBankProg;
    c.a = std::clamp(bank0to4, 0, 4);
    c.b = std::clamp(prog0to127, 0, 127);
    enqueueCmd(c);
    patchDirty_.store(false, std::memory_order_relaxed);
}

void OpenVirusAProcessor::uiTriggerDemoSong() {
    PendingCmd c;
    c.type = PendingCmd::DemoTrigger;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiPanic() {
    pitchBendNow.store(0.0f, std::memory_order_relaxed);
    modWheelNow.store(0.0f, std::memory_order_relaxed);
    heldNotesLo.store(0, std::memory_order_relaxed);
    heldNotesHi.store(0, std::memory_order_relaxed);
    PendingCmd c;
    c.type = PendingCmd::Panic;
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiSendMidi(const juce::MidiMessage& msg) {
    const int n = msg.getRawDataSize();
    if (n <= 0 || n > 3)
        return;
    PendingCmd c;
    c.type = PendingCmd::MidiShort;
    c.len = static_cast<uint8_t>(n);
    std::memcpy(c.data, msg.getRawData(), static_cast<size_t>(n));
    enqueueCmd(c);
}

void OpenVirusAProcessor::uiBeginParamGesture(const juce::String& id) {
    if (auto* p = apvts_.getParameter(id))
        p->beginChangeGesture();
}

void OpenVirusAProcessor::uiEndParamGesture(const juce::String& id) {
    if (auto* p = apvts_.getParameter(id))
        p->endChangeGesture();
    pushUndoSnapshot(id);
}

void OpenVirusAProcessor::uiSetParamNormalized(const juce::String& id, float norm0to1) {
    if (auto* p = apvts_.getParameter(id)) {
        p->setValueNotifyingHost(std::clamp(norm0to1, 0.0f, 1.0f));
        patchDirty_.store(true, std::memory_order_relaxed);
    }
}

bool OpenVirusAProcessor::isSwitchDown(int hwSwitchIdx) const noexcept {
    if (hwSwitchIdx < 0 || hwSwitchIdx >= 32)
        return false;
    return switchDownAtomic_[static_cast<size_t>(hwSwitchIdx)].load(std::memory_order_relaxed);
}

void OpenVirusAProcessor::timerCallback() {
    ++timerTickCount_;
    if (pendingBankRebuild_.exchange(false, std::memory_order_relaxed))
        syncBoardToApvtsMessageThread(true);
    if ((timerTickCount_ % 5) == 0) {
        const uint32_t rev = midiCc_.revision();
        if (rev != lastLockedMaskRev_) {
            lastLockedMaskRev_ = rev;
            refreshLockedParamMask();
        }
        const int lat = totalLatencySamples(safetyLimiter_.mode());
        if (lat != getLatencySamples())
            setLatencySamples(lat);
    }
    if ((timerTickCount_ % 2) == 0)
        syncBoardToApvtsMessageThread(false);
}

void OpenVirusAProcessor::refreshLockedParamMask() {
    uint64_t aLo = 0, aHi = 0, bLo = 0, bHi = 0;
    for (const auto& k : kPanelKnobs) {
        if (!midiCc_.isLocked(k.id) || isZeroDefaultParam(k))
            continue;
        if (k.page == SysExPage::PageA) setParamBit(aLo, aHi, k.paramIdx);
        if (k.page == SysExPage::PageB) setParamBit(bLo, bHi, k.paramIdx);
    }
    for (const auto& d : kDeepParams) {
        if (!midiCc_.isLocked(d.id))
            continue;
        if (d.page == SysExPage::PageA) setParamBit(aLo, aHi, d.paramIdx);
        if (d.page == SysExPage::PageB) setParamBit(bLo, bHi, d.paramIdx);
    }
    for (const auto& c : kControlParams) {
        if (!midiCc_.isLocked(c.id))
            continue;
        if (c.page == SysExPage::PageA) setParamBit(aLo, aHi, c.paramIdx);
        if (c.page == SysExPage::PageB) setParamBit(bLo, bHi, c.paramIdx);
    }
    lockedPageAMaskLo_.store(aLo, std::memory_order_relaxed);
    lockedPageAMaskHi_.store(aHi, std::memory_order_relaxed);
    lockedPageBMaskLo_.store(bLo, std::memory_order_relaxed);
    lockedPageBMaskHi_.store(bHi, std::memory_order_relaxed);
}

void OpenVirusAProcessor::applyBoardBuffersToApvtsLocked(const std::array<uint8_t, 256>& edit,
                                                         const std::array<uint8_t, 128>& glob,
                                                         uint8_t part0OutSel,
                                                         bool includeGlobal, bool forcePull,
                                                         bool respectLocks) {
    const bool hadPrev = hasLastBoardEdit_;
    const auto prevEdit = lastBoardEdit_;
    const auto prevGlob = lastBoardGlobal_;
    const uint8_t prevPart0OutSel = lastBoardPart0OutSel_;
    lastBoardEdit_ = edit;
    if (includeGlobal) {
        lastBoardGlobal_ = glob;
        lastBoardPart0OutSel_ = part0OutSel;
    }
    hasLastBoardEdit_ = true;

    const ScopedApvtsSync syncBracket(apvtsSyncGen_);
    const uint64_t oddGen = syncBracket.generation();
    auto guard = lastSession_.suppressMarkingDirty();

    auto pullByte = [&](const char* id, SysExPage page, uint8_t idx,
                        std::atomic<int>& lastSentAtom, std::atomic<uint64_t>& pendingSyncAtom) {
        if (idx >= 128 || (!includeGlobal && page == SysExPage::PageC))
            return;
        uint8_t val = 0;
        uint8_t prevVal = 0;
        if (page == SysExPage::PageA) { val = edit[idx] & 0x7Fu; prevVal = prevEdit[idx] & 0x7Fu; }
        if (page == SysExPage::PageB) { val = edit[128u + idx] & 0x7Fu; prevVal = prevEdit[128u + idx] & 0x7Fu; }
        if (page == SysExPage::PageC) {
            const bool isPartOut = (idx == kPageCPartOutputSelIdx);
            val = (isPartOut ? part0OutSel : glob[idx]) & 0x7Fu;
            prevVal = (isPartOut ? prevPart0OutSel : prevGlob[idx]) & 0x7Fu;
        }
        if (!forcePull && hadPrev && val == prevVal)
            return;

        const uint64_t observedGen = lastObservedSyncGen_.load(std::memory_order_acquire);
        int lastSent = lastSentAtom.load(std::memory_order_relaxed);
        const uint64_t prevPacked = pendingSyncAtom.load(std::memory_order_relaxed);
        if (unpackSyncGen(prevPacked) > observedGen) {
            const int16_t ov = unpackSyncVal(prevPacked);
            lastSent = (ov == kForceResendSyncVal) ? -1 : static_cast<int>(ov);
        }

        if (respectLocks && midiCc_.isLocked(id)) {
            if (lastSent >= 0 && lastSent != static_cast<int>(val)) {
                const uint8_t part = (page == SysExPage::PageC) ? 0x00 : 0x40;
                uiSendSysExParam(page, part, idx, static_cast<uint8_t>(lastSent));
                return;
            }
            if (lastSent >= 0)
                return;
        }

        auto* p = apvts_.getParameter(id);
        int stored = static_cast<int>(val);
        float norm = 0.0f;
        int curApvts = stored;
        if (p != nullptr) {
            norm = std::clamp(p->convertTo0to1(static_cast<float>(val)), 0.0f, 1.0f);
            stored = juce::roundToInt(p->convertFrom0to1(norm));
            curApvts = juce::roundToInt(p->convertFrom0to1(p->getValue()));
        }
        if (stored == lastSent && (!forcePull || stored == curApvts))
            return;
        if (stored != lastSent)
            midiCc_.clearOverride(id);
        if (p != nullptr && stored != curApvts)
            p->setValueNotifyingHost(norm);
        pendingSyncAtom.store(packSync(oddGen, static_cast<int16_t>(stored)), std::memory_order_release);
    };

    for (size_t i = 0; i < kNumKnobParams; ++i) {
        const auto& k = kPanelKnobs[i];
        if (!isZeroDefaultParam(k))
            pullByte(k.id, k.page, k.paramIdx, lastKnobSent_[i], pendingKnobSync_[i]);
    }
    for (size_t i = 0; i < kNumDeepParams; ++i) {
        const auto& d = kDeepParams[i];
        pullByte(d.id, d.page, d.paramIdx, lastDeepSent_[i], pendingDeepSync_[i]);
    }
    for (size_t i = 0; i < kNumCtrlParams; ++i) {
        const auto& c = kControlParams[i];
        pullByte(c.id, c.page, c.paramIdx, lastCtrlSent_[i], pendingCtrlSync_[i]);
    }
}

void OpenVirusAProcessor::syncBoardToApvtsMessageThread(bool forcePull) {
    std::lock_guard<std::mutex> syncLk(apvtsSyncMutex_);
    const bool editPending = appliedEditSeq_.load(std::memory_order_acquire)
                          != pendingEditSeq_.load(std::memory_order_acquire);
    if (!forcePull && editPending)
        return; // Wait for queued 267-byte Single dump to finish draining into board RAM.

    const auto snap = getUiSnapshot();
    if (!snap.booted)
        return;

    std::array<uint8_t, 256> edit{};
    std::array<uint8_t, 128> glob{};
    std::memcpy(edit.data(), snap.editBuffer, 256);
    std::memcpy(glob.data(), snap.globalBuffer, 128);

    const uint8_t part0OutSel = snap.multiPart0OutSel & 0x7Fu;
    const bool boardChanged = forcePull || !hasLastBoardEdit_ || edit != lastBoardEdit_ ||
                              glob != lastBoardGlobal_ || part0OutSel != lastBoardPart0OutSel_;
    if (!boardChanged)
        return;
    applyBoardBuffersToApvtsLocked(edit, glob, part0OutSel, true, forcePull, true);
}

juce::File OpenVirusAProcessor::getRomConfigFile() const {
    return juce::File::getSpecialLocation(juce::File::userApplicationDataDirectory)
        .getChildFile("OpenAM-VirusA")
        .getChildFile("rom-path.txt");
}

void OpenVirusAProcessor::saveRomPathConfig(const juce::String& path) const {
    (void)writeBytesAtomicSafe(getRomConfigFile(), path.toRawUTF8(), path.getNumBytesAsUTF8());
}

void OpenVirusAProcessor::refreshBankNameCacheLocked() noexcept {
    const juce::SpinLock::ScopedLockType sl(bankNamesLock_);
    if (!board_.rom.valid) {
        bankNamesValid_ = false;
        return;
    }
    const auto copyName = [](std::array<char, 11>& dst, const uint8_t* src) noexcept {
        for (size_t i = 0; i < 10u; ++i) {
            const uint8_t ch = src[i];
            dst[i] = (ch >= 0x20u && ch <= 0x7Eu) ? static_cast<char>(ch) : ' ';
        }
        dst[10] = '\0';
    };
    for (size_t p = 0; p < 128u; ++p) {
        if (board_.nvram.size() >= 0x18000u)
            copyName(cachedBankNames_[0][p], board_.nvram.data() + 0x10000u + p * 256u + 240u);
        if (board_.nvram.size() >= 0x20000u)
            copyName(cachedBankNames_[1][p], board_.nvram.data() + 0x18000u + p * 256u + 240u);
        if (board_.rom.flash.size() >= 0x58000u)
            copyName(cachedBankNames_[2][p], board_.rom.flash.data() + 0x50000u + p * 256u + 240u);
        if (board_.rom.flash.size() >= 0x60000u)
            copyName(cachedBankNames_[3][p], board_.rom.flash.data() + 0x58000u + p * 256u + 240u);
        if (board_.nvram.size() >= 0x10000u)
            copyName(cachedBankNames_[4][p], board_.nvram.data() + 0x08000u + p * 256u + 4u);
    }
    bankNamesValid_ = true;
}

void OpenVirusAProcessor::swapBoardLocked(const virusa::VirusABoard& next, const char* romLabel) {
    board_.copyStateFrom(next);
    board_.setHostSampleRate(hostSampleRate_);
    board2_.copyStateFrom(next);
    board2_.setHostSampleRate(hostSampleRate_);
    boardLatencySamples_.store(board_.latencyHostSamples(), std::memory_order_relaxed);
    board_.setTurboMidi(extSettings_.rt.turboMidi);
    board2_.setTurboMidi(extSettings_.rt.turboMidi);
    lastTurboMidi_ = extSettings_.rt.turboMidi;
    resetVoiceRoutingLocked();
    resetModeAndEditStateLocked();
    refreshBankNameCacheLocked();
    if (romLabel != nullptr)
        copyCString(romLabelBuf_, romLabel);
    publishSnapshotLocked();
}

bool OpenVirusAProcessor::installBootedBoard(const virusa::VirusABoard& booted,
                                             const juce::String& label,
                                             const juce::String& path,
                                             bool persistPath) {
    if (!booted.rom.valid)
        return false;
    boardSwapBusy_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        swapBoardLocked(booted, label.toRawUTF8());
    }
    boardSwapBusy_.store(false, std::memory_order_release);
    loadedRomPath_ = path;
    loadedRomLabel_ = label;
    loadedRomSha256_ = booted.rom.sha256Hex;
    loadedRomVersion_ = booted.rom.versionTag;
    loadedRomCrc32_ = booted.rom.crc32;
    if (persistPath)
        setToastMessage("Loaded " + label);
    if (persistPath && path.isNotEmpty())
        saveRomPathConfig(path);
    syncBoardToApvtsMessageThread(true);
    rebuildPatchManagerBanks();
    return true;
}

bool OpenVirusAProcessor::installRomImage(const virusa::VirusARomImage& image,
                                          const juce::String& label,
                                          const juce::String& path,
                                          bool persistPath) {
    if (!image.valid)
        return false;
    double sr = 48000.0;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        sr = hostSampleRate_;
    }
    // Cold-boot on the heap outside boardMutex_ so audio rendering never blocks (~1,376 ms median).
    auto fresh = std::make_unique<virusa::VirusABoard>();
    if (!fresh->loadRom(image))
        return false;
    seedBundledNvram(*fresh);
    fresh->setHostSampleRate(sr);
    fresh->setTurboMidi(extSettings_.rt.turboMidi);
    (void)fresh->boot(8000);
    return installBootedBoard(*fresh, label, path, persistPath);
}

bool OpenVirusAProcessor::loadBundledRom() {
#if defined(OPENAM_VIRUSA_EMBED_ROM_BIN) && OPENAM_VIRUSA_EMBED_ROM_BIN
    virusa::VirusARomImage binImg;
    if (virusa::VirusARomLoader::loadFromMemory(
            reinterpret_cast<const uint8_t*>(virusaroms::virus_a_embed_bin),
            static_cast<size_t>(virusaroms::virus_a_embed_binSize),
            "Embedded Virus A ROM",
            binImg) && binImg.valid) {
        return installRomImage(binImg, "OS 2.80 (Embedded)", "<embedded:custom>", false);
    }
#endif
#if defined(OPENAM_VIRUSA_BUNDLED_ROM) && OPENAM_VIRUSA_BUNDLED_ROM
    // Cache one seeded cold-boot template here so VirusABoard stays factory-pure and instantiation stays fast.
    static std::once_flag sBundledOnce;
    static virusa::VirusABoard sBundledTemplate;
    std::call_once(sBundledOnce, []() {
        virusa::VirusARomImage img;
        const bool ok = virusa::VirusARomLoader::loadFromMidBuffers(
            reinterpret_cast<const uint8_t*>(virusaroms::First_A_28_mid),
            static_cast<size_t>(virusaroms::First_A_28_midSize),
            reinterpret_cast<const uint8_t*>(virusaroms::second_A_28_mid),
            static_cast<size_t>(virusaroms::second_A_28_midSize),
            "Bundled OS 2.80 (v280g)",
            img);
        if (!ok || !img.valid || !sBundledTemplate.loadRom(img))
            return;
        seedBundledNvram(sBundledTemplate);
        (void)sBundledTemplate.boot(12000);
    });
    if (sBundledTemplate.isBooted() && sBundledTemplate.rom.valid) {
        return installBootedBoard(sBundledTemplate, "OS 2.80 v280g (Bundled)",
                                  "<bundled:roms/First_A_28.mid+second_A_28.mid>", false);
    }
#endif
    return false;
}

bool OpenVirusAProcessor::loadRomFromFile(const juce::File& file, bool persistPath) {
    if (!file.existsAsFile())
        return false;
    virusa::VirusARomImage img;
    if (!virusa::VirusARomLoader::loadFromFile(file.getFullPathName().toStdString(), img) || !img.valid) {
        setToastMessage("Invalid ROM: " + juce::String(img.statusMessage));
        return false;
    }
    return installRomImage(img, file.getFileName(), file.getFullPathName(), persistPath);
}

bool OpenVirusAProcessor::loadInitialRom() {
    if (wrapperType != wrapperType_Undefined) {
        const auto cfg = getRomConfigFile();
        if (cfg.existsAsFile()) {
            const auto saved = cfg.loadFileAsString().trim();
            if (saved.isNotEmpty() && !saved.startsWith("<bundled:")) {
                const juce::File f(saved);
                if (f.existsAsFile() && loadRomFromFile(f, false))
                    return true;
            }
        }
    }
    if (loadBundledRom())
        return true;

    const auto found = virusa::VirusARomLoader::findDefaultRomPath();
    if (!found.empty()) {
        const juce::File f(found);
        if (loadRomFromFile(f, false))
            return true;
    }
    setToastMessage("No Virus A OS 2.80 ROM loaded");
    return false;
}

int OpenVirusAProcessor::getCurrentProgram() {
    return currentProgram.load(std::memory_order_relaxed);
}

void OpenVirusAProcessor::setCurrentProgram(int index) {
    const int clamped = std::clamp(index, 0, 127);
    uiSelectBankProgram(currentBank.load(std::memory_order_relaxed), clamped);
}

const juce::String OpenVirusAProcessor::getProgramName(int index) {
    const int prog = std::clamp(index, 0, 127);
    const int bank = std::clamp(currentBank.load(std::memory_order_relaxed), 0, 4);
    const juce::SpinLock::ScopedLockType sl(bankNamesLock_);
    if (!bankNamesValid_)
        return "Init " + juce::String(prog);
    return extractAsciiName(reinterpret_cast<const uint8_t*>(cachedBankNames_[static_cast<size_t>(bank)][static_cast<size_t>(prog)].data()), 10);
}

void OpenVirusAProcessor::changeProgramName(int index, const juce::String& newName) {
    const int prog = std::clamp(index, 0, 127);
    const int bank = currentBank.load(std::memory_order_relaxed);
    if (bank > 1)
        return;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        const size_t base = (bank == 0 ? 0x10000u : 0x18000u) + size_t(prog) * 256u + 240u;
        if (base + 10 <= board_.nvram.size())
            writeAsciiName(board_.nvram.data() + base, 10, newName);
        if (base + 10 <= board2_.nvram.size())
            writeAsciiName(board2_.nvram.data() + base, 10, newName);
        refreshBankNameCacheLocked();
    }
    rebuildPatchManagerBanks();
}

juce::String OpenVirusAProcessor::currentPatchDisplayName() const {
    const auto snap = getUiSnapshot();
    if (!snap.booted)
        return "[A000] BA Air4Lfe";
    const int bank = std::clamp(currentBank.load(std::memory_order_relaxed), 0, 4);
    const int prog = std::clamp(currentProgram.load(std::memory_order_relaxed), 0, 127);
    static constexpr const char* kBankLetter = "ABCDM";
    char prefix[16];
    std::snprintf(prefix, sizeof(prefix), "[%c%03d] ", kBankLetter[bank], prog);
    const uint8_t* nameSrc = (bank == 4)
        ? reinterpret_cast<const uint8_t*>(snap.multiName)
        : (snap.editBuffer + 240);
    return juce::String(prefix) + extractAsciiName(nameSrc, 10);
}

void OpenVirusAProcessor::getPanelPotRawArray(std::array<uint8_t, 32>& out) const {
    for (size_t i = 0; i < 32; ++i)
        out[i] = potRawAtomic_[i].load(std::memory_order_relaxed);
}

juce::MemoryBlock OpenVirusAProcessor::captureSingleEditBlock() const {
    juce::MemoryBlock mb(256, true);
    if (appliedEditSeq_.load(std::memory_order_acquire) != pendingEditSeq_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lk(editWriteMutex_);
        std::memcpy(mb.getData(), pendingEditShadow_.data(), 256);
        return mb;
    }
    const auto snap = getUiSnapshot();
    std::memcpy(mb.getData(), snap.editBuffer, 256);
    return mb;
}

void OpenVirusAProcessor::applySingleEditBlock(const juce::MemoryBlock& mb, bool preserveLocked) {
    if (mb.getSize() < 256)
        return;
    refreshLockedParamMask();
    std::array<uint8_t, 256> patch{};
    const auto* src = static_cast<const uint8_t*>(mb.getData());
    for (size_t i = 0; i < 256; ++i)
        patch[i] = src[i] & 0x7Fu;

    if (preserveLocked) {
        const auto cur = captureSingleEditBlock();
        if (cur.getSize() >= 256) {
            applyLockedBytes(patch.data(), static_cast<const uint8_t*>(cur.getData()),
                             lockedPageAMaskLo_.load(std::memory_order_relaxed),
                             lockedPageAMaskHi_.load(std::memory_order_relaxed),
                             lockedPageBMaskLo_.load(std::memory_order_relaxed),
                             lockedPageBMaskHi_.load(std::memory_order_relaxed));
        }
    }

    // Queue the 267-byte Single dump lock-free for the audio thread (never block boardMutex_ or truncate).
    {
        std::lock_guard<std::mutex> lk(editWriteMutex_);
        pendingEditShadow_ = patch;
        const uint64_t nextSeq = pendingEditSeq_.load(std::memory_order_relaxed) + 1;
        auto& slot = pendingEditBuf_.writeSlot();
        slot.patch = patch;
        slot.preserveLocked = preserveLocked;
        slot.seq = nextSeq;
        pendingEditBuf_.publish();
        pendingEditSeq_.store(nextSeq, std::memory_order_release);
    }

    std::lock_guard<std::mutex> syncLk(apvtsSyncMutex_);
    applyBoardBuffersToApvtsLocked(patch, lastBoardGlobal_, lastBoardPart0OutSel_, false, true, preserveLocked);
}

void OpenVirusAProcessor::getStateInformation(juce::MemoryBlock& destData) {
    auto root = std::make_unique<juce::XmlElement>(kStateRootTag);
    root->setAttribute("version", kStateVersion);
    root->setAttribute("bank", currentBank.load(std::memory_order_relaxed));
    root->setAttribute("program", currentProgram.load(std::memory_order_relaxed));
    root->setAttribute("editorW", savedEditorW_.load(std::memory_order_relaxed));
    root->setAttribute("editorH", savedEditorH_.load(std::memory_order_relaxed));

    auto apvtsState = apvts_.copyState();
    midiCc_.writeState(apvtsState);
    if (auto apvtsXml = apvtsState.createXml())
        root->addChildElement(apvtsXml.release());
    if (auto extXml = extSettings_.toXml())
        root->addChildElement(extXml.release());
    if (auto abXml = abSlots_.toXml())
        root->addChildElement(abXml.release());

    constexpr size_t kTotalNvramBytes = virusa::VirusABoard::kNvramSize + virusa::VirusABoard::kSysRamSize;
    std::vector<uint8_t> nvramBlob(kTotalNvramBytes);
    bool hasNvram = false;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        if (board_.nvram.size() == virusa::VirusABoard::kNvramSize
            && board_.sysRam.size() == virusa::VirusABoard::kSysRamSize) {
            std::memcpy(nvramBlob.data(), board_.nvram.data(), virusa::VirusABoard::kNvramSize);
            std::memcpy(nvramBlob.data() + virusa::VirusABoard::kNvramSize,
                        board_.sysRam.data(), virusa::VirusABoard::kSysRamSize);
            hasNvram = true;
        }
    }
    if (hasNvram) {
        juce::MemoryBlock mb(nvramBlob.data(), nvramBlob.size());
        root->setAttribute("nvramBase64", mb.toBase64Encoding());
    }
    copyXmlToBinary(*root, destData);
}

void OpenVirusAProcessor::setStateInformation(const void* data, int sizeInBytes) {
    if (lastSession_.shouldIgnoreIncomingState())
        return;
    auto xml = getXmlFromBinary(data, sizeInBytes);
    if (xml == nullptr || !xml->hasTagName(kStateRootTag))
        return;

    const bool prevLock = extSettings_.rt.lockMasterSection;
    const float prevMasterDb = extSettings_.rt.masterVolumeDb;
    const int prevLimMode = extSettings_.rt.limiterMode;
    const float prevLimCeil = extSettings_.rt.limiterCeilingDb;
    const float prevMasterNorm = (knobRawPtrs_[0] != nullptr)
                               ? knobRawPtrs_[0]->load(std::memory_order_relaxed)
                               : kDefaultMasterNorm;

    {
        auto suppress = lastSession_.suppressMarkingDirty();

        if (auto* extXml = xml->getChildByName("OpenAMExtendedSettings"))
            extSettings_.fromXml(extXml);
        if (prevLock) {
            extSettings_.rt.lockMasterSection = true;
            extSettings_.rt.masterVolumeDb = prevMasterDb;
            extSettings_.rt.limiterMode = prevLimMode;
            extSettings_.rt.limiterCeilingDb = prevLimCeil;
        }
        applyMasterVolumeFromSettings();
        rtSettings_.publish(extSettings_.rt);

        if (auto* abXml = xml->getChildByName("OpenAMAbCompare"))
            abSlots_.fromXml(abXml);

        const auto nvB64 = xml->getStringAttribute("nvramBase64");
        if (nvB64.isNotEmpty()) {
            juce::MemoryBlock mb;
            if (mb.fromBase64Encoding(nvB64) && isValidNvramSize(mb.getSize())) {
                virusa::VirusARomImage romCopy;
                double sr = 48000.0;
                bool needsReboot = false;
                {
                    std::lock_guard<std::mutex> lk(boardMutex_);
                    sr = hostSampleRate_;
                    const auto cur = board_.captureNvramState();
                    const bool same = (cur.size() >= mb.getSize() &&
                                       std::memcmp(cur.data(), mb.getData(), mb.getSize()) == 0);
                    if (!same && board_.rom.valid) {
                        romCopy = board_.rom;
                        needsReboot = true;
                    }
                }
                if (needsReboot) {
                    if (auto fresh = bootBoardWithNvram(romCopy, mb.getData(), mb.getSize(),
                                                        sr, extSettings_.rt.turboMidi)) {
                        boardSwapBusy_.store(true, std::memory_order_release);
                        {
                            std::lock_guard<std::mutex> lk(boardMutex_);
                            swapBoardLocked(*fresh);
                        }
                        boardSwapBusy_.store(false, std::memory_order_release);
                    }
                }
            }
        }

        {
            std::lock_guard<std::mutex> syncLk(apvtsSyncMutex_);
            const auto snap = getUiSnapshot();
            if (snap.booted) {
                std::memcpy(lastBoardEdit_.data(), snap.editBuffer, 256);
                std::memcpy(lastBoardGlobal_.data(), snap.globalBuffer, 128);
                lastBoardPart0OutSel_ = snap.multiPart0OutSel & 0x7Fu;
                hasLastBoardEdit_ = true;
            }
            const ScopedApvtsSync syncBracket(apvtsSyncGen_);
            const uint64_t oddGen = syncBracket.generation();

            if (auto* apvtsXml = xml->getChildByName(apvts_.state.getType())) {
                auto tree = juce::ValueTree::fromXml(*apvtsXml);
                if (tree.isValid()) {
                    apvts_.replaceState(tree);
                    // replaceState skips a bool whose snapped value did not change. Snap its raw value too.
                    for (auto* p : getParameters())
                        if (auto* b = dynamic_cast<juce::AudioParameterBool*>(p))
                            p->setValue(b->get() ? 1.0f : 0.0f);
                    midiCc_.restoreState(tree);
                }
            }
            if (prevLock) {
                if (auto* mp = apvts_.getParameter("master_volume"))
                    mp->setValueNotifyingHost(prevMasterNorm);
            }

            // Push restored APVTS values on the next audio block without clobbering them from stale board RAM.
            for (size_t i = 0; i < kNumKnobParams; ++i) {
                const int16_t initV = isZeroDefaultParam(kPanelKnobs[i])
                                    ? static_cast<int16_t>(kPanelKnobs[i].defaultVal)
                                    : kForceResendSyncVal;
                pendingKnobSync_[i].store(packSync(oddGen, initV), std::memory_order_release);
            }
            for (size_t i = 0; i < kNumDeepParams; ++i)
                pendingDeepSync_[i].store(packSync(oddGen, kForceResendSyncVal), std::memory_order_release);
            for (size_t i = 0; i < kNumCtrlParams; ++i)
                pendingCtrlSync_[i].store(packSync(oddGen, kForceResendSyncVal), std::memory_order_release);
        }

        currentBank.store(std::clamp(xml->getIntAttribute("bank", 0), 0, 4), std::memory_order_relaxed);
        currentProgram.store(std::clamp(xml->getIntAttribute("program", 0), 0, 127), std::memory_order_relaxed);
        savedEditorW_.store(xml->getIntAttribute("editorW", 0), std::memory_order_relaxed);
        savedEditorH_.store(xml->getIntAttribute("editorH", 0), std::memory_order_relaxed);

        refreshLockedParamMask();
    }

    const auto restoredMode = suite::SafetyLimiter::effectiveMode(extSettings_.rt.limiterMode, extSettings_.rt.zeroLatencyMode);
    setLatencySamples(totalLatencySamples(restoredMode));

    // Must run OUTSIDE suppressMarkingDirty() scope per LastSessionState contract.
    lastSession_.onExternalStateRestored();
    rebuildPatchManagerBanks();
}

void OpenVirusAProcessor::applyMasterVolumeFromSettings() {
    safetyLimiter_.setMasterVolumeDb(extSettings_.rt.masterVolumeDb);
    safetyLimiter_.setMode(suite::SafetyLimiter::effectiveMode(extSettings_.rt.limiterMode, extSettings_.rt.zeroLatencyMode));
    safetyLimiter_.setCeilingDb(extSettings_.rt.limiterCeilingDb);
}

void OpenVirusAProcessor::applyExtendedSettings(const suite::ExtendedSettings& next) {
    extSettings_ = next;
    applyMasterVolumeFromSettings();
    rtSettings_.publish(extSettings_.rt);
    const auto mode = suite::SafetyLimiter::effectiveMode(extSettings_.rt.limiterMode, extSettings_.rt.zeroLatencyMode);
    setLatencySamples(totalLatencySamples(mode));
}

suite::HardwareRomInfo OpenVirusAProcessor::buildHardwareRomInfo() const {
    suite::HardwareRomInfo info;
    info.isHardwareEmulator = true;
    info.expectedFiles = "First_A_28.mid + second_A_28.mid (bundled) or Virus_A_Series_OS280-EN.zip / .bin";
    const auto snap = getUiSnapshot();
    info.loadedPath = loadedRomPath_;
    info.sha256 = loadedRomSha256_;
    char crcBuf[16];
    std::snprintf(crcBuf, sizeof(crcBuf), "0x%08x", loadedRomCrc32_);
    info.crc32Hex = crcBuf;
    info.firmwareRevision = loadedRomVersion_;
    info.dspTelemetry = juce::String::formatted("DSP56303 PC=0x%06x  MCU PC=0x%04x  UnkOps=%u  CPU=%.1f%%",
                                                snap.dspPc, snap.mcuPc, snap.unknownOps, snap.cpuLoadPct);
    return info;
}

bool OpenVirusAProcessor::importSysexFromFile(const juce::File& file) {
    juce::MemoryBlock mb;
    if (!readSysexBytesFromFile(file, mb) || mb.getSize() < 11)
        return false;
    const auto dumps = parseAllSingleDumps(static_cast<const uint8_t*>(mb.getData()), mb.getSize());
    if (dumps.empty()) {
        setToastMessage("No valid Virus A Single dumps found");
        return false;
    }
    struct NvramWrite {
        size_t offset = 0;
        std::array<uint8_t, 256> patch{};
    };
    std::vector<NvramWrite> nvramWrites;
    for (size_t i = 0; i < dumps.size(); ++i) {
        const auto& d = dumps[i];
        if (i == 0) {
            juce::MemoryBlock pmb(d.patch.data(), 256);
            applySingleEditBlock(pmb, true);
        }
        if ((d.bank == 1 || d.bank == 2) && d.prog < 128) {
            NvramWrite w;
            w.offset = (d.bank == 1 ? 0x10000u : 0x18000u) + size_t(d.prog) * 256u;
            w.patch = d.patch;
            nvramWrites.push_back(w);
        }
    }
    if (!nvramWrites.empty()) {
        {
            std::lock_guard<std::mutex> lk(boardMutex_);
            for (const auto& w : nvramWrites) {
                if (w.offset + 256 <= board_.nvram.size())
                    std::memcpy(board_.nvram.data() + w.offset, w.patch.data(), 256);
                if (w.offset + 256 <= board2_.nvram.size())
                    std::memcpy(board2_.nvram.data() + w.offset, w.patch.data(), 256);
            }
            cachedMultiPreviewProg_ = -1;
            refreshBankNameCacheLocked();
        }
        rebuildPatchManagerBanks();
    }
    setToastMessage("Imported " + juce::String(static_cast<int>(dumps.size())) + " patch(es) ("
                    + juce::String(static_cast<int>(nvramWrites.size())) + " to RAM)");
    return true;
}

bool OpenVirusAProcessor::exportSingleSysex(const juce::File& file) {
    const auto mb = captureSingleEditBlock();
    if (mb.getSize() < 256)
        return false;
    const auto syx = makeSingleDumpSysex(0x00, 0x40, static_cast<const uint8_t*>(mb.getData()));
    const bool ok = !syx.empty() && writeBytesAtomicSafe(file, syx.data(), syx.size());
    setToastMessage(ok ? ("Exported " + file.getFileName()) : "Export failed");
    return ok;
}

bool OpenVirusAProcessor::exportBankSysex(const juce::File& file, int bank0to3) {
    const int bank = std::clamp(bank0to3, 0, 3);
    std::vector<uint8_t> bankData(32768, 0);
    bool hasData = false;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        if (board_.rom.valid) {
            if (bank == 0 && board_.nvram.size() >= 0x18000) {
                std::memcpy(bankData.data(), board_.nvram.data() + 0x10000, 32768);
                hasData = true;
            }
            if (bank == 1 && board_.nvram.size() >= 0x20000) {
                std::memcpy(bankData.data(), board_.nvram.data() + 0x18000, 32768);
                hasData = true;
            }
            if (bank == 2 && board_.rom.flash.size() >= 0x58000) {
                std::memcpy(bankData.data(), board_.rom.flash.data() + 0x50000, 32768);
                hasData = true;
            }
            if (bank == 3 && board_.rom.flash.size() >= 0x60000) {
                std::memcpy(bankData.data(), board_.rom.flash.data() + 0x58000, 32768);
                hasData = true;
            }
        }
    }
    if (!hasData) {
        setToastMessage("Bank export failed");
        return false;
    }
    std::vector<uint8_t> all;
    all.reserve(128 * 267);
    for (int p = 0; p < 128; ++p) {
        const auto syx = makeSingleDumpSysex(static_cast<uint8_t>(bank + 1),
                                             static_cast<uint8_t>(p),
                                             bankData.data() + size_t(p) * 256u);
        all.insert(all.end(), syx.begin(), syx.end());
    }
    const bool ok = writeBytesAtomicSafe(file, all.data(), all.size());
    setToastMessage(ok ? ("Exported bank to " + file.getFileName()) : "Bank export failed");
    return ok;
}

bool OpenVirusAProcessor::exportMultiBankSysex(const juce::File& file) {
    std::vector<uint8_t> multiData(32768, 0);
    bool hasData = false;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        if (board_.rom.valid && board_.nvram.size() >= 0x10000) {
            std::memcpy(multiData.data(), board_.nvram.data() + 0x08000, 32768);
            hasData = true;
        }
    }
    if (!hasData)
        return false;
    std::vector<uint8_t> all;
    all.reserve(128 * 267);
    for (int p = 0; p < 128; ++p) {
        const auto syx = makeMultiDumpSysex(0x01u,
                                            static_cast<uint8_t>(p),
                                            multiData.data() + size_t(p) * 256u);
        all.insert(all.end(), syx.begin(), syx.end());
    }
    return writeBytesAtomicSafe(file, all.data(), all.size());
}

bool OpenVirusAProcessor::exportNvramBackup(const juce::File& file) {
    std::vector<uint8_t> blob;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        blob = board_.captureNvramState();
    }
    const bool ok = writeBytesAtomicSafe(file, blob.data(), blob.size());
    setToastMessage(ok ? ("Saved NVRAM backup: " + file.getFileName()) : "NVRAM backup failed");
    return ok;
}

bool OpenVirusAProcessor::importNvramBackup(const juce::File& file) {
    juce::MemoryBlock mb;
    if (!file.loadFileAsData(mb) || !isValidNvramSize(mb.getSize())) {
        setToastMessage("Invalid NVRAM backup");
        return false;
    }
    virusa::VirusARomImage romCopy;
    double sr = 48000.0;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        sr = hostSampleRate_;
        if (board_.rom.valid)
            romCopy = board_.rom;
    }
    if (!romCopy.valid) {
        setToastMessage("Load a ROM before restoring NVRAM");
        return false;
    }
    bool loadFailed = false;
    auto fresh = bootBoardWithNvram(romCopy, mb.getData(), mb.getSize(),
                                    sr, extSettings_.rt.turboMidi, &loadFailed);
    if (fresh == nullptr) {
        setToastMessage(loadFailed ? "Invalid NVRAM backup" : "Failed to boot restored NVRAM");
        return false;
    }
    boardSwapBusy_.store(true, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        swapBoardLocked(*fresh);
    }
    boardSwapBusy_.store(false, std::memory_order_release);
    syncBoardToApvtsMessageThread(true);
    rebuildPatchManagerBanks();
    lastSavedBlock_ = captureSingleEditBlock();
    setToastMessage("Restored NVRAM backup");
    return true;
}

void OpenVirusAProcessor::rebuildPatchManagerBanks() {
    std::vector<uint8_t> ramA(32768), ramB(32768), romC(32768), romD(32768), multi(32768);
    bool valid = false;
    {
        std::lock_guard<std::mutex> lk(boardMutex_);
        valid = board_.rom.valid && board_.rom.flash.size() == virusa::VirusARomImage::kFlashSize;
        if (valid) {
            std::memcpy(multi.data(), board_.nvram.data() + 0x08000, 32768);
            std::memcpy(ramA.data(), board_.nvram.data() + 0x10000, 32768);
            std::memcpy(ramB.data(), board_.nvram.data() + 0x18000, 32768);
            std::memcpy(romC.data(), board_.rom.flash.data() + 0x50000, 32768);
            std::memcpy(romD.data(), board_.rom.flash.data() + 0x58000, 32768);
        }
    }
    std::vector<suite::BankRecord> banks;
    auto buildSingleBank = [&](const char* id, const char* name, int idx, suite::BankKind kind,
                               bool ro, const std::vector<uint8_t>& buf) {
        suite::BankRecord br;
        br.id = id;
        br.name = name;
        br.kind = kind;
        br.readOnly = ro;
        br.originalIndex = idx;
        br.patches.reserve(128);
        for (int p = 0; p < 128; ++p) {
            const uint8_t* ptr = buf.data() + size_t(p) * 256u;
            suite::PatchRecord pr;
            pr.uri = juce::String(id) + "::" + juce::String(p);
            pr.bankId = id;
            pr.bankIndex = idx;
            pr.slotIndex = p;
            pr.name = extractAsciiName(ptr + 240, 10);
            const uint8_t cat1 = ptr[251] & 0x7Fu;
            pr.nativeCategory = categoryName(cat1);
            pr.stdCategory = suite::mapNativeCategoryToStandard(pr.nativeCategory, pr.name);
            pr.contentHash = suite::fnv1a64(ptr, 256);
            pr.readOnly = ro;
            br.patches.push_back(std::move(pr));
        }
        banks.push_back(std::move(br));
    };

    std::vector<uint8_t> bundledBuf;
    for (const auto& spec : bundledBanks()) {
        if (decodeBundledBank(spec, bundledBuf))
            buildSingleBank(spec.id, spec.name, spec.bankIndex, suite::BankKind::Factory, true, bundledBuf);
    }
    if (!valid) {
        patchManager_.setBanks(std::move(banks));
        return;
    }

    buildSingleBank("ram_a", "Bank A (RAM)", 0, suite::BankKind::HardwareRom, false, ramA);
    buildSingleBank("ram_b", "Bank B (RAM)", 1, suite::BankKind::HardwareRom, false, ramB);
    buildSingleBank("rom_c", "Bank C (ROM)", 2, suite::BankKind::Factory, true, romC);
    buildSingleBank("rom_d", "Bank D (ROM)", 3, suite::BankKind::Factory, true, romD);

    suite::BankRecord mb;
    mb.id = "multi";
    mb.name = "Multi (RAM)";
    mb.kind = suite::BankKind::HardwareRom;
    mb.readOnly = false;
    mb.originalIndex = 4;
    mb.patches.reserve(128);
    for (int p = 0; p < 128; ++p) {
        const uint8_t* ptr = multi.data() + size_t(p) * 256u;
        suite::PatchRecord pr;
        pr.uri = "multi::" + juce::String(p);
        pr.bankId = "multi";
        pr.bankIndex = 4;
        pr.slotIndex = p;
        pr.name = extractAsciiName(ptr + 4, 10);
        pr.nativeCategory = "Multi";
        pr.stdCategory = "Init/Other";
        pr.contentHash = suite::fnv1a64(ptr, 256);
        pr.readOnly = false;
        mb.patches.push_back(std::move(pr));
    }
    banks.push_back(std::move(mb));

    auto scanFolder = [&](const juce::String& bankId, const juce::String& bankName, const juce::File& folder,
                          bool readOnly, bool recursive) {
        suite::BankRecord ub;
        ub.id = bankId;
        ub.name = bankName;
        ub.kind = suite::BankKind::User;
        ub.readOnly = readOnly;
        ub.originalIndex = static_cast<int>(banks.size());
        ub.folderPath = folder;
        const auto files = suite::PatchBankManager::collectPatchFiles(
            folder, ".syx;.mid", patchManager_.zipCacheDirectory(), recursive);
        int slot = 0;
        for (const auto& f : files) {
            if (f.isSymbolicLink() || (folder.isDirectory() && !f.isAChildOf(folder)))
                continue;
            juce::MemoryBlock raw;
            std::vector<ParsedVirusADump> dumps;
            if (readSysexBytesFromFile(f, raw))
                dumps = parseAllSingleDumps(static_cast<const uint8_t*>(raw.getData()), raw.getSize());
            if (dumps.size() > 1) {
                for (size_t di = 0; di < dumps.size(); ++di) {
                    const auto& d = dumps[di];
                    suite::PatchRecord pr;
                    pr.uri = f.getFullPathName() + "::" + juce::String(static_cast<int>(di));
                    pr.bankId = ub.id;
                    pr.bankIndex = ub.originalIndex;
                    pr.slotIndex = slot++;
                    const juce::String nm = juce::String(extractAsciiName(d.patch.data() + 240, 10)).trim();
                    pr.name = nm.isNotEmpty() ? nm : (f.getFileNameWithoutExtension() + " " + juce::String(static_cast<int>(di + 1)));
                    pr.nativeCategory = categoryName(d.patch[251] & 0x7Fu);
                    pr.stdCategory = suite::mapNativeCategoryToStandard(pr.nativeCategory, pr.name);
                    pr.contentHash = suite::fnv1a64(d.patch.data(), 256);
                    pr.readOnly = readOnly;
                    pr.sourceFile = f;
                    ub.patches.push_back(std::move(pr));
                }
                continue;
            }
            suite::PatchRecord pr;
            pr.uri = f.getFullPathName();
            pr.bankId = ub.id;
            pr.bankIndex = ub.originalIndex;
            pr.slotIndex = slot++;
            pr.name = f.getFileNameWithoutExtension();
            pr.stdCategory = "Init/Other";
            pr.readOnly = readOnly;
            pr.sourceFile = f;
            if (dumps.size() == 1) {
                pr.nativeCategory = categoryName(dumps[0].patch[251] & 0x7Fu);
                pr.stdCategory = suite::mapNativeCategoryToStandard(pr.nativeCategory, pr.name);
                pr.contentHash = suite::fnv1a64(dumps[0].patch.data(), 256);
            }
            ub.patches.push_back(std::move(pr));
        }
        banks.push_back(std::move(ub));
    };

    if (userBanksRoot_.isDirectory() && !userBanksRoot_.isSymbolicLink()) {
        const auto rootFiles = suite::PatchBankManager::collectPatchFiles(
            userBanksRoot_, ".syx;.mid", patchManager_.zipCacheDirectory(), false);
        if (!rootFiles.empty())
            scanFolder("user_root", "UserBanks Root", userBanksRoot_, false, false);
        for (const auto& dir : userBanksRoot_.findChildFiles(juce::File::findDirectories, false)) {
            if (dir.isSymbolicLink() || !dir.isAChildOf(userBanksRoot_))
                continue;
            scanFolder("user_" + dir.getFileName(), dir.getFileName(), dir, false, true);
        }
    }
    for (const auto& src : patchManager_.externalSources()) {
        if (!src.enabled)
            continue;
        const juce::File target(src.path);
        if (!target.exists())
            continue;
        scanFolder("ext_" + src.id, target.getFileNameWithoutExtension(), target, true, true);
    }
    patchManager_.setBanks(std::move(banks));
}

bool OpenVirusAProcessor::loadPatchRecord(const suite::PatchRecord& rec) {
    if (const auto* bundled = findBundledBank(rec.bankId)) {
        if (!getUiSnapshot().booted) {
            setToastMessage("Load a ROM before loading a preset");
            return false;
        }
        uint8_t patch[256]{};
        if (!readBundledPatch(*bundled, rec.slotIndex, patch))
            return false;
        // Write to the live edit buffer (bank=0x00) rather than importSysexFromFile so RAM A/B stay untouched.
        applySingleEditBlock(juce::MemoryBlock(patch, sizeof(patch)), true);
        patchManager_.recordRecent(rec.uri);
        lastSavedBlock_ = captureSingleEditBlock();
        pushUndoSnapshot("load");
        patchDirty_.store(false, std::memory_order_relaxed);
        setToastMessage("Loaded " + juce::String(extractAsciiName(patch + 240, 10)));
        return true;
    }
    if (rec.sourceFile.existsAsFile()) {
        if (rec.uri.contains("::")) {
            juce::MemoryBlock raw;
            if (!readSysexBytesFromFile(rec.sourceFile, raw))
                return false;
            const auto dumps = parseAllSingleDumps(static_cast<const uint8_t*>(raw.getData()), raw.getSize());
            const int dIdx = rec.uri.fromLastOccurrenceOf("::", false, false).getIntValue();
            if (dIdx < 0 || static_cast<size_t>(dIdx) >= dumps.size())
                return false;
            const auto& patch = dumps[static_cast<size_t>(dIdx)].patch;
            applySingleEditBlock(juce::MemoryBlock(patch.data(), patch.size()), true);
            patchManager_.recordRecent(rec.uri);
            lastSavedBlock_ = captureSingleEditBlock();
            pushUndoSnapshot("load");
            patchDirty_.store(false, std::memory_order_relaxed);
            setToastMessage("Loaded " + juce::String(extractAsciiName(patch.data() + 240, 10)));
            return true;
        }
        const bool ok = importSysexFromFile(rec.sourceFile);
        if (ok) {
            patchManager_.recordRecent(rec.uri);
            lastSavedBlock_ = captureSingleEditBlock();
            pushUndoSnapshot("load");
            patchDirty_.store(false, std::memory_order_relaxed);
        }
        return ok;
    }
    if (rec.bankIndex >= 0 && rec.bankIndex <= 4 && rec.slotIndex >= 0 && rec.slotIndex < 128) {
        uiSelectBankProgram(rec.bankIndex, rec.slotIndex);
        patchManager_.recordRecent(rec.uri);
        lastSavedBlock_ = captureSingleEditBlock();
        pushUndoSnapshot("load");
        return true;
    }
    return false;
}

juce::File OpenVirusAProcessor::resolveSafeUserBankDir(const juce::String& bankId) const {
    if (!bankId.startsWith("user_"))
        return {};
    const juce::String raw = bankId.substring(5).trim();
    if (hasPathTraversalChars(raw))
        return {};
    const juce::String safe = juce::File::createLegalFileName(raw).trim();
    if (hasPathTraversalChars(safe) || safe != raw)
        return {};
    const juce::File dir = userBanksRoot_.getChildFile(safe);
    if (!dir.isAChildOf(userBanksRoot_) || dir.getParentDirectory() != userBanksRoot_ || dir.isSymbolicLink())
        return {};
    return dir;
}

bool OpenVirusAProcessor::saveCurrentPatchToUserBank(const juce::String& name, const juce::String& bankId,
                                                     const juce::String& category) {
    const auto dir = resolveSafeUserBankDir(bankId);
    if (dir == juce::File())
        return false;
    const juce::String trimmedName = name.trim().isEmpty() ? "Untitled" : name.trim();
    if (hasPathTraversalChars(trimmedName))
        return false;
    const juce::String safe = juce::File::createLegalFileName(trimmedName).trim();
    if (hasPathTraversalChars(safe))
        return false;
    if (!dir.createDirectory().wasOk() || dir.isSymbolicLink())
        return false;
    const auto dest = dir.getChildFile(safe + ".syx");
    if (!dest.isAChildOf(dir) || dest.getParentDirectory() != dir || dest.isSymbolicLink())
        return false;

    const auto mb = captureSingleEditBlock();
    if (mb.getSize() < 256)
        return false;
    uint8_t patch[256]{};
    std::memcpy(patch, mb.getData(), 256);
    // Single patch payload offsets 240..249 hold the 10-char ASCII name (wire bytes 249..258 of the 267 B dump).
    writeAsciiName(patch + 240, 10, trimmedName);
    const int catIdx = mapCategoryToNativeIndex(category);
    if (catIdx >= 0)
        patch[251] = static_cast<uint8_t>(catIdx); // PageB #123 = Cat1

    const auto syx = makeSingleDumpSysex(0x00, 0x40, patch);
    const bool ok = !syx.empty() && writeBytesAtomicSafe(dest, syx.data(), syx.size());
    setToastMessage(ok ? ("Saved " + dest.getFileName()) : "Save failed");
    if (!ok)
        return false;

    lastSavedBlock_ = juce::MemoryBlock(patch, sizeof(patch));
    patchDirty_.store(false, std::memory_order_relaxed);
    const juce::String trimmedCat = category.trim();
    if (trimmedCat.isNotEmpty() && !trimmedCat.equalsIgnoreCase("All")) {
        auto meta = patchManager_.metadataFor(dest.getFullPathName());
        meta.customCategory = trimmedCat;
        patchManager_.setMetadata(dest.getFullPathName(), meta);
    }
    rebuildPatchManagerBanks();
    return true;
}

void OpenVirusAProcessor::revertToSavedPatch() {
    if (lastSavedBlock_.getSize() >= 256)
        applySingleEditBlock(lastSavedBlock_, false);
}

void OpenVirusAProcessor::initCurrentPatch() {
    uiSelectBankProgram(2, 127); // C127 - START -
    setToastMessage("Loaded C127 - START - init patch");
}

void OpenVirusAProcessor::mutateCurrentPatch(float amount01) {
    const float amt = std::clamp(amount01, 0.0f, 1.0f);
    auto mb = captureSingleEditBlock();
    if (mb.getSize() < 256)
        return;
    auto* ptr = static_cast<uint8_t*>(mb.getData());
    juce::Random rng;
    for (const auto& k : kPanelKnobs) {
        if (k.page != SysExPage::PageA || k.paramIdx >= 128 || midiCc_.isLocked(k.id))
            continue;
        if (k.paramIdx == 91 || k.paramIdx == 36 || k.paramIdx == 25)
            continue;
        const int cur = ptr[k.paramIdx] & 0x7F;
        const int delta = rng.nextInt(juce::Range<int>(-static_cast<int>(amt * 36.0f),
                                                       static_cast<int>(amt * 36.0f) + 1));
        ptr[k.paramIdx] = static_cast<uint8_t>(std::clamp(cur + delta, 0, 127));
    }
    applySingleEditBlock(mb, true);
    pushUndoSnapshot("mutate");
    setToastMessage("Mutated patch");
}

void OpenVirusAProcessor::copyPatchToClipboard() {
    clipboardBlock_ = captureSingleEditBlock();
    setToastMessage("Copied patch to clipboard");
}

bool OpenVirusAProcessor::pastePatchFromClipboard() {
    if (clipboardBlock_.getSize() < 256)
        return false;
    applySingleEditBlock(clipboardBlock_, true);
    pushUndoSnapshot("paste");
    setToastMessage("Pasted patch");
    return true;
}

bool OpenVirusAProcessor::exportPatchPackZip(const juce::File& destZip, const juce::String& bankId) {
    if (destZip == juce::File() || destZip.isDirectory() || destZip.isSymbolicLink() ||
        hasPathTraversalChars(destZip.getFileName())) {
        setToastMessage("ZIP export failed");
        return false;
    }
    auto writeZipAtomic = [&](juce::ZipFile::Builder& builder) -> bool {
        juce::MemoryOutputStream zipOut;
        if (!builder.writeToStream(zipOut, nullptr) || zipOut.getDataSize() == 0u)
            return false;
        return writeBytesAtomicSafe(destZip, zipOut.getData(), zipOut.getDataSize());
    };
    if (bankId.startsWith("user_")) {
        const auto dir = resolveSafeUserBankDir(bankId);
        if (dir == juce::File() || !dir.isDirectory() || dir.isSymbolicLink()) {
            setToastMessage("ZIP export failed");
            return false;
        }
        auto files = dir.findChildFiles(juce::File::findFiles, false, "*.syx");
        files.sort();
        juce::ZipFile::Builder builder;
        int added = 0;
        for (const auto& f : files) {
            const auto fsz = f.getSize();
            if (f.isSymbolicLink() || !f.isAChildOf(dir) || f.getParentDirectory() != dir ||
                hasPathTraversalChars(f.getFileName()) || fsz <= 0 || fsz > 1024 * 1024)
                continue;
            builder.addFile(f, 6, f.getFileName());
            ++added;
        }
        const bool wrote = (added > 0) && writeZipAtomic(builder);
        setToastMessage(wrote ? ("Exported " + destZip.getFileName()) : "ZIP export failed");
        return wrote;
    }
    const int bank = std::clamp(currentBank.load(std::memory_order_relaxed), 0, 4);
    const bool isMulti = (bank == 4);
    const auto tmp = juce::File::createTempFile(isMulti ? "virusa_multi.syx" : "virusa_bank.syx");
    const bool ok = isMulti ? exportMultiBankSysex(tmp) : exportBankSysex(tmp, bank);
    if (!ok) {
        tmp.deleteFile();
        setToastMessage("ZIP export failed");
        return false;
    }
    juce::ZipFile::Builder builder;
    builder.addFile(tmp, 6, isMulti ? "OpenAM-VirusA-MultiBank.syx" : "OpenAM-VirusA-Bank.syx");
    const bool wrote = writeZipAtomic(builder);
    tmp.deleteFile();
    setToastMessage(wrote ? ("Exported " + destZip.getFileName()) : "ZIP export failed");
    return wrote;
}

bool OpenVirusAProcessor::createUserPatchBank(const juce::String& name) {
    const juce::String trimmed = name.trim().isEmpty() ? "User Bank" : name.trim();
    if (hasPathTraversalChars(trimmed))
        return false;
    const auto safe = juce::File::createLegalFileName(trimmed).trim();
    const auto dir = resolveSafeUserBankDir("user_" + safe);
    if (dir == juce::File())
        return false;
    const bool ok = dir.createDirectory().wasOk();
    if (ok)
        rebuildPatchManagerBanks();
    return ok;
}

bool OpenVirusAProcessor::renameUserPatchBank(const juce::String& bankId, const juce::String& newName) {
    const auto src = resolveSafeUserBankDir(bankId);
    const juce::String trimmed = newName.trim();
    if (!src.isDirectory() || hasPathTraversalChars(trimmed))
        return false;
    const auto safe = juce::File::createLegalFileName(trimmed).trim();
    const auto dst = resolveSafeUserBankDir("user_" + safe);
    if (dst == juce::File() || dst == src || dst.exists())
        return false;
    const bool ok = src.moveFileTo(dst);
    if (ok)
        rebuildPatchManagerBanks();
    return ok;
}

bool OpenVirusAProcessor::duplicateUserPatchBank(const juce::String& bankId) {
    const auto src = resolveSafeUserBankDir(bankId);
    if (!src.isDirectory())
        return false;
    juce::File dst;
    for (int suffix = 1; suffix <= 99; ++suffix) {
        const juce::String label = (suffix == 1)
                                 ? (src.getFileName() + " Copy")
                                 : (src.getFileName() + " Copy " + juce::String(suffix));
        const auto candidate = resolveSafeUserBankDir("user_" + label);
        if (candidate != juce::File() && !candidate.exists()) {
            dst = candidate;
            break;
        }
    }
    if (dst == juce::File())
        return false;
    const bool ok = src.copyDirectoryTo(dst);
    if (ok)
        rebuildPatchManagerBanks();
    return ok;
}

bool OpenVirusAProcessor::deleteUserPatchBank(const juce::String& bankId) {
    const auto src = resolveSafeUserBankDir(bankId);
    if (!src.isDirectory())
        return false;
    const bool ok = src.deleteRecursively();
    if (ok)
        rebuildPatchManagerBanks();
    return ok;
}

void OpenVirusAProcessor::pushUndoSnapshot(const juce::String& groupTag) {
    undo_.pushSnapshot(captureSingleEditBlock(), groupTag);
    lastSession_.markDirty();
}

bool OpenVirusAProcessor::performUndo() {
    juce::MemoryBlock mb;
    if (!undo_.undo(mb))
        return false;
    applySingleEditBlock(mb, false);
    return true;
}

bool OpenVirusAProcessor::performRedo() {
    juce::MemoryBlock mb;
    if (!undo_.redo(mb))
        return false;
    applySingleEditBlock(mb, false);
    return true;
}

void OpenVirusAProcessor::selectAbSlot(int slot) {
    abSlots_.selectSlot(
        slot,
        [this]() { return captureSingleEditBlock(); },
        [this](const juce::MemoryBlock& mb) { applySingleEditBlock(mb, false); });
}

void OpenVirusAProcessor::copyActiveAbSlot() {
    abSlots_.copyActiveToOther([this]() { return captureSingleEditBlock(); });
    setToastMessage("Copied A/B comparison slot");
}

juce::AudioProcessorEditor* OpenVirusAProcessor::createEditor() {
    return new OpenVirusAEditor(*this);
}

juce::AudioProcessor* JUCE_CALLTYPE createPluginFilter() {
    return new OpenVirusAProcessor();
}
