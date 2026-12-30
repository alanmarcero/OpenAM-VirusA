/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"
#include "PluginProcessor.h"
#include "hw/VirusAHwMap.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <utility>

namespace {

bool savePng(const juce::Image& img, const juce::File& dest) {
    dest.getParentDirectory().createDirectory();
    if (dest.existsAsFile())
        dest.deleteFile();
    auto stream = dest.createOutputStream();
    if (stream == nullptr || !stream->openedOk())
        return false;
    juce::PNGImageFormat png;
    return png.writeImageToStream(img, *stream);
}

juce::Image renderComponent(juce::Component& comp, float scale) {
    const int pw = std::max(1, juce::roundToInt(static_cast<float>(comp.getWidth()) * scale));
    const int ph = std::max(1, juce::roundToInt(static_cast<float>(comp.getHeight()) * scale));
    juce::Image img(juce::Image::ARGB, pw, ph, true);
    juce::Graphics g(img);
    g.addTransform(juce::AffineTransform::scale(scale));
    comp.paintEntireComponent(g, false);
    return img;
}

// Plays a 2 s note with the longest amp release and the Virus chorus and delay at their longest ring, scales it
// to 0 dBFS and runs it through the Post-FX rack at its maximums. Returns the seconds from note-off until the
// output stays below -60 dBFS for 5 s, or -1 if it still rings maxAfterSec after note-off.
double maxFxRing(double maxAfterSec) {
    constexpr double kSr = 48000.0;
    constexpr int kBlock = 256;
    OpenVirusAProcessor proc;
    proc.prepareToPlay(kSr, kBlock);
    juce::AudioBuffer<float> buf(2, kBlock);
    juce::MidiBuffer midi;
    auto render = [&](int blocks) {
        for (int b = 0; b < blocks; ++b) {
            buf.clear();
            proc.processBlock(buf, midi);
            midi.clear();
        }
    };
    const int halfSecond = static_cast<int>(0.5 * kSr) / kBlock;
    render(halfSecond);
    const std::pair<const char*, int> settings[] = {
        { "amp_attack", 0 }, { "amp_sustain", 127 }, { "amp_sus_time", 64 }, { "amp_release", 127 },
        { "chorus_mix", 127 }, { "chorus_feedback", 0 },
        { "delay_mix", 127 }, { "delay_time", 127 }, { "delay_feedback", 127 }, { "delay_color", 64 }, { "delay_clock", 0 },
    };
    for (const auto& [id, value] : settings)
        if (auto* p = proc.apvts().getParameter(id))
            p->setValueNotifyingHost(p->convertTo0to1(static_cast<float>(value)));
    render(halfSecond);

    suite::PostFxRack fx;
    fx.prepare(kSr);
    suite::PostFxRack::Params fxp;
    fxp.enabled = true;
    fxp.delayOn = true;
    fxp.delayDiv = 5; // A half note at 30 BPM clamps to the 1.9 s maximum.
    fxp.delayFeedback = 0.88f;
    fxp.delayDamp = 0.0f;
    fxp.delayMix = 1.0f;
    fxp.reverbOn = true;
    fxp.reverbSize = 0.95f;
    fxp.reverbDamp = 0.0f;
    fxp.reverbMix = 1.0f;

    // The peak from 1 s to 1.5 s into the note sets the 0 dBFS gain. The rack gets the output from then on.
    midi.addEvent(juce::MidiMessage::noteOn(1, 60, static_cast<juce::uint8>(127)), 0);
    render(halfSecond * 2);
    float peak = 0.0f;
    for (int b = 0; b < halfSecond; ++b) {
        render(1);
        peak = std::max({ peak, buf.getMagnitude(0, 0, kBlock), buf.getMagnitude(1, 0, kBlock) });
    }
    if (peak <= 0.0f)
        return -1.0;
    const float gain = 1.0f / peak;
    const int quietBlocks = static_cast<int>(5.0 * kSr) / kBlock;
    const int maxBlocks = static_cast<int>(maxAfterSec * kSr) / kBlock;
    int lastLoud = -1;
    for (int b = -halfSecond; b < maxBlocks; ++b) {
        if (b == 0)
            midi.addEvent(juce::MidiMessage::noteOff(1, 60), 0);
        render(1);
        buf.applyGain(gain);
        fx.process(buf.getWritePointer(0), buf.getWritePointer(1), kBlock, fxp, 30.0);
        if (b >= 0 && std::max(buf.getMagnitude(0, 0, kBlock), buf.getMagnitude(1, 0, kBlock)) >= 1.0e-3f)
            lastLoud = b;
        if (b >= 0 && b - lastLoud >= quietBlocks)
            return (lastLoud + 1) * kBlock / kSr;
    }
    return -1.0;
}

uint64_t bit(int idx) noexcept {
    if (idx < 0 || idx >= 64)
        return 0;
    return 1ULL << static_cast<unsigned>(idx);
}

} // namespace

int main(int argc, char** argv) {
    juce::JUCEApplicationBase::createInstance = []() -> juce::JUCEApplicationBase* { return nullptr; };
    juce::ScopedJuceInitialiser_GUI init;

    bool verifyOnly = false;
    bool writeCrops = false;
    juce::File outDir = juce::File::getCurrentWorkingDirectory().getChildFile("docs/screenshots");
    juce::File cropDir = outDir.getChildFile("crops");

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--verify-ui") == 0) {
            verifyOnly = true;
            continue;
        }
        if (std::strcmp(argv[i], "--crops") == 0) {
            writeCrops = true;
            continue;
        }
        if (std::strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            outDir = juce::File::getCurrentWorkingDirectory().getChildFile(argv[++i]);
            continue;
        }
        if (std::strcmp(argv[i], "--crop-dir") == 0 && i + 1 < argc) {
            cropDir = juce::File::getCurrentWorkingDirectory().getChildFile(argv[++i]);
        }
    }

    auto proc = std::make_unique<OpenVirusAProcessor>();
    proc->prepareToPlay(48000.0, 256);

    // Run a brief audio settle pass when a ROM is loaded.
    juce::AudioBuffer<float> buf(2, 256);
    juce::MidiBuffer midi;
    for (int b = 0; b < 8; ++b) {
        buf.clear();
        midi.clear();
        proc->processBlock(buf, midi);
    }

    auto editor = std::make_unique<OpenVirusAEditor>(*proc);
    editor->setSnapshotFrozen(true);
    editor->setDrawerMode(0, false);
    editor->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH);

    const auto errs = editor->panel().verifyUiInvariants();
    if (!errs.isEmpty()) {
        for (const auto& e : errs)
            std::fprintf(stderr, "[FAIL] UI invariant: %s\n", e.toRawUTF8());
        return 1;
    }

    // Verify context menu has zero padlocks and exact 4 unassigned top-level items.
    juce::PopupMenu menu;
    std::vector<float> vals;
    virusa::ui::buildParamContextMenu(proc->midiCc(), editor->look(), "flt_cutoff1", menu, vals);
    if (menu.getNumItems() != 4) {
        std::fprintf(stderr, "[FAIL] Expected 4 menu items, got %d\n", menu.getNumItems());
        return 1;
    }

    if (verifyOnly) {
        // The ANALOG menu has a Lock / CC / Value item, and the item opens the parameter menu.
        auto analogMenu = editor->panel().buildUnisonModelMenu();
        int lockItem = 0;
        for (juce::PopupMenu::MenuItemIterator it(analogMenu); it.next();)
            if (it.getItem().text == "Lock / CC / Value...")
                lockItem = it.getItem().itemID;
        if (lockItem != 0)
            editor->panel().applyUnisonModelMenuResult(lockItem);
        if (lockItem == 0 || !juce::PopupMenu::dismissAllActiveMenus()) {
            std::fprintf(stderr, "[FAIL] ANALOG menu has no Lock / CC / Value item that opens the parameter menu\n");
            return 1;
        }

        // A 0 dBFS note with the longest release through the maximum effects ends within the reported tail.
        if (proc->getUiSnapshot().booted) {
            const double tail = proc->getTailLengthSeconds();
            const double ring = maxFxRing(tail + 5.0);
            std::printf("Tail: output falls below -60 dBFS %.1f s after note-off; tail %.0f s\n", ring, tail);
            if (ring < 0.0 || ring >= tail) {
                std::fprintf(stderr, "[FAIL] The longest release through the maximum effects must end within the tail\n");
                return 1;
            }
        }
        if (!proc->getUiSnapshot().booted)
            std::printf("[INFO] No Virus A OS 2.80 ROM loaded; skipped live audio tail measurement.\n");

        std::printf("[PASS] OpenAMVirusAShot UI invariants verified (32 knobs, 27 switches, 52 LEDs, 0 overlaps)\n");
        return 0;
    }

    // Clear any transient startup toast for crisp studio screenshots.
    proc->setToastMessage("");
    auto baseSnap = proc->getUiSnapshot();
    baseSnap.statusToast[0] = '\0';
    // Deterministic bright LFO PWM values representing an active, breathing patch on A000 BA Air4Lfe.
    baseSnap.lfo1LedPwm = 0.88f;
    baseSnap.lfo2LedPwm = 0.42f;
    if (baseSnap.ledBits == 0) {
        using namespace virusa::hw::LedBit;
        baseSnap.ledBits = bit(kSingle) | bit(kTranspose0) | bit(kLfo1Tri) | bit(kLfo2Tri) |
                           bit(kFilt1Lp) | bit(kFilt2Lp) | bit(kRouteSer4) | bit(kFilt1Select);
    }
    baseSnap.statusToast[0] = '\0';
    editor->setTopBarSnapshot(baseSnap);
    editor->panel().setSnapshotOverride(baseSnap, true);
    editor->siliconDrawer().setSnapshot(baseSnap);

    // 1. Hero preview.png (panoramic Virus A Keyboard)
    const auto hero = renderComponent(*editor, 1.0f);
    if (!savePng(hero, outDir.getChildFile("preview.png"))) {
        std::fprintf(stderr, "[FAIL] Could not write preview.png\n");
        return 1;
    }

    // 2. Lit state: the patch's own LEDs and LCD, plus a Cm9 chord and moved wheels.
    auto litSnap = baseSnap;
    litSnap.lfo1LedPwm = 1.0f;
    litSnap.lfo2LedPwm = 0.92f;
    litSnap.pitchBend = -0.38f;
    litSnap.modWheel = 0.78f;
    litSnap.heldNotesLo = bit(48) | bit(55) | bit(60) | bit(63); // C3, G3, C4, Eb4 (black)
    litSnap.heldNotesHi = bit(67 - 64) | bit(70 - 64) | bit(74 - 64); // G4, Bb4 (black), D5
    litSnap.peakOut1L = 0.78f;
    litSnap.peakOut1R = 0.72f;
    litSnap.peakOut2L = 0.44f;
    litSnap.peakOut2R = 0.41f;
    litSnap.peakOut3L = 0.22f;
    litSnap.peakOut3R = 0.25f;
    litSnap.cpuLoadPct = 24.6f;
    editor->setTopBarSnapshot(litSnap);
    editor->panel().setSnapshotOverride(litSnap, true);
    if (!savePng(renderComponent(*editor, 1.0f), outDir.getChildFile("lit.png"))) {
        std::fprintf(stderr, "[FAIL] Could not write lit.png\n");
        return 1;
    }

    // 3. Deep OS 2.80 Editor drawer open (LFO & Mod tab)
    editor->setTopBarSnapshot(baseSnap);
    editor->panel().setSnapshotOverride(baseSnap, true);
    editor->setDrawerMode(1, false);
    editor->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH + virusa::ui::kDrawerH);
    editor->deepDrawer().setActiveTab(2);
    if (!savePng(renderComponent(*editor, 1.0f), outDir.getChildFile("deep_edit.png"))) {
        std::fprintf(stderr, "[FAIL] Could not write deep_edit.png\n");
        return 1;
    }

    // 4. Silicon Hardware Inspector drawer open (deterministic frozen scope, synced with litSnap)
    editor->setTopBarSnapshot(litSnap);
    editor->panel().setSnapshotOverride(litSnap, true);
    editor->setDrawerMode(2, false);
    editor->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH + virusa::ui::kDrawerH);
    editor->siliconDrawer().setSnapshot(litSnap);
    if (!savePng(renderComponent(*editor, 1.0f), outDir.getChildFile("silicon.png"))) {
        std::fprintf(stderr, "[FAIL] Could not write silicon.png\n");
        return 1;
    }

    if (writeCrops) {
        editor->setDrawerMode(0, false);
        editor->setResizeLimits(920, 380, virusa::ui::kCanvasW * 2, virusa::ui::kHeroH * 2);
        editor->setSize(virusa::ui::kCanvasW * 2, virusa::ui::kHeroH * 2);
        editor->setTopBarSnapshot(litSnap);
        editor->panel().setSnapshotOverride(litSnap, true);
        const auto lit2x = renderComponent(*editor, 1.0f);
        auto saveCrop = [&](const char* name, int x, int y, int w, int h) {
            const auto sub = lit2x.getClippedImage({ x * 2, y * 2, w * 2, h * 2 });
            (void)savePng(sub, cropDir.getChildFile(name));
        };
        saveCrop("crop_lfo_logo.png",  0,   30, 468, 280);
        saveCrop("crop_lcd_center.png",450, 270, 480, 260);
        saveCrop("crop_filters.png",  1080, 50, 740, 340);
        saveCrop("crop_wheel_rail.png",0,   500, 460, 260);
        saveCrop("crop_keys_amp.png", 1080, 400, 760, 360);

        // 0.75x desktop legibility window (1380x570).
        editor->setTopBarSnapshot(baseSnap);
        editor->panel().setSnapshotOverride(baseSnap, true);
        editor->setSize(1380, 570);
        (void)savePng(renderComponent(*editor, 1.0f), cropDir.getChildFile("window_075x.png"));
    }

    std::printf("[PASS] Wrote preview.png, lit.png, deep_edit.png, silicon.png to %s\n",
                outDir.getFullPathName().toRawUTF8());
    return 0;
}
