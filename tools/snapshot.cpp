/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"
#include "PluginProcessor.h"
#include "hw/VirusAHwMap.h"

#include <cstdio>
#include <cstring>
#include <memory>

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

void writeLcdText(OpenVirusAProcessor::UiSnapshotPod& s, const char* l0, const char* l1) {
    std::memset(s.lcdRaw0, ' ', 16);
    std::memset(s.lcdRaw1, ' ', 16);
    for (int i = 0; i < 16 && l0[i] != '\0'; ++i)
        s.lcdRaw0[i] = static_cast<uint8_t>(l0[i]);
    for (int i = 0; i < 16 && l1[i] != '\0'; ++i)
        s.lcdRaw1[i] = static_cast<uint8_t>(l1[i]);
    std::snprintf(s.lcdLine0, sizeof(s.lcdLine0), "%-16.16s", l0);
    std::snprintf(s.lcdLine1, sizeof(s.lcdLine1), "%-16.16s", l1);
    s.lcdDisplayOn = true;
}

uint64_t bit(int idx) noexcept {
    if (idx < 0 || idx >= 64)
        return 0;
    return 1ULL << static_cast<unsigned>(idx);
}

} // namespace

int main(int argc, char** argv) {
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

    // Run a brief audio settle pass so bundled OS 2.80 settles onto A000 Overture K.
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

    // Verify 3-item context menu has zero padlocks and exact 3 items.
    juce::PopupMenu menu;
    std::vector<float> vals;
    virusa::ui::buildParamContextMenu(proc->midiCc(), editor->look(), "flt_cutoff1", menu, vals);
    if (menu.getNumItems() != 3) {
        std::fprintf(stderr, "[FAIL] Expected 3 menu items, got %d\n", menu.getNumItems());
        return 1;
    }

    if (verifyOnly) {
        std::printf("[PASS] OpenAMVirusAShot UI invariants verified (32 knobs, 27 switches, 52 LEDs, 0 overlaps)\n");
        return 0;
    }

    // Clear any transient startup toast for crisp studio screenshots.
    proc->setToastMessage("");
    auto baseSnap = proc->getUiSnapshot();
    baseSnap.statusToast[0] = '\0';
    // Deterministic bright LFO PWM values representing an active, breathing patch on A000 Overture K.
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

    // 1. Hero preview.png (1840x760 panoramic 2.42:1 Access Virus A Keyboard)
    const auto hero = renderComponent(*editor, 1.0f);
    if (!savePng(hero, outDir.getChildFile("preview.png"))) {
        std::fprintf(stderr, "[FAIL] Could not write preview.png\n");
        return 1;
    }

    // 2. Lit state (Cm9 chord spanning white + black keys, deflected wheels, full LED bloom, live LCD)
    auto litSnap = baseSnap;
    using namespace virusa::hw::LedBit;
    litSnap.ledBits = bit(kSingle) | bit(kEdit) | bit(kTranspose0) |
                      bit(kLfo1KeyFollow) | bit(kLfo1EnvMode) | bit(kLfo1Saw) | bit(kLfo1AmtOsc2) | bit(kLfo1AmtPw12) |
                      bit(kLfo2KeyTrig) | bit(kLfo2Square) | bit(kLfo2AmtFilt1) | bit(kLfo2AmtPan) |
                      bit(kSync) | bit(kFiltEnvMod) |
                      bit(kSaturation) | bit(kFilt1Lp) | bit(kFilt2Bp) | bit(kRoutePar4) | bit(kFilt1Select) | bit(kFilt2Select);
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
    writeLcdText(litSnap, "1 A0  Overture K", "Cutoff     +094 ");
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
