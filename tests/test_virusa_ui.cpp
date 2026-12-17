/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"
#include "PluginProcessor.h"
#include "VirusAParams.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <set>
#include <vector>

namespace {

int gPass = 0;
int gFail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++gPass;
        return;
    }
    ++gFail;
    std::fprintf(stderr, "[FAIL] %s\n", msg);
}

void pumpAudio(OpenVirusAProcessor& proc, int blocks = 2) {
    juce::AudioBuffer<float> buf(2, 128);
    juce::MidiBuffer midi;
    for (int i = 0; i < blocks; ++i) {
        buf.clear();
        midi.clear();
        proc.processBlock(buf, midi);
    }
}

bool isNoteBit(const OpenVirusAProcessor& proc, int note) {
    if (note < 64)
        return ((proc.heldNotesLo.load(std::memory_order_relaxed) >> note) & 1ULL) != 0;
    return ((proc.heldNotesHi.load(std::memory_order_relaxed) >> (note - 64)) & 1ULL) != 0;
}

class GestureCounter final : public juce::AudioProcessorParameter::Listener {
public:
    int begins = 0;
    int ends = 0;
    void parameterValueChanged(int, float) override {}
    void parameterGestureChanged(int, bool starting) override {
        if (starting) ++begins;
        if (!starting) ++ends;
    }
};

juce::MouseEvent makeMouse(juce::Component& comp, juce::Point<float> pos, juce::ModifierKeys mods,
                           juce::Point<float> downPos = {}, int clicks = 1) {
    const auto& src = juce::Desktop::getInstance().getMainMouseSource();
    const auto now = juce::Time::getCurrentTime();
    return juce::MouseEvent(src, pos, mods, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f,
                            &comp, &comp, now, downPos, now, clicks, false);
}

} // namespace

int main() {
    juce::ScopedJuceInitialiser_GUI init;

    auto proc = std::make_unique<OpenVirusAProcessor>();
    proc->prepareToPlay(48000.0, 128);
    pumpAudio(*proc, 4);

    auto editor = std::make_unique<OpenVirusAEditor>(*proc);
    editor->setDrawerMode(0, false);
    editor->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH);
    auto& panel = editor->panel();
    panel.setQwertyEnabled(true);

    // 1. UI layout invariants (32 knobs, 27 switches, 52 LEDs, zero overlaps/OOB).
    const auto errs = panel.verifyUiInvariants();
    check(errs.isEmpty(), "UI invariants hold (0 OOB/overlaps, 52 LEDs)");

    // 2. QWERTY map: 25 unique keys covering C3..C5 (MIDI 48..72), ',' excluded, no duplicate MIDI 60.
    {
        std::set<int> codes, notes;
        bool hasComma = false;
        for (const auto& b : virusa::ui::kQwertyMap) {
            codes.insert(b.keyCode);
            notes.insert(b.midiNote);
            if (b.keyCode == ',')
                hasComma = true;
        }
        check(codes.size() == 25, "QWERTY map has 25 unique key codes");
        check(notes.size() == 25, "QWERTY map has 25 unique MIDI notes (no duplicate 60)");
        check(*notes.begin() == 48 && *notes.rbegin() == 72, "QWERTY map spans C3 (48) to C5 (72)");
        check(!hasComma, "QWERTY map explicitly excludes ','");

        std::set<int> down;
        auto query = [&down](int c) { return down.count(c) != 0; };

        down.insert('Z');
        down.insert('Q');
        panel.syncQwertyKeys(query, juce::ModifierKeys());
        pumpAudio(*proc);
        check(isNoteBit(*proc, 48) && isNoteBit(*proc, 60), "QWERTY Z and Q trigger MIDI 48 & 60");

        // Modifier shortcut suppresses new noteOn while preserving noteOff for already-held keys.
        down.erase('Z');
        down.insert('S');
        panel.syncQwertyKeys(query, juce::ModifierKeys(juce::ModifierKeys::commandModifier));
        pumpAudio(*proc);
        check(!isNoteBit(*proc, 48), "Modifier shortcut preserves noteOff for released Z");
        check(!isNoteBit(*proc, 49), "Modifier shortcut suppresses new noteOn for S");
        check(isNoteBit(*proc, 60), "Still-held Q stays active across modifier check");

        panel.releaseAllPerformanceInputs();
        pumpAudio(*proc);
        check(!isNoteBit(*proc, 60), "releaseAllPerformanceInputs clears held Q");
    }

    // 3. Pitch wheel spring-return on mouseUp, focusLost, Esc, and ignores scroll wheel.
    {
        const auto pc = panel.pitchWheelLogicalRect().getCentre();
        panel.mouseDown(makeMouse(panel, pc, juce::ModifierKeys::leftButtonModifier, pc));
        panel.mouseDrag(makeMouse(panel, pc.translated(0.0f, -60.0f), juce::ModifierKeys::leftButtonModifier, pc));
        pumpAudio(*proc);
        check(proc->pitchBendNow.load() > 0.25f, "Pitch wheel drag deflects pitch bend up");

        panel.mouseUp(makeMouse(panel, pc.translated(0.0f, -60.0f), juce::ModifierKeys(), pc));
        pumpAudio(*proc);
        check(std::abs(proc->pitchBendNow.load()) < 0.005f, "Pitch wheel springs back to center on mouseUp");

        // focusLost spring-return
        panel.mouseDown(makeMouse(panel, pc, juce::ModifierKeys::leftButtonModifier, pc));
        panel.mouseDrag(makeMouse(panel, pc.translated(0.0f, 60.0f), juce::ModifierKeys::leftButtonModifier, pc));
        pumpAudio(*proc);
        check(proc->pitchBendNow.load() < -0.25f, "Pitch wheel drag deflects down");
        panel.focusLost(juce::Component::focusChangedDirectly);
        pumpAudio(*proc);
        check(std::abs(proc->pitchBendNow.load()) < 0.005f, "Pitch wheel springs back on focusLost");

        // Esc spring-return
        proc->uiPitchWheelNorm(0.75f);
        pumpAudio(*proc);
        panel.keyPressed(juce::KeyPress(juce::KeyPress::escapeKey));
        pumpAudio(*proc);
        check(std::abs(proc->pitchBendNow.load()) < 0.005f, "Pitch wheel resets to center on Esc");

        // Scroll wheel ignored on Pitch wheel
        juce::MouseWheelDetails wd{};
        wd.deltaY = 0.5f;
        panel.mouseWheelMove(makeMouse(panel, pc, juce::ModifierKeys(), pc), wd);
        pumpAudio(*proc);
        check(std::abs(proc->pitchBendNow.load()) < 0.005f, "Pitch wheel ignores scroll wheel");
    }

    // 4. Mod wheel latching + scroll wheel + CC 121 reset.
    {
        const auto mc = panel.modWheelLogicalRect().getCentre();
        panel.mouseDown(makeMouse(panel, mc, juce::ModifierKeys::leftButtonModifier, mc));
        panel.mouseDrag(makeMouse(panel, mc.translated(0.0f, -80.0f), juce::ModifierKeys::leftButtonModifier, mc));
        panel.mouseUp(makeMouse(panel, mc.translated(0.0f, -80.0f), juce::ModifierKeys(), mc));
        pumpAudio(*proc);
        const float latched = proc->modWheelNow.load();
        check(latched > 0.35f, "Mod wheel latches after mouseUp");

        juce::MouseWheelDetails wd{};
        wd.deltaY = 0.5f;
        panel.mouseWheelMove(makeMouse(panel, mc, juce::ModifierKeys(), mc), wd);
        pumpAudio(*proc);
        check(proc->modWheelNow.load() >= latched, "Mod wheel responds to scroll wheel");

        // CC 121 resets performance controllers
        juce::AudioBuffer<float> buf(2, 128);
        juce::MidiBuffer midi;
        midi.addEvent(juce::MidiMessage::controllerEvent(1, 121, 0), 0);
        proc->processBlock(buf, midi);
        check(std::abs(proc->modWheelNow.load()) < 0.01f, "CC 121 resets Mod wheel to 0");
    }

    // 5. Right-click / Alt-click menu contract: exact 3 items, zero padlocks, trigger guard.
    {
        juce::PopupMenu menu;
        std::vector<float> vals;
        virusa::ui::buildParamContextMenu(proc->midiCc(), editor->look(), "flt_cutoff1", menu, vals);
        check(menu.getNumItems() == 3, "Context menu has exact 3 top-level items");

        juce::PopupMenu::MenuItemIterator it(menu);
        std::vector<juce::String> labels;
        while (it.next())
            labels.push_back(it.getItem().text);
        check(labels.size() == 3 &&
              labels[0] == "Lock Param" &&
              labels[1] == "CC Assignment" &&
              labels[2] == "Value",
              "Context menu labels are exactly Lock Param / CC Assignment / Value");

        const auto kc = panel.knobLogicalCenter(16); // flt_cutoff1
        check(virusa::ui::isParamMenuTrigger(makeMouse(panel, kc, juce::ModifierKeys::rightButtonModifier, kc)),
              "Right-click triggers parameter menu");
        check(virusa::ui::isParamMenuTrigger(makeMouse(panel, kc, juce::ModifierKeys::altModifier, kc)),
              "Alt-click triggers parameter menu");
        check(!virusa::ui::isParamMenuTrigger(makeMouse(panel, kc, juce::ModifierKeys::leftButtonModifier, kc)),
              "Plain left-click does not trigger parameter menu");

        // Alt-drag must open the menu for flt_cutoff1 and never mutate the knob value.
        panel.setSuppressNativePopup(true);
        auto* pCut = proc->apvts().getParameter("flt_cutoff1");
        const float before = pCut->getValue();
        panel.mouseDown(makeMouse(panel, kc, juce::ModifierKeys::altModifier | juce::ModifierKeys::leftButtonModifier, kc));
        panel.mouseDrag(makeMouse(panel, kc.translated(0.0f, -50.0f), juce::ModifierKeys::altModifier | juce::ModifierKeys::leftButtonModifier, kc));
        panel.mouseUp(makeMouse(panel, kc.translated(0.0f, -50.0f), juce::ModifierKeys(), kc));
        panel.setSuppressNativePopup(false);
        check(panel.lastPopupParamId() == "flt_cutoff1", "Alt-click routes popup menu to flt_cutoff1");
        check(std::abs(pCut->getValue() - before) < 1e-4f, "Alt-drag does not alter knob value");
    }

    // 6. Strict 1:1 automation gesture pairing on knob drag and double-click.
    {
        auto* pCut = proc->apvts().getParameter("flt_cutoff1");
        GestureCounter gc;
        pCut->addListener(&gc);
        const auto kc = panel.knobLogicalCenter(16);
        panel.mouseDown(makeMouse(panel, kc, juce::ModifierKeys::leftButtonModifier, kc));
        panel.mouseDrag(makeMouse(panel, kc.translated(0.0f, -25.0f), juce::ModifierKeys::leftButtonModifier, kc));
        panel.mouseUp(makeMouse(panel, kc.translated(0.0f, -25.0f), juce::ModifierKeys(), kc));
        panel.mouseDoubleClick(makeMouse(panel, kc, juce::ModifierKeys::leftButtonModifier, kc, 2));
        pCut->removeListener(&gc);
        check(gc.begins == 2 && gc.ends == 2, "Knob drag + double-click pair gestures strictly 1:1");
    }

    // 7. 267-byte Single Dump SysEx round-trip preserves Page A #0 (Sound Version Number) and reserved bytes.
    {
        uint8_t src[256];
        for (int i = 0; i < 256; ++i)
            src[i] = static_cast<uint8_t>((i * 37 + 13) & 0x7F);
        src[0] = 0x05; // Page A #0 Sound Version Number
        const auto syx = virusa::params::makeSingleDumpSysex(0x01, 0x07, src);
        uint8_t bank = 0, prog = 0;
        uint8_t dst[256]{};
        const bool ok = virusa::params::parseSingleDumpSysex(syx.data(), syx.size(), bank, prog, dst);
        check(syx.size() == 267 && ok, "Single dump SysEx is 267 bytes and checksum validates");
        check(bank == 1 && prog == 7, "Single dump preserves bank & program");
        check(std::memcmp(src, dst, 256) == 0, "Single dump preserves Page A #0 and all 256 bytes verbatim");
    }

    // 8. State round-trip (APVTS + CC map + locks + prevLock == true master preservation + foreign root rejection).
    {
        auto* pRes = proc->apvts().getParameter("flt_resonance");
        auto* pMas = proc->apvts().getParameter("master_volume");
        pRes->setValueNotifyingHost(pRes->convertTo0to1(91.0f));
        pMas->setValueNotifyingHost(0.42f);
        proc->midiCc().setLocked("flt_resonance", true);

        juce::MemoryBlock state;
        proc->getStateInformation(state);

        // Mutate & enable master lock before recall.
        pRes->setValueNotifyingHost(pRes->convertTo0to1(12.0f));
        pMas->setValueNotifyingHost(0.77f);
        proc->midiCc().setLocked("flt_resonance", false);
        auto ext = proc->getExtendedSettings();
        ext.rt.lockMasterSection = true;
        ext.rt.masterVolumeDb = -6.0f;
        proc->applyExtendedSettings(ext);

        // Foreign XML root must be ignored.
        juce::MemoryBlock foreign;
        juce::XmlElement bogus("UnrelatedPluginState");
        bogus.setAttribute("bank", 3);
        juce::AudioProcessor::copyXmlToBinary(bogus, foreign);
        proc->setStateInformation(foreign.getData(), static_cast<int>(foreign.getSize()));
        check(juce::roundToInt(pRes->convertFrom0to1(pRes->getValue())) == 12,
              "Foreign XML root state is cleanly rejected");

        proc->setStateInformation(state.getData(), static_cast<int>(state.getSize()));
        check(juce::roundToInt(pRes->convertFrom0to1(pRes->getValue())) == 91,
              "State recall restores APVTS parameter flt_resonance");
        check(proc->midiCc().isLocked("flt_resonance"),
              "State recall restores Param Lock");
        check(proc->getExtendedSettings().rt.lockMasterSection &&
              std::abs(proc->getExtendedSettings().rt.masterVolumeDb - (-6.0f)) < 0.05f &&
              std::abs(pMas->getValue() - 0.77f) < 0.02f,
              "State recall preserves master section & master_volume when prevLock == true");
    }

    // 9. Teardown spring-return of Pitch wheel.
    {
        proc->uiPitchWheelNorm(0.6f);
        editor.reset();
        pumpAudio(*proc);
        check(std::abs(proc->pitchBendNow.load()) < 0.005f, "Pitch wheel resets to center on editor teardown");
    }

    std::printf("[SUMMARY] test_virusa_ui: %d passed, %d failed\n", gPass, gFail);
    return (gFail == 0) ? 0 : 1;
}
