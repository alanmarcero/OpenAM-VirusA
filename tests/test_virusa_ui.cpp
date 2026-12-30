/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"
#include "PluginProcessor.h"
#include "VirusAParams.h"
#include "VirusAPresets.h"
#include "ui/VirusALcdFont.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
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

const virusa::params::DeepParamDef* findDeepParam(const char* id) noexcept {
    for (const auto& d : virusa::params::kDeepParams) {
        if (std::strcmp(d.id, id) == 0)
            return &d;
    }
    for (const auto& c : virusa::params::kControlParams) {
        if (std::strcmp(c.id, id) == 0)
            return &c;
    }
    return nullptr;
}

int countTooltipWindows(const juce::Component& parent) noexcept {
    int count = 0;
    for (int i = 0; i < parent.getNumChildComponents(); ++i) {
        if (dynamic_cast<const juce::TooltipWindow*>(parent.getChildComponent(i)) != nullptr)
            ++count;
    }
    return count;
}

juce::TextButton* findButtonByText(juce::Component& parent, const juce::String& exact) {
    for (int i = 0; i < parent.getNumChildComponents(); ++i) {
        auto* b = dynamic_cast<juce::TextButton*>(parent.getChildComponent(i));
        if (b != nullptr && b->getButtonText() == exact)
            return b;
    }
    return nullptr;
}

juce::TextButton* findButtonByPrefix(juce::Component& parent, const juce::String& prefix) {
    for (int i = 0; i < parent.getNumChildComponents(); ++i) {
        auto* b = dynamic_cast<juce::TextButton*>(parent.getChildComponent(i));
        if (b != nullptr && b->getButtonText().startsWith(prefix))
            return b;
    }
    return nullptr;
}

template <typename CompType>
bool hasVisibleChildOfType(const juce::Component& parent) noexcept {
    for (int i = 0; i < parent.getNumChildComponents(); ++i) {
        const auto* c = dynamic_cast<const CompType*>(parent.getChildComponent(i));
        if (c != nullptr && c->isVisible())
            return true;
    }
    return false;
}

template <typename CompType, typename Pred>
CompType* findDescendant(juce::Component& root, Pred pred) {
    if (auto* c = dynamic_cast<CompType*>(&root); c != nullptr && pred(*c))
        return c;
    for (int i = 0; i < root.getNumChildComponents(); ++i) {
        if (auto* found = findDescendant<CompType>(*root.getChildComponent(i), pred))
            return found;
    }
    return nullptr;
}

class NanBpmPlayHead final : public juce::AudioPlayHead {
public:
    juce::Optional<PositionInfo> getPosition() const override {
        PositionInfo info;
        info.setBpm(std::numeric_limits<double>::quiet_NaN());
        info.setIsPlaying(true);
        return info;
    }
};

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
    check(panel.getBottom() == editor->getHeight() - virusa::ui::kFooterH,
          "Hero panel clears 20px bottom version footer");

    // Initial UNDO/REDO button enable state and empty-stack Cmd+Z.
    {
        auto* undoBtn = findButtonByText(*editor, "UNDO");
        auto* redoBtn = findButtonByText(*editor, "REDO");
        check(undoBtn != nullptr && !undoBtn->isEnabled(), "UNDO button starts disabled when stack is empty");
        check(redoBtn != nullptr && !redoBtn->isEnabled(), "REDO button starts disabled when stack is empty");
        check(!editor->keyPressed(juce::KeyPress('z', juce::ModifierKeys::commandModifier, 0)),
              "Cmd+Z returns false when undo stack is empty");
    }

    // The </> buttons step once per click.
    {
        auto* prevBtn = findButtonByText(*editor, "<");
        auto* nextBtn = findButtonByText(*editor, ">");
        check(prevBtn != nullptr && nextBtn != nullptr &&
              !prevBtn->getTooltip().containsIgnoreCase("repeat") && !nextBtn->getTooltip().containsIgnoreCase("repeat"),
              "The </> tooltips do not promise hold to repeat");
    }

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

        // Disabled QWERTY and modifier shortcuts must not be swallowed.
        panel.setQwertyEnabled(false);
        check(!panel.keyPressed(juce::KeyPress('q')), "Disabled QWERTY does not swallow 'q'");
        check(!panel.keyPressed(juce::KeyPress('z')), "Disabled QWERTY does not swallow 'z'");
        panel.setQwertyEnabled(true);
        check(panel.keyPressed(juce::KeyPress('q')), "Enabled QWERTY handles 'q'");
        check(panel.keyPressed(juce::KeyPress('i')), "Enabled QWERTY handles lowercase 'i'");
        check(!panel.keyPressed(juce::KeyPress(',')), "Enabled QWERTY does not swallow ','");
        check(!panel.keyPressed(juce::KeyPress('z', juce::ModifierKeys::commandModifier, 0)),
              "Enabled QWERTY does not swallow Cmd+Z");
        check(!panel.keyPressed(juce::KeyPress('c', juce::ModifierKeys::commandModifier, 0)),
              "Enabled QWERTY does not swallow Cmd+C");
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

    // 5. Right-click / Alt-click menu contract: Lock Param / MIDI Learn / CC Assignment / Value (+ MIDI Unlearn when assigned).
    {
        juce::PopupMenu menu;
        std::vector<float> vals;
        virusa::ui::buildParamContextMenu(proc->midiCc(), editor->look(), "flt_cutoff1", menu, vals);
        check(menu.getNumItems() == 4, "Context menu has exact 4 top-level items when unassigned");

        juce::PopupMenu::MenuItemIterator it(menu);
        std::vector<juce::String> labels;
        while (it.next())
            labels.push_back(it.getItem().text);
        check(labels.size() == 4 &&
              labels[0] == "Lock Param" &&
              labels[1] == "MIDI Learn" &&
              labels[2] == "CC Assignment" &&
              labels[3] == "Value",
              "Context menu labels are Lock Param / MIDI Learn / CC Assignment / Value");

        proc->midiCc().assignCc("flt_cutoff1", 74);
        juce::PopupMenu assignedMenu;
        std::vector<float> assignedVals;
        virusa::ui::buildParamContextMenu(proc->midiCc(), editor->look(), "flt_cutoff1", assignedMenu, assignedVals);
        juce::PopupMenu::MenuItemIterator itA(assignedMenu);
        std::vector<juce::String> assignedLabels;
        while (itA.next())
            assignedLabels.push_back(itA.getItem().text);
        check(assignedLabels.size() == 5 &&
              assignedLabels[0] == "Lock Param" &&
              assignedLabels[1] == "MIDI Learn" &&
              assignedLabels[2] == "MIDI Unlearn (CC 74)" &&
              assignedLabels[3] == "CC Assignment" &&
              assignedLabels[4] == "Value",
              "Assigned context menu includes MIDI Unlearn (CC 74)");
        proc->midiCc().assignCc("flt_cutoff1", -1);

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

        const auto pA = virusa::params::makeParamSysex(virusa::params::SysExPage::PageA, 0x40, 40, 64);
        const auto pB = virusa::params::makeParamSysex(virusa::params::SysExPage::PageB, 0x40, 12, 32);
        const auto pC = virusa::params::makeParamSysex(virusa::params::SysExPage::PageC, 0x00, 125, 2);
        auto badMfr = pA; badMfr[3] = 0x34u;
        auto badCmd = pA; badCmd[6] = 0x73u;
        auto badEnd = pA; badEnd[10] = 0x00u;
        const uint8_t cc6[3] = { 0xB0u, 6u, 64u };
        const uint8_t cc38[3] = { 0xB0u, 38u, 64u };
        const uint8_t cc98[3] = { 0xB0u, 98u, 64u };
        const uint8_t cc99[3] = { 0xB0u, 99u, 64u };
        check(virusa::params::isVirusParamChangeSysex(pA.data(), pA.size()) &&
              virusa::params::isVirusParamChangeSysex(pB.data(), pB.size()) &&
              virusa::params::isVirusParamChangeSysex(pC.data(), pC.size()) &&
              !virusa::params::isVirusParamChangeSysex(syx.data(), syx.size()) &&
              !virusa::params::isVirusParamChangeSysex(badMfr.data(), badMfr.size()) &&
              !virusa::params::isVirusParamChangeSysex(badCmd.data(), badCmd.size()) &&
              !virusa::params::isVirusParamChangeSysex(badEnd.data(), badEnd.size()) &&
              !virusa::params::isVirusParamChangeSysex(pA.data(), 10u) &&
              !virusa::params::isVirusParamChangeSysex(nullptr, 11u) &&
              !virusa::params::isVirusParamChangeSysex(cc6, 3u) &&
              !virusa::params::isVirusParamChangeSysex(cc38, 3u) &&
              !virusa::params::isVirusParamChangeSysex(cc98, 3u) &&
              !virusa::params::isVirusParamChangeSysex(cc99, 3u),
              "isVirusParamChangeSysex matches only 11-byte Page A/B/C SysEx (not dumps or CCs 6/38/98/99)");
    }

    // 8. State round-trip (APVTS + CC map + locks + prevLock == true master preservation + foreign root rejection).
    {
        auto* pRes = proc->apvts().getParameter("flt_resonance");
        auto* pMas = proc->apvts().getParameter("master_volume");
        pRes->setValueNotifyingHost(pRes->convertTo0to1(91.0f));
        pMas->setValueNotifyingHost(0.42f);
        proc->midiCc().setLocked("flt_resonance", true);
        auto* pUnison = proc->apvts().getParameter("openam_unison_on");
        pUnison->setValueNotifyingHost(1.0f);

        juce::MemoryBlock state;
        proc->getStateInformation(state);

        // Mutate & enable master lock before recall.
        pRes->setValueNotifyingHost(pRes->convertTo0to1(12.0f));
        pMas->setValueNotifyingHost(0.77f);
        pUnison->setValueNotifyingHost(0.6f);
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
        check(pUnison->getValue() == 1.0f, "Bool parameter set to a raw 0.6 returns to the saved 1 on recall");
        pUnison->setValueNotifyingHost(0.0f);
        check(proc->midiCc().isLocked("flt_resonance"),
              "State recall restores Param Lock");
        check(proc->getExtendedSettings().rt.lockMasterSection &&
              std::abs(proc->getExtendedSettings().rt.masterVolumeDb - (-6.0f)) < 0.05f &&
              std::abs(pMas->getValue() - 0.77f) < 0.02f,
              "State recall preserves master section & master_volume when prevLock == true");
    }

    // 9. Deep drawer formatting & OS 2.80 parameter metadata checks.
    {
        using virusa::params::SysExPage;
        using virusa::ui::VirusADeepDrawer;

        {
            const auto* d = findDeepParam("lfo3_dest");
            static constexpr const char* kExpected[7] = { "Osc1", "Osc1+2", "Osc2", "Pw1", "Pw1+2", "Pw2", "SyncPhase" };
            bool allMatch = (d != nullptr && d->maxVal == 6);
            for (int i = 0; i < 7 && allMatch; ++i)
                allMatch = (VirusADeepDrawer::formatParamValue(*d, i) == kExpected[i]);
            check(allMatch, "lfo3_dest labels match OS 2.80 (Osc1..SyncPhase)");
        }
        {
            const auto* dLfo = findDeepParam("lfo3_clock");
            const auto* dArp = findDeepParam("arp_clock");
            const auto* dDel = findDeepParam("delay_clock");
            check(dLfo != nullptr && dLfo->maxVal == 19 &&
                  dArp != nullptr && dArp->maxVal == 17 &&
                  dDel != nullptr && dDel->maxVal == 16 &&
                  VirusADeepDrawer::formatParamValue(*dLfo, 0) == "Off" &&
                  VirusADeepDrawer::formatParamValue(*dLfo, 16) == "3/4" &&
                  VirusADeepDrawer::formatParamValue(*dLfo, 17) == "1/1" &&
                  VirusADeepDrawer::formatParamValue(*dLfo, 19) == "4/1",
                  "Clock divisions match live OS 2.80 caps (Delay<=3/4, Arp<=1/1, LFO<=4/1)");
        }
        {
            const auto* d = findDeepParam("arp_swing");
            check(d != nullptr && !d->bipolar && d->defaultVal == 0 &&
                  VirusADeepDrawer::formatParamValue(*d, 0) == "50.0%" &&
                  VirusADeepDrawer::formatParamValue(*d, 64) == "62.6%",
                  "arp_swing is unipolar (default 0) and shows 50-75%");
        }
        {
            const auto* d = findDeepParam("flt_kt_base");
            check(d != nullptr && !d->bipolar && d->defaultVal == 36 &&
                  VirusADeepDrawer::formatParamValue(*d, 36) == "C1",
                  "flt_kt_base is unipolar (default 36, C1)");
        }
        {
            auto hostText = [&](const char* id, int v) {
                auto* p = proc->apvts().getParameter(id);
                return p != nullptr ? p->getText(p->convertTo0to1(static_cast<float>(v)), 64) : juce::String();
            };
            check(hostText("clock_tempo", 57) == "120 BPM" && hostText("lfo1_assign_dest", 24) == "Cutoff" &&
                      hostText("osc_balance", 66) == "+2" && hostText("arp_octaves", 3) == "4" &&
                      hostText("saturation_curve", 1) == "Light",
                  "Host text shows the OS 2.80 LCD values");
            check(hostText("arp_pattern", 0) == "1" && hostText("arp_pattern", 31) == "32",
                  "Arp Pattern counts from 1, as the OS 2.80 LCD does");
            // Every shown host value must parse back to the same text.
            int roundTrips = 0, rawMisses = 0, misses = 0;
            for (auto* base : proc->getParameters()) {
                auto* p = dynamic_cast<juce::AudioParameterInt*>(base);
                if (p == nullptr)
                    continue;
                const auto range = p->getRange();
                for (int v = range.getStart(); v <= range.getEnd(); ++v) {
                    const auto text = base->getText(p->convertTo0to1(static_cast<float>(v)), 64);
                    const int raw = std::clamp(text.getIntValue(), range.getStart(), range.getEnd());
                    ++roundTrips;
                    rawMisses += (base->getText(p->convertTo0to1(static_cast<float>(raw)), 64) != text) ? 1 : 0;
                    misses += (base->getText(base->getValueForText(text), 64) != text) ? 1 : 0;
                }
            }
            std::printf("VA-003 round trip: %d values, %d wrong with a raw number parse, %d wrong now\n",
                        roundTrips, rawMisses, misses);
            check(roundTrips > 0 && misses == 0, "Every shown host value parses back to the same text");
        }
        {
            const auto* d = findDeepParam("vel_volume");
            check(d != nullptr && d->page == SysExPage::PageB && d->paramIdx == 60 && d->bipolar &&
                  d->defaultVal == 100 && VirusADeepDrawer::formatParamValue(*d, 100) == "+36",
                  "vel_volume is PageB #60 bipolar (default 100 -> +36)");
        }
        {
            const auto* d = findDeepParam("input_mode");
            check(d != nullptr && d->page == SysExPage::PageA && d->paramIdx == 101 && d->maxVal == 3 &&
                  VirusADeepDrawer::formatParamValue(*d, 0) == "Off" &&
                  VirusADeepDrawer::formatParamValue(*d, 1) == "Dynamic" &&
                  VirusADeepDrawer::formatParamValue(*d, 2) == "Static" &&
                  VirusADeepDrawer::formatParamValue(*d, 3) == "ToEffects",
                  "input_mode is PageA #101 (Off/Dynamic/Static/ToEffects)");
        }
        {
            const auto* d = findDeepParam("part_output_sel");
            auto* pOut = proc->apvts().getParameter("part_output_sel");
            const int initOut = (pOut != nullptr) ? juce::roundToInt(pOut->convertFrom0to1(pOut->getValue())) : -1;
            check(d != nullptr && d->page == SysExPage::PageC && d->paramIdx == 41 && d->maxVal == 14 &&
                  d->defaultVal == 1 && (!proc->getUiSnapshot().booted || initOut == 1) &&
                  VirusADeepDrawer::formatParamValue(*d, 0) == "Out1 L" &&
                  VirusADeepDrawer::formatParamValue(*d, 1) == "Out1 L+R" &&
                  VirusADeepDrawer::formatParamValue(*d, 14) == "Aux2 R",
                  "part_output_sel is PageC #41 (Out1 L..Aux2 R, default & booted Out1 L+R)");
        }
        check(findDeepParam("osc2_fm_mode") == nullptr && proc->apvts().getParameter("osc2_fm_mode") == nullptr,
              "osc2_fm_mode is removed (ignored in OS 2.80)");
        {
            const auto* d = findDeepParam("global_led_mode");
            static constexpr const char* kLedExpected[10] = {
                "Lfo", "ExtIn", "Auto", "Output1", "Output2", "Output3", "Aux1", "Aux2", "Steal", "---"
            };
            bool ledOk = (d != nullptr && d->page == SysExPage::PageC && d->paramIdx == 125 &&
                          d->maxVal == 9 && d->defaultVal == 2);
            for (int i = 0; i < 10 && ledOk; ++i)
                ledOk = (VirusADeepDrawer::formatParamValue(*d, i) == kLedExpected[i]);
            check(ledOk, "global_led_mode is PageC #125 (0..9, default 2) with OS 2.80 ROM labels");
        }
        const auto* w1 = findDeepParam("osc1_wave_sel");
        const auto* w2 = findDeepParam("osc2_wave_sel");
        check(w1 != nullptr && w1->maxVal == 63 && w2 != nullptr && w2->maxVal == 63,
              "osc1_wave_sel and osc2_wave_sel maxVal is 63");
        check(w1 != nullptr && w2 != nullptr &&
              VirusADeepDrawer::formatParamValue(*w1, 0) == "Sin" &&
              VirusADeepDrawer::formatParamValue(*w1, 1) == "Tri" &&
              VirusADeepDrawer::formatParamValue(*w1, 2) == "3" &&
              VirusADeepDrawer::formatParamValue(*w2, 63) == "64" &&
              proc->apvts().getParameter("osc1_wave_sel")->getText(1.0f, 32) == "64",
              "Wave Select shows the OS 2.80 LCD text: Sin, Tri, 3..64");
        {
            const auto* phase = findDeepParam("osc_init_phase");
            const auto* boost = findDeepParam("analog_boost_int");
            check(phase != nullptr && boost != nullptr &&
                  VirusADeepDrawer::formatParamValue(*phase, 0) == "Off" &&
                  VirusADeepDrawer::formatParamValue(*phase, 1) == "1" &&
                  VirusADeepDrawer::formatParamValue(*boost, 0) == "Off" &&
                  VirusADeepDrawer::formatParamValue(*boost, 127) == "127",
                  "Osc Init Phase and Analog Boost show Off at 0, as the OS 2.80 LCD does");
        }
        {
            const auto* d = findDeepParam("vocoder_mode");
            check(d != nullptr &&
                  VirusADeepDrawer::formatParamValue(*d, 1) == "Osc" &&
                  VirusADeepDrawer::formatParamValue(*d, 2) == "OscHold" &&
                  VirusADeepDrawer::formatParamValue(*d, 12) == "Aux2 R",
                  "vocoder_mode uses updated OS 2.80 labels");
        }
        const auto* lfo1m = findDeepParam("lfo1_mode");
        const auto* sub = findDeepParam("sub_shape");
        const auto* pol = findDeepParam("flt1_env_pol");
        const auto* bs = findDeepParam("bender_scale");
        const auto* sm = findDeepParam("ctrl_smooth");
        check(lfo1m != nullptr && VirusADeepDrawer::formatParamValue(*lfo1m, 0) == "Poly" &&
              VirusADeepDrawer::formatParamValue(*lfo1m, 1) == "Mono" &&
              sub != nullptr && VirusADeepDrawer::formatParamValue(*sub, 0) == "Square" &&
              VirusADeepDrawer::formatParamValue(*sub, 1) == "Triangle" &&
              pol != nullptr && VirusADeepDrawer::formatParamValue(*pol, 0) == "Neg" &&
              VirusADeepDrawer::formatParamValue(*pol, 1) == "Pos" &&
              bs != nullptr && VirusADeepDrawer::formatParamValue(*bs, 0) == "Lin" &&
              VirusADeepDrawer::formatParamValue(*bs, 1) == "Exp" &&
              sm != nullptr && VirusADeepDrawer::formatParamValue(*sm, 3) == "Note",
              "Drawer enum labels format OS 2.80 binary/smooth params accurately");

        // Tab switch mid-drag ends active parameter gesture cleanly (1:1 pairing).
        editor->setDrawerMode(1, false);
        editor->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH + virusa::ui::kDrawerH);
        check(editor->deepDrawer().getBottom() == editor->getHeight() - virusa::ui::kFooterH,
              "Deep drawer clears 20px bottom version footer");
        auto& deep = editor->deepDrawer();
        deep.setActiveTab(0);
        GestureCounter gc;
        if (auto* pWave = proc->apvts().getParameter("osc1_wave_sel")) {
            pWave->addListener(&gc);
            const juce::Point<float> cell0(190.0f, 92.0f);
            deep.mouseDown(makeMouse(deep, cell0, juce::ModifierKeys::leftButtonModifier, cell0));
            deep.setActiveTab(1);
            deep.mouseUp(makeMouse(deep, cell0, juce::ModifierKeys(), cell0));
            pWave->removeListener(&gc);
        }
        check(gc.begins == 1 && gc.ends == 1, "Deep drawer tab switch during drag pairs gesture 1:1");
        deep.setActiveTab(0);
        editor->setDrawerMode(2, false);
        check(editor->siliconDrawer().getBottom() == editor->getHeight() - virusa::ui::kFooterH,
              "Silicon drawer clears 20px bottom version footer");
        editor->setDrawerMode(0, false);
        editor->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH);
    }

    // 10. TooltipWindow, panel tooltips, theme, bank pill, Undo/Redo, overlay guard & repeated toasts.
    {
        check(countTooltipWindows(*editor) == 1, "Editor owns one TooltipWindow when tooltipsEnabled is true");
        auto ext = proc->getExtendedSettings();
        ext.tooltipsEnabled = false;
        editor->applyUiPreferences(ext);
        check(countTooltipWindows(*editor) == 0, "Disabling tooltipsEnabled removes TooltipWindow");
        ext.tooltipsEnabled = true;
        ext.theme = suite::UiTheme::HighContrast;
        editor->applyUiPreferences(ext);
        check(countTooltipWindows(*editor) == 1, "Re-enabling tooltipsEnabled restores TooltipWindow");
        ext.theme = suite::UiTheme::Original;
        editor->applyUiPreferences(ext);

        ext.reducedMotion = true;
        editor->applyUiPreferences(ext);
        check(panel.reducedMotion(), "applyUiPreferences forwards reducedMotion=true to panel");
        ext.reducedMotion = false;
        editor->applyUiPreferences(ext);
        check(!panel.reducedMotion() &&
              virusa::ui::VirusAPanel::effectiveLfoLed(0.1f, true) == 0.0f &&
              std::abs(virusa::ui::VirusAPanel::effectiveLfoLed(0.5f, true) - 0.85f) < 1e-5f &&
              std::abs(virusa::ui::VirusAPanel::effectiveLfoLed(0.42f, false) - 0.42f) < 1e-5f,
              "reducedMotion resets cleanly and effectiveLfoLed quantizes PWM only when enabled");

        const auto kc = panel.knobLogicalCenter(16); // flt_cutoff1
        panel.mouseMove(makeMouse(panel, kc, juce::ModifierKeys(), kc));
        check(panel.getTooltip().containsIgnoreCase("Cutoff"), "Panel tooltip reports hovered knob name");
        panel.mouseExit(makeMouse(panel, {}, juce::ModifierKeys()));
        check(panel.getTooltip().isEmpty(), "Panel tooltip clears on mouseExit");

        if (proc->getUiSnapshot().booted) {
            auto* pill = findButtonByPrefix(*editor, "[");
            check(pill != nullptr, "Patch pill button is present when booted");
            if (pill != nullptr) {
                proc->currentBank.store(1, std::memory_order_relaxed);
                editor->setDrawerMode(0, false);
                check(pill->getButtonText().startsWith("[B"),
                      "Bank change without program change updates patch pill");
                proc->currentBank.store(0, std::memory_order_relaxed);
                editor->setDrawerMode(0, false);
            }
        }

        proc->mutateCurrentPatch(1.0f);
        check(proc->canUndo(), "mutateCurrentPatch enables undo");
        check(editor->keyPressed(juce::KeyPress('z', juce::ModifierKeys::commandModifier, 0)),
              "Cmd+Z performs undo on editor");
        check(proc->canRedo(), "Cmd+Z enables redo");
        check(editor->keyPressed(juce::KeyPress('z', juce::ModifierKeys::commandModifier | juce::ModifierKeys::shiftModifier, 0)),
              "Cmd+Shift+Z performs redo on editor");
        check(proc->canUndo() && !proc->canRedo(), "Cmd+Shift+Z restores undo/redo state");

        auto* pill = findButtonByPrefix(*editor, "[");
        check(pill != nullptr, "Patch pill button is present before opening browser overlay");
        if (pill != nullptr) {
            if (pill->onClick != nullptr)
                pill->onClick();
            check(hasVisibleChildOfType<suite::PatchBrowserComponent>(*editor),
                  "Patch pill opens PatchBrowserComponent overlay");
            check(!editor->keyPressed(juce::KeyPress('z', juce::ModifierKeys::commandModifier, 0)),
                  "Cmd+Z is blocked while PatchBrowserComponent overlay is open");
            check(!proc->canRedo(), "Overlay guard preserves undo stack");
            check(editor->keyPressed(juce::KeyPress(juce::KeyPress::escapeKey)),
                  "Esc closes visible PatchBrowserComponent overlay");
            check(!hasVisibleChildOfType<suite::PatchBrowserComponent>(*editor),
                  "PatchBrowserComponent is hidden after Esc");
        }

        proc->setToastMessage("Copied patch to clipboard");
        const auto t1 = juce::String(proc->getUiSnapshot().statusToast);
        proc->setToastMessage("");
        const auto t2 = juce::String(proc->getUiSnapshot().statusToast);
        proc->setToastMessage("Copied patch to clipboard");
        const auto t3 = juce::String(proc->getUiSnapshot().statusToast);
        proc->setToastMessage("");
        check(t1 == "Copied patch to clipboard" && t2.isEmpty() && t3 == "Copied patch to clipboard",
              "Repeated identical toasts re-display after clearing");
    }

    // SysEx import toast counts only the dumps stored to RAM A/B (a ROM C dump is not stored).
    {
        auto ip = std::make_unique<OpenVirusAProcessor>();
        const std::array<uint8_t, 256> patch{};
        auto syx = virusa::params::makeSingleDumpSysex(3u, 0u, patch.data());
        const auto ramDump = virusa::params::makeSingleDumpSysex(1u, 5u, patch.data());
        syx.insert(syx.end(), ramDump.begin(), ramDump.end());
        const auto tmpSyx = juce::File::getSpecialLocation(juce::File::tempDirectory)
                                .getChildFile("openam_virusa_import_count_" +
                                              juce::String(juce::Random::getSystemRandom().nextInt64()) + ".syx");
        tmpSyx.replaceWithData(syx.data(), syx.size());
        check(ip->importSysexFromFile(tmpSyx) &&
                  juce::String(ip->getUiSnapshot().statusToast) == "Imported 2 patch(es) (1 to RAM)",
              "SysEx import toast reports the RAM count");
        (void)tmpSyx.deleteFile();
    }

    // 11. Teardown spring-return of Pitch wheel and restored-size clamping.
    {
        proc->uiPitchWheelNorm(0.6f);
        editor.reset();
        pumpAudio(*proc);
        check(std::abs(proc->pitchBendNow.load()) < 0.005f, "Pitch wheel resets to center on editor teardown");

        proc->setSavedEditorSize(9999, 9999);
        auto clampedEd = std::make_unique<OpenVirusAEditor>(*proc);
        check(clampedEd->getWidth() <= 2760, "Restored editor width is clamped to maximum 2760");
        if (const auto* disp = juce::Desktop::getInstance().getDisplays().getPrimaryDisplay()) {
            const auto area = disp->userArea;
            if (area.getWidth() > 0 && area.getHeight() > 0) {
                check(clampedEd->getWidth() <= std::max(920, area.getWidth()) &&
                      clampedEd->getHeight() <= std::max(380, area.getHeight()),
                      "Restored editor size is clamped to primary display userArea");
            }
        }
        clampedEd.reset();
    }

    // 12. Safe user-bank path validation (rejects traversal/symlinks/invalid IDs; accepts valid CRUD).
    {
        const auto tmpRoot = juce::File::getSpecialLocation(juce::File::tempDirectory)
                                 .getChildFile("openam_virusa_bank_test_" + juce::String(juce::Random::getSystemRandom().nextInt64()));
        const auto outsideDir = tmpRoot.getChildFile("outside");
        const auto banksRoot = tmpRoot.getChildFile("UserBanks");
        (void)outsideDir.createDirectory();
        (void)banksRoot.createDirectory();
        proc->setUserBanksRootForTesting(banksRoot);

        check(!proc->createUserPatchBank("../escape"), "createUserPatchBank rejects '..' traversal");
        check(!proc->createUserPatchBank("a/b"), "createUserPatchBank rejects '/'");
        check(!proc->createUserPatchBank("a\\b"), "createUserPatchBank rejects '\\\\'");
        check(!proc->saveCurrentPatchToUserBank("P", "ram_a", "Lead"), "saveCurrentPatchToUserBank rejects non-user bankId");
        check(!proc->saveCurrentPatchToUserBank("P", "user_", "Lead"), "saveCurrentPatchToUserBank rejects empty user bankId");
        check(!proc->saveCurrentPatchToUserBank("P", "user_.", "Lead"), "saveCurrentPatchToUserBank rejects '.' bankId");
        check(!proc->saveCurrentPatchToUserBank("P", "user_..", "Lead"), "saveCurrentPatchToUserBank rejects '..' bankId");
        check(!proc->saveCurrentPatchToUserBank("P", "user_../outside", "Lead"), "saveCurrentPatchToUserBank rejects traversal bankId");
        check(!proc->saveCurrentPatchToUserBank("../evil", "user_Valid", "Lead"), "saveCurrentPatchToUserBank rejects traversal patch name");
        check(!proc->saveCurrentPatchToUserBank("sub/evil", "user_Valid", "Lead"), "saveCurrentPatchToUserBank rejects slash in patch name");

        const auto symBank = banksRoot.getChildFile("SymEscape");
        if (outsideDir.createSymbolicLink(symBank, true)) {
            check(!proc->saveCurrentPatchToUserBank("P", "user_SymEscape", "Lead"),
                  "saveCurrentPatchToUserBank rejects symlinked user bank directory");
            check(!proc->deleteUserPatchBank("user_SymEscape"),
                  "deleteUserPatchBank rejects symlinked user bank directory");
            check(outsideDir.isDirectory(), "Symlink rejection leaves outside directory intact");
        }

        const bool created = proc->createUserPatchBank("ValidBank");
        const bool saved = proc->saveCurrentPatchToUserBank("WarmLead", "user_ValidBank", "Lead");

        // exportPatchPackZip: user bank (ignoring symlinked .syx), empty/traversal rejection, hardware bank, symlink target
        const auto outsideSyx = outsideDir.getChildFile("Secret.syx");
        outsideSyx.replaceWithData("secret", 6);
        const auto symSyx = banksRoot.getChildFile("ValidBank").getChildFile("Secret.syx");
        (void)outsideSyx.createSymbolicLink(symSyx, true);
        const auto userZip = tmpRoot.getChildFile("valid_bank.zip");
        const bool userZipOk = proc->exportPatchPackZip(userZip, "user_ValidBank");
        juce::ZipFile zUser(userZip);
        check(userZipOk && zUser.getNumEntries() == 1 &&
                  zUser.getEntry(0)->filename == "WarmLead.syx",
              "exportPatchPackZip archives selected user_* bank .syx files and skips symlinked .syx");
        symSyx.deleteFile();
        (void)proc->createUserPatchBank("EmptyBank");
        check(!proc->exportPatchPackZip(tmpRoot.getChildFile("empty.zip"), "user_EmptyBank"),
              "exportPatchPackZip rejects empty user_* bank");
        check(!proc->exportPatchPackZip(tmpRoot.getChildFile("trav.zip"), "user_../outside"),
              "exportPatchPackZip rejects traversal user_* bankId");
        check(proc->deleteUserPatchBank("user_EmptyBank"), "deleteUserPatchBank removes EmptyBank");
        const auto hwZip = tmpRoot.getChildFile("hw_bank.zip");
        const bool hwZipOk = proc->exportPatchPackZip(hwZip);
        if (proc->getUiSnapshot().booted) {
            juce::ZipFile zHw(hwZip);
            check(hwZipOk && zHw.getNumEntries() == 1 &&
                      zHw.getEntry(0)->filename == "OpenAM-VirusA-Bank.syx",
                  "exportPatchPackZip exports active hardware bank when bankId is omitted");
        }
        if (!proc->getUiSnapshot().booted) {
            check(!hwZipOk, "exportPatchPackZip rejects hardware bank export cleanly when no ROM is loaded");
        }
        check(!proc->exportPatchPackZip(juce::File()) && !proc->exportPatchPackZip(tmpRoot),
              "exportPatchPackZip rejects empty and directory targets");
        const auto outsideZip = outsideDir.getChildFile("keep.zip");
        outsideZip.replaceWithText("keep");
        const auto symZip = tmpRoot.getChildFile("link.zip");
        if (outsideZip.createSymbolicLink(symZip, true)) {
            check(!proc->exportPatchPackZip(symZip) && outsideZip.loadFileAsString() == "keep",
                  "exportPatchPackZip rejects symlink target without overwriting destination");
            symZip.deleteFile();
        }

        const bool badRename = proc->renameUserPatchBank("user_ValidBank", "../nope");
        const bool renamed = proc->renameUserPatchBank("user_ValidBank", "RenamedBank");
        const bool duped = proc->duplicateUserPatchBank("user_RenamedBank");
        const bool del1 = proc->deleteUserPatchBank("user_RenamedBank");
        const bool del2 = proc->deleteUserPatchBank("user_RenamedBank Copy");
        check(created && saved && !badRename && renamed && duped && del1 && del2,
              "Valid user-bank create/save/rename/duplicate/delete succeed under isolated root");

        (void)tmpRoot.deleteRecursively();
    }

    // Bundled Alan M preset banks: 128/128 valid 267-byte Single dumps, ordering, and read-only guards.
    {
        auto verifyBundledSyx = [](const char* data, int size, uint8_t expectedBank) {
            if (data == nullptr || size != 128 * 267)
                return false;
            const auto* bytes = reinterpret_cast<const uint8_t*>(data);
            for (int slot = 0; slot < 128; ++slot) {
                uint8_t bank = 0;
                uint8_t prog = 0;
                uint8_t patch[256]{};
                if (!virusa::params::parseSingleDumpSysex(bytes + static_cast<size_t>(slot) * 267u,
                                                          267u, bank, prog, patch)) {
                    return false;
                }
                if (bank != expectedBank || prog != static_cast<uint8_t>(slot) || patch[0] != 2u)
                    return false;
            }
            return true;
        };
        check(verifyBundledSyx(virusapresets::Alan_M_VirusA_Bank_A_AllStars_syx,
                               virusapresets::Alan_M_VirusA_Bank_A_AllStars_syxSize, 1u),
              "Bundled Alan M: All-Stars .syx parses 128/128 valid 267-byte Single dumps (bank=1, A[0]=2)");
        check(verifyBundledSyx(virusapresets::Alan_M_VirusA_Bank_B_Phatty_TI_syx,
                               virusapresets::Alan_M_VirusA_Bank_B_Phatty_TI_syxSize, 2u),
              "Bundled Alan M: Phatty + TI .syx parses 128/128 valid 267-byte Single dumps (bank=2, A[0]=2)");
        auto bundledName = [](const char* raw, int slot) {
            return juce::String(raw + static_cast<size_t>(slot) * 267u + 249u, 10);
        };
        check(bundledName(virusapresets::Alan_M_VirusA_Bank_A_AllStars_syx, 11) == "LD Accent " &&
                  bundledName(virusapresets::Alan_M_VirusA_Bank_B_Phatty_TI_syx, 28) == "BA Mini Rs" &&
                  bundledName(virusapresets::Alan_M_VirusA_Bank_B_Phatty_TI_syx, 109) == "LD Accent ",
              "Bundled presets A011 / B028 / B109 are named LD Accent / BA Mini Rs / LD Accent");

        const auto tmpDb = juce::File::getSpecialLocation(juce::File::tempDirectory)
                               .getChildFile("openam_virusa_presets_db_" +
                                             juce::String(juce::Random::getSystemRandom().nextInt64()) + ".json");
        proc->patchManager().setDatabaseFile(tmpDb);
        proc->rebuildPatchManagerBanks();
        proc->rebuildPatchManagerBanks();
        const auto& banks = proc->patchManager().banks();
        const bool headerOk = banks.size() >= 2 &&
                              banks[0].id == "alan_m_all_stars" && banks[0].name == "Alan M: All-Stars" &&
                              banks[0].kind == suite::BankKind::Factory && banks[0].readOnly &&
                              banks[0].patches.size() == 128u &&
                              banks[0].patches[0].sourceFile == juce::File() && banks[0].patches[0].readOnly &&
                              banks[0].patches[0].name == "BA Air4Lfe" && banks[0].patches[0].nativeCategory == "Bass" &&
                              banks[1].id == "alan_m_phatty_ti" && banks[1].name == "Alan M: Phatty + TI" &&
                              banks[1].kind == suite::BankKind::Factory && banks[1].readOnly &&
                              banks[1].patches.size() == 128u &&
                              banks[1].patches[0].sourceFile == juce::File() && banks[1].patches[0].readOnly &&
                              banks[1].patches[0].name == "BA AlwMini" && banks[1].patches[0].nativeCategory == "Bass";
        const bool orderOk = !proc->getUiSnapshot().booted ||
                             (banks.size() >= 7 && banks[2].id == "ram_a" && banks[3].id == "ram_b" &&
                              banks[4].id == "rom_c" && banks[5].id == "rom_d" && banks[6].id == "multi");
        check(headerOk && orderOk,
              "Bundled Alan M banks appear first as read-only 128-patch banks and survive rebuildPatchManagerBanks");

        auto rejectsMutations = [&proc](const char* id) {
            return !proc->saveCurrentPatchToUserBank("X", id, "Bass") &&
                   !proc->renameUserPatchBank(id, "Renamed") &&
                   !proc->duplicateUserPatchBank(id) &&
                   !proc->deleteUserPatchBank(id);
        };
        suite::PatchRecord badSlotLo;
        badSlotLo.bankId = "alan_m_all_stars";
        badSlotLo.bankIndex = -2;
        badSlotLo.slotIndex = -1;
        suite::PatchRecord badSlotHi = badSlotLo;
        badSlotHi.slotIndex = 128;
        check(rejectsMutations("alan_m_all_stars") && rejectsMutations("alan_m_phatty_ti") &&
                  !proc->loadPatchRecord(badSlotLo) && !proc->loadPatchRecord(badSlotHi),
              "Bundled Alan M banks reject user-bank mutations and out-of-range slot loads");

        // Verify Analog Unison Ensemble APVTS parameters & DSP stage
        {
            auto* uniOn = proc->apvts().getParameter("openam_unison_on");
            auto* uniMod = proc->apvts().getParameter("openam_unison_model");
            auto* uniV = proc->apvts().getParameter("openam_unison_voices");
            auto* uniD = proc->apvts().getParameter("openam_unison_detune");
            auto* uniS = proc->apvts().getParameter("openam_unison_spread");
            suite::AnalogUnisonEnsemble ens;
            ens.prepare(48000.0);
            std::array<float, 256> tL{}, tR{};
            for (size_t i = 0; i < 256; ++i) {
                const float s = 0.3f * std::sin(float(i) * 0.14f);
                tL[i] = s;
                tR[i] = s;
            }
            suite::AnalogUnisonEnsemble::Params up;
            up.enabled = true;
            up.model = 1;
            up.voices = 6;
            up.detuneCents = 16.0f;
            up.spread = 0.80f;
            ens.process(tL.data(), tR.data(), 256, up);
            float diff = 0.0f;
            for (size_t i = 0; i < 256; ++i)
                diff = std::max(diff, std::abs(tL[i] - tR[i]));
            check(uniOn && uniMod && uniV && uniD && uniS && diff > 1e-3f,
                  "Analog Unison Ensemble APVTS parameters and stereo DSP verified");

            if (proc->getUiSnapshot().booted) {
                OpenVirusAProcessor relProc;
                relProc.setPlayConfigDetails(0, 2, 48000.0, 480);
                relProc.prepareToPlay(48000.0, 480);
                if (auto* uOn = relProc.apvts().getParameter("openam_unison_on"))
                    uOn->setValueNotifyingHost(1.0f);
                if (auto* uVoices = relProc.apvts().getParameter("openam_unison_voices"))
                    uVoices->setValueNotifyingHost(uVoices->convertTo0to1(6.0f));

                juce::AudioBuffer<float> win(relProc.getTotalNumOutputChannels(), 480);
                auto stepWin = [&](juce::MidiBuffer& midi, float* outPeak) {
                    win.clear();
                    relProc.processBlock(win, midi);
                    midi.clear();
                    if (outPeak != nullptr)
                        *outPeak = std::max(*outPeak, std::max(win.getMagnitude(0, 0, 480), win.getMagnitude(1, 0, 480)));
                    const float rL = win.getRMSLevel(0, 0, 480);
                    const float rR = win.getRMSLevel(1, 0, 480);
                    return std::sqrt(0.5f * (rL * rL + rR * rR));
                };

                juce::MidiBuffer midi;
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 32, 0), 0);
                midi.addEvent(juce::MidiMessage::programChange(1, 127), 0);
                std::vector<float> pcSettle(25);
                std::generate(pcSettle.begin(), pcSettle.end(), [&] { return stepWin(midi, nullptr); });

                midi.addEvent(juce::MidiMessage::controllerEvent(1, 113, 0), 0);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 40, 127), 0);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 54, 127), 0);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 56, 64), 0);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 61, 127), 0);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 63, 64), 0);
                std::vector<float> ccSettle(10);
                std::generate(ccSettle.begin(), ccSettle.end(), [&] { return stepWin(midi, nullptr); });

                midi.addEvent(juce::MidiMessage::noteOn(1, 60, juce::uint8(100)), 0);
                std::vector<float> holdRms(50);
                std::generate(holdRms.begin(), holdRms.end(), [&] { return stepWin(midi, nullptr); });
                const float sustainRms = 0.25f * (holdRms[46] + holdRms[47] + holdRms[48] + holdRms[49]);

                midi.addEvent(juce::MidiMessage::noteOff(1, 60), 0);
                std::vector<float> relRms(400);
                int winIdx = 0;
                float tailPeak = 0.0f;
                std::generate(relRms.begin(), relRms.end(), [&] {
                    float* pkPtr = (winIdx >= 380) ? &tailPeak : nullptr;
                    ++winIdx;
                    return stepWin(midi, pkPtr);
                });

                auto toDb = [sustainRms](float rms) {
                    return 20.0f * std::log10(std::max(rms, 1.0e-9f) / std::max(sustainRms, 1.0e-9f));
                };
                const int deepTailWins = static_cast<int>(std::count_if(relRms.begin(), relRms.end(), [&](float rms) {
                    const float db = toDb(rms);
                    return db >= -80.0f && db <= -55.0f;
                }));
                const bool hasCliff = std::adjacent_find(relRms.begin(), relRms.end(), [&](float prev, float next) {
                    const float prevDb = toDb(prev);
                    const float dropDb = prevDb - toDb(next);
                    if (prevDb > -38.0f && next < 1.0e-4f) return true;
                    return prevDb > -75.0f && dropDb > 12.0f;
                }) != relRms.end();
                check(sustainRms > 0.01f && !hasCliff && deepTailWins >= 20 && tailPeak < 1.0e-4f,
                      "A127 dry saw + 6v AnalogUnisonEnsemble release fades smoothly through -55..-80 dB to silence");
            }
        }
        (void)tmpDb.deleteFile();
    }

    // 13. Snapshot ROM CRC32, ExtendedSettingsDialog scroll/zero-latency sync, and NaN host BPM guard.
    {
        const auto snap = proc->getUiSnapshot();
        check(!snap.romOfficial || snap.romCrc32 == 0x087cd808u,
              "UiSnapshotPod exposes official OS 2.80 ROM CRC32");

        suite::ExtendedSettings extInit;
        check(extInit.rt.midiOutEnabled && extInit.rt.nrpnEnabled && !extInit.reducedMotion,
              "ExtendedSettings defaults midiOutEnabled=true, nrpnEnabled=true, reducedMotion=false");
        {
            suite::ExtendedSettings srcExt;
            srcExt.rt.midiOutEnabled = false;
            srcExt.rt.nrpnEnabled = false;
            srcExt.reducedMotion = true;
            auto xml = srcExt.toXml();
            suite::ExtendedSettings dstExt;
            dstExt.fromXml(xml.get());
            check(xml != nullptr &&
                  xml->hasAttribute("midiOutEnabled") &&
                  xml->hasAttribute("nrpnEnabled") &&
                  xml->hasAttribute("reducedMotion") &&
                  !dstExt.rt.midiOutEnabled && !dstExt.rt.nrpnEnabled && dstExt.reducedMotion,
                  "ExtendedSettings XML round-trips midiOutEnabled, nrpnEnabled, and reducedMotion");
        }
        extInit.rt.zeroLatencyMode = true;
        extInit.rt.limiterMode = static_cast<int>(suite::SafetyLimiter::Mode::Lookahead);
        suite::ExtendedSettings latest = extInit;
        suite::ExtendedSettingsDialog::Callbacks cb;
        cb.onSettingsChanged = [&latest](const suite::ExtendedSettings& next) { latest = next; };
        suite::ExtendedSettingsDialog dlg(extInit, nullptr, nullptr, {}, std::move(cb), "OpenAM-VirusA");
        dlg.setSize(848, 318);

        auto* tabs = findDescendant<juce::TabbedComponent>(dlg, [](const juce::TabbedComponent&) { return true; });
        {
            // Every file type the Guide tab names is one the editor accepts on drop.
            auto* guidePage = (tabs != nullptr) ? tabs->getTabContentComponent(tabs->getTabNames().indexOf("Guide")) : nullptr;
            auto* guideText = (guidePage != nullptr)
                                  ? findDescendant<juce::TextEditor>(*guidePage, [](const juce::TextEditor&) { return true; })
                                  : nullptr;
            OpenVirusAEditor dropEd(*proc);
            juce::StringArray words;
            words.addTokens(guideText != nullptr ? guideText->getText() : juce::String(), " ,\n", "");
            int listed = 0;
            bool allAccepted = true;
            for (const auto& w : words) {
                if (!w.startsWithChar('.') || w.length() < 2)
                    continue;
                ++listed;
                allAccepted = allAccepted && dropEd.isInterestedInFileDrag(juce::StringArray("patch" + w));
            }
            check(listed >= 3 && allAccepted, "Guide tab lists only file types the editor accepts on drop");
        }
        auto* vp = (tabs != nullptr) ? dynamic_cast<juce::Viewport*>(tabs->getTabContentComponent(0)) : nullptr;
        auto* viewed = (vp != nullptr) ? vp->getViewedComponent() : nullptr;
        int maxChildBottom = 0;
        if (viewed != nullptr) {
            for (int i = 0; i < viewed->getNumChildComponents(); ++i)
                maxChildBottom = std::max(maxChildBottom, viewed->getChildComponent(i)->getBottom());
        }
        check(vp != nullptr && viewed != nullptr && viewed->getHeight() >= 170 && viewed->getHeight() >= maxChildBottom,
              "Audio & Latency tab wraps controls in a Viewport sized to fit all children");

        auto* zlToggle = findDescendant<juce::ToggleButton>(dlg, [](const juce::ToggleButton& b) {
            return b.getButtonText().startsWith("Zero-Latency Mode");
        });
        auto* limCombo = findDescendant<juce::ComboBox>(dlg, [](const juce::ComboBox& c) {
            return c.getNumItems() == 4 && c.getItemText(3).startsWith("Lookahead");
        });
        check(zlToggle != nullptr && limCombo != nullptr,
              "Zero-Latency toggle and Safety Limiter combo exist in Audio tab");
        if (zlToggle != nullptr && limCombo != nullptr) {
            const int brickwallId = static_cast<int>(suite::SafetyLimiter::Mode::Brickwall) + 1;
            const int lookaheadId = static_cast<int>(suite::SafetyLimiter::Mode::Lookahead) + 1;
            check(limCombo->getSelectedId() == brickwallId,
                  "Safety Limiter combo initializes to Brickwall when Zero-Latency Mode is ON");
            limCombo->setSelectedId(lookaheadId, juce::sendNotificationSync);
            check(!latest.rt.zeroLatencyMode && !zlToggle->getToggleState() &&
                  latest.rt.limiterMode == static_cast<int>(suite::SafetyLimiter::Mode::Lookahead),
                  "Selecting Lookahead disables Zero-Latency Mode");
            zlToggle->setToggleState(true, juce::dontSendNotification);
            if (zlToggle->onClick != nullptr)
                zlToggle->onClick();
            check(latest.rt.zeroLatencyMode && limCombo->getSelectedId() == brickwallId &&
                  latest.rt.limiterMode == static_cast<int>(suite::SafetyLimiter::Mode::Brickwall),
                  "Enabling Zero-Latency Mode switches Lookahead back to Brickwall");
        }

        if (tabs != nullptr) {
            auto hasTogglePrefix = [](juce::Component* root, const juce::String& prefix) {
                if (root == nullptr) return false;
                return findDescendant<juce::ToggleButton>(*root, [&](const juce::ToggleButton& b) {
                    return b.getButtonText().startsWith(prefix);
                }) != nullptr;
            };
            auto hasLabelSubstr = [](juce::Component* root, const juce::String& needle) {
                if (root == nullptr) return false;
                return findDescendant<juce::Label>(*root, [&](const juce::Label& l) {
                    return l.getText().containsIgnoreCase(needle);
                }) != nullptr;
            };
            auto hasLabelExact = [](juce::Component* root, const juce::String& exact) {
                if (root == nullptr) return false;
                return findDescendant<juce::Label>(*root, [&](const juce::Label& l) {
                    return l.getText() == exact;
                }) != nullptr;
            };
            auto* midiTab = tabs->getTabContentComponent(1);
            auto* tuningTab = tabs->getTabContentComponent(2);
            auto* ifaceTab = tabs->getTabContentComponent(3);
            check(hasTogglePrefix(midiTab, "Enable MIDI Out") &&
                  hasTogglePrefix(midiTab, "Enable Virus SysEx Parameter Input"),
                  "MIDI & CC tab exposes MIDI Out and Virus SysEx Parameter Input toggles");
            check(hasLabelSubstr(tuningTab, "MTS-ESP") && hasLabelSubstr(tuningTab, "status-only"),
                  "Tuning & Voice tab labels MTS-ESP as status-only");
            check(hasTogglePrefix(ifaceTab, "Reduced Motion"),
                  "Interface & HW tab exposes Reduced Motion toggle");

            static constexpr const char* kHiddenToggles[] = {
                "CPU Multicore Processing", "OpenGL UI Acceleration",
                "Authentic Hardware DAC Character", "Enable MPE",
                "Show On-Screen Keyboard", "Show Docked Bottom Hover Parameter Bar"
            };
            static constexpr const char* kHiddenLabels[] = {
                "HW Safety Buffer:", "Realtime Quality:", "Offline Render Quality:",
                "Pitch Bend Override:", "Master A4 (Hz):", "Assignable Macros (1-8):"
            };
            bool noneHiddenShown = true;
            for (int t = 0; t < tabs->getNumTabs() && noneHiddenShown; ++t) {
                auto* page = tabs->getTabContentComponent(t);
                for (const char* txt : kHiddenToggles) {
                    if (hasTogglePrefix(page, txt)) noneHiddenShown = false;
                }
                for (const char* txt : kHiddenLabels) {
                    if (hasLabelExact(page, txt)) noneHiddenShown = false;
                }
            }
            check(noneHiddenShown, "ExtendedSettingsDialog hides all unwired controls across every tab");

            auto* saveBtn = (midiTab != nullptr) ? findDescendant<juce::TextButton>(*midiTab, [](const juce::TextButton& b) {
                return b.getButtonText() == "Save CC Profile";
            }) : nullptr;
            auto* loadBtn = (midiTab != nullptr) ? findDescendant<juce::TextButton>(*midiTab, [](const juce::TextButton& b) {
                return b.getButtonText() == "Load CC Profile";
            }) : nullptr;
            check(saveBtn != nullptr && !saveBtn->isEnabled() && loadBtn != nullptr && !loadBtn->isEnabled(),
                  "Save/Load CC Profile buttons are disabled when callbacks are unset");
        }

        // Save/Load CC Profile round-trip (.oamcc) and wired dialog button/summary state.
        {
            const juce::File tmpProfile = juce::File::getSpecialLocation(juce::File::tempDirectory)
                .getChildFile("openam_virusa_test_cc_profile.oamcc");
            tmpProfile.deleteFile();
            proc->midiCc().assignCc("flt_cutoff1", 74);
            const bool saved = proc->midiCc().saveProfile(tmpProfile) && tmpProfile.existsAsFile();
            proc->midiCc().assignCc("flt_cutoff1", -1);
            const bool cleared = (proc->midiCc().assignment("flt_cutoff1") == -1);
            const bool loaded = proc->midiCc().loadProfile(tmpProfile) &&
                                (proc->midiCc().assignment("flt_cutoff1") == 74);
            suite::ExtendedSettingsDialog::Callbacks wiredCb;
            wiredCb.onSaveCcProfile = [](const juce::File&) {};
            wiredCb.onLoadCcProfile = [](const juce::File&) {};
            suite::ExtendedSettingsDialog wiredDlg(extInit, &proc->midiCc(), nullptr, {}, std::move(wiredCb), "OpenAM-VirusA");
            wiredDlg.setSize(848, 318);
            auto* wTabs = findDescendant<juce::TabbedComponent>(wiredDlg, [](const juce::TabbedComponent&) { return true; });
            auto* wMidi = (wTabs != nullptr) ? wTabs->getTabContentComponent(1) : nullptr;
            auto* wSave = (wMidi != nullptr) ? findDescendant<juce::TextButton>(*wMidi, [](const juce::TextButton& b) {
                return b.getButtonText() == "Save CC Profile";
            }) : nullptr;
            auto* wLoad = (wMidi != nullptr) ? findDescendant<juce::TextButton>(*wMidi, [](const juce::TextButton& b) {
                return b.getButtonText() == "Load CC Profile";
            }) : nullptr;
            const bool summaryShows = (wMidi != nullptr) && findDescendant<juce::Label>(*wMidi, [](const juce::Label& l) {
                return l.getText().contains("CC 74");
            }) != nullptr;
            proc->midiCc().assignCc("flt_cutoff1", -1);
            tmpProfile.deleteFile();
            check(saved && cleared && loaded &&
                  wSave != nullptr && wSave->isEnabled() &&
                  wLoad != nullptr && wLoad->isEnabled() && summaryShows,
                  "Save/Load CC Profile round-trips .oamcc, enables dialog buttons, and renders active CC summary");
        }

        NanBpmPlayHead nanPh;
        proc->setPlayHead(&nanPh);
        juce::AudioBuffer<float> buf(2, 128);
        juce::MidiBuffer midi;
        bool allFinite = true;
        for (int b = 0; b < 2; ++b) {
            buf.clear();
            midi.clear();
            proc->processBlock(buf, midi);
            for (int ch = 0; ch < 2; ++ch) {
                for (int s = 0; s < buf.getNumSamples(); ++s)
                    allFinite = allFinite && std::isfinite(buf.getSample(ch, s));
            }
        }
        proc->setPlayHead(nullptr);
        check(allFinite, "NaN host BPM produces strictly finite audio output");
    }

    // 11. Live OS 2.80 processor runtime: midiOutEnabled, nrpnEnabled, aftertouchCurve, global_led_mode, UI Multi PC.
    {
        using virusa::params::SysExPage;
        using virusa::params::makeParamSysex;

        auto rtProc = std::make_unique<OpenVirusAProcessor>();
        constexpr int kBlk = 256;
        rtProc->prepareToPlay(48000.0, kBlk);
        auto runMs = [&](int ms, const juce::MidiBuffer* firstIn = nullptr,
                         std::vector<std::vector<uint8_t>>* outMsgs = nullptr) {
            const int blocks = std::max(1, (ms * 48 + kBlk - 1) / kBlk);
            juce::AudioBuffer<float> buf(2, kBlk);
            juce::MidiBuffer midi;
            for (int i = 0; i < blocks; ++i) {
                buf.clear();
                midi.clear();
                if (i == 0 && firstIn != nullptr)
                    midi.addEvents(*firstIn, 0, -1, 0);
                rtProc->processBlock(buf, midi);
                if (outMsgs == nullptr)
                    continue;
                for (const auto meta : midi) {
                    const auto* d = meta.data;
                    outMsgs->emplace_back(d, d + meta.numBytes);
                }
            }
        };

        auto ext = rtProc->getExtendedSettings();
        ext.rt.turboMidi = true;
        ext.rt.midiOutEnabled = true;
        ext.rt.nrpnEnabled = true;
        ext.rt.aftertouchCurve = 0.0f;
        rtProc->applyExtendedSettings(ext);
        runMs(150);

        if (rtProc->getUiSnapshot().booted) {
            // midiOutEnabled gates outgoing Single dump request responses (267-byte SysEx).
            const uint8_t dumpReq[10] = { 0xF0u, 0x00u, 0x20u, 0x33u, 0x01u, 0x10u, 0x30u, 0x00u, 0x40u, 0xF7u };
            juce::MidiBuffer reqBuf;
            reqBuf.addEvent(dumpReq, 10, 0);
            std::vector<std::vector<uint8_t>> outOff, outOn;
            ext.rt.midiOutEnabled = false;
            rtProc->applyExtendedSettings(ext);
            // Wait >250 ms to clear OS 2.80's cooldown between consecutive Single dump requests.
            runMs(350, &reqBuf, &outOff);
            ext.rt.midiOutEnabled = true;
            rtProc->applyExtendedSettings(ext);
            runMs(180, &reqBuf, &outOn);
            bool sawDump = false;
            for (const auto& m : outOn) {
                if (m.size() == 267u && m.front() == 0xF0u && m.back() == 0xF7u)
                    sawDump = true;
            }
            check(outOff.empty() && sawDump,
                  "midiOutEnabled suppresses outgoing MIDI when false and forwards 267-byte SysEx dump when true");

            // Bundled bank load writes raw 267-byte Single dump to edit buffer (bank=0) without mutating RAM A/B.
            {
                const auto tmpDb = juce::File::getSpecialLocation(juce::File::tempDirectory)
                                       .getChildFile("openam_virusa_rt_presets_db_" +
                                                     juce::String(juce::Random::getSystemRandom().nextInt64()) + ".json");
                rtProc->patchManager().setDatabaseFile(tmpDb);
                const auto bootSnap = rtProc->getUiSnapshot();
                const bool bootOk = std::memcmp(bootSnap.editBuffer + 240, "BA Air4Lfe", 10) == 0;
                check(bootOk &&
                          rtProc->getProgramName(0) == "BA Air4Lfe" &&
                          rtProc->currentPatchDisplayName() == "[A000] BA Air4Lfe" &&
                          std::strcmp(bootSnap.lcdLine0, "  A0  BA Air4Lfe") == 0 &&
                          !juce::String(bootSnap.lcdLine1).containsIgnoreCase("check"),
                      "Fresh boot lands cleanly on uppercase A000 'BA Air4Lfe' with no checksum prompt");
                auto bankHashes = [&rtProc](const char* id) {
                    std::vector<uint64_t> out;
                    for (const auto& b : rtProc->patchManager().banks()) {
                        if (b.id != id)
                            continue;
                        out.reserve(b.patches.size());
                        for (const auto& p : b.patches)
                            out.push_back(p.contentHash);
                    }
                    return out;
                };
                const auto ramABefore = bankHashes("ram_a");
                const auto ramBBefore = bankHashes("ram_b");
                const bool ramSeededOk = (ramABefore == bankHashes("alan_m_all_stars") &&
                                          ramBBefore == bankHashes("alan_m_phatty_ti"));
                const auto* romC0 = rtProc->patchManager().findByUri("rom_c::0");
                const auto* romD0 = rtProc->patchManager().findByUri("rom_d::0");
                check(ramSeededOk && romC0 != nullptr && romC0->name == "Overture K" &&
                          romD0 != nullptr && romD0->name == "Low",
                      "Fresh boot seeds RAM A/B with Alan M banks while keeping ROM C/D factory-pure");
                auto loadUri = [&](const char* uri) {
                    const auto* rec = rtProc->patchManager().findByUri(uri);
                    if (rec == nullptr || !rtProc->loadPatchRecord(*rec))
                        return false;
                    runMs(200);
                    return !rtProc->isPatchDirty();
                };
                const bool okA9 = loadUri("alan_m_all_stars::9");
                const auto snapA9 = rtProc->getUiSnapshot();
                const bool okA127 = loadUri("alan_m_all_stars::127");
                const auto snapA127 = rtProc->getUiSnapshot();
                const bool okB0 = loadUri("alan_m_phatty_ti::0");
                const auto snapB0 = rtProc->getUiSnapshot();
                rtProc->rebuildPatchManagerBanks();
                const bool ramUnchanged = (ramABefore.size() == 128u && ramBBefore.size() == 128u &&
                                           bankHashes("ram_a") == ramABefore && bankHashes("ram_b") == ramBBefore);
                check(bootOk && okA9 && snapA9.editBuffer[29] == 65u &&
                          std::memcmp(snapA9.editBuffer + 240, "BA Trouse ", 10) == 0 &&
                          okA127 && snapA127.editBuffer[188] == 127u &&
                          std::memcmp(snapA127.editBuffer + 240, "PL JP08 64", 10) == 0 &&
                          okB0 && snapB0.editBuffer[188] == 64u &&
                          std::memcmp(snapB0.editBuffer + 240, "BA AlwMini", 10) == 0 &&
                          ramUnchanged,
                      "loadPatchRecord loads bundled Single dumps into edit buffer preserving A[29]/B[60] and RAM A/B");

                // </> traversal over seeded RAM Bank A (including wrap-around) and initCurrentPatch() -> C127.
                auto rtEd = std::make_unique<OpenVirusAEditor>(*rtProc);
                auto* prevBtn = findButtonByText(*rtEd, "<");
                auto* nextBtn = findButtonByText(*rtEd, ">");
                bool stepOk = (prevBtn != nullptr && nextBtn != nullptr && prevBtn->onClick && nextBtn->onClick);
                if (stepOk) {
                    rtProc->uiSelectBankProgram(0, 0);
                    runMs(180);
                    nextBtn->onClick();
                    runMs(180);
                    stepOk = stepOk && (rtProc->currentPatchDisplayName() == "[A001] BA BigStuf");
                    prevBtn->onClick();
                    runMs(180);
                    stepOk = stepOk && (rtProc->currentPatchDisplayName() == "[A000] BA Air4Lfe");
                    prevBtn->onClick();
                    runMs(180);
                    stepOk = stepOk && (rtProc->currentPatchDisplayName() == "[A127] PL JP08 64");
                    nextBtn->onClick();
                    runMs(180);
                    stepOk = stepOk && (rtProc->currentPatchDisplayName() == "[A000] BA Air4Lfe");
                }
                rtEd.reset();
                check(stepOk, "</> buttons traverse seeded RAM Bank A cleanly with wrap-around");

                rtProc->initCurrentPatch();
                runMs(180);
                const auto initSnap = rtProc->getUiSnapshot();
                check(rtProc->currentBank.load(std::memory_order_relaxed) == 2 &&
                          rtProc->currentProgram.load(std::memory_order_relaxed) == 127 &&
                          std::memcmp(initSnap.editBuffer + 240, " - START -", 10) == 0 &&
                          rtProc->currentPatchDisplayName().startsWith("[C127] ") &&
                          juce::String(initSnap.statusToast).contains("C127"),
                      "initCurrentPatch loads ROM C127 - START - and updates toast to C127");

                // Multi part bank remap (0->2, 1->3), setStateInformation() factory NVRAM override, and installRomImage().
                auto extractNvram = [](OpenVirusAProcessor& p, juce::MemoryBlock& out) {
                    juce::MemoryBlock bin;
                    p.getStateInformation(bin);
                    auto xml = juce::AudioProcessor::getXmlFromBinary(bin.getData(), static_cast<int>(bin.getSize()));
                    return xml != nullptr && out.fromBase64Encoding(xml->getStringAttribute("nvramBase64")) &&
                           out.getSize() >= virusa::VirusABoard::kNvramSize;
                };
                juce::File romFile;
                for (const auto& candidate : {
                         juce::File::getCurrentWorkingDirectory().getChildFile("../roms/First_A_28.mid"),
                         juce::File::getCurrentWorkingDirectory().getChildFile("roms/First_A_28.mid"),
                         juce::File(__FILE__).getParentDirectory().getParentDirectory().getChildFile("roms/First_A_28.mid"),
                         juce::File(virusa::VirusARomLoader::findDefaultRomPath()) }) {
                    if (candidate.existsAsFile()) {
                        romFile = candidate;
                        break;
                    }
                }
                virusa::VirusARomImage factoryRom;
                const bool loadedRomFile = romFile.existsAsFile() &&
                                           virusa::VirusARomLoader::loadFromFile(romFile.getFullPathName().toStdString(), factoryRom) &&
                                           factoryRom.valid;
                juce::MemoryBlock seededNv;
                const bool gotSeededNv = extractNvram(*rtProc, seededNv);
                bool multiRemapOk = loadedRomFile && gotSeededNv;
                bool sawBank0 = false;
                bool sawBank1 = false;
                virusa::VirusABoard factoryBoard;
                if (multiRemapOk) {
                    multiRemapOk = factoryBoard.loadRom(factoryRom);
                    for (size_t i = 0; i < 0x2400u && multiRemapOk; ++i)
                        multiRemapOk = (factoryBoard.sysRam[i] == 0xFFu);
                    const auto* seededBytes = static_cast<const uint8_t*>(seededNv.getData());
                    for (size_t m = 0; m < 128u && multiRemapOk; ++m) {
                        for (size_t p = 0; p < 16u; ++p) {
                            const size_t off = 0x08000u + m * 256u + 32u + p;
                            const uint8_t orig = factoryBoard.nvram[off];
                            const uint8_t expected = (orig <= 1u) ? static_cast<uint8_t>(orig + 2u) : orig;
                            if (orig == 0u) sawBank0 = true;
                            if (orig == 1u) sawBank1 = true;
                            if (seededBytes[off] != expected) {
                                multiRemapOk = false;
                                break;
                            }
                        }
                    }
                }
                check(multiRemapOk && sawBank0 && sawBank1,
                      "Fresh boot remaps factory Multi part bank bytes 0->2 and 1->3 while keeping ROM C/D intact");

                bool restoreOk = loadedRomFile && factoryBoard.rom.valid;
                bool installRomSeedOk = false;
                if (restoreOk) {
                    auto restoreProc = std::make_unique<OpenVirusAProcessor>();
                    const bool startedSeeded = (restoreProc->getProgramName(0) == "BA Air4Lfe");
                    const auto factoryBlob = factoryBoard.captureNvramState();
                    juce::MemoryBlock factoryNvMb(factoryBlob.data(), factoryBlob.size());
                    juce::XmlElement stateXml("OpenAMVirusAState");
                    stateXml.setAttribute("version", 2);
                    stateXml.setAttribute("bank", 0);
                    stateXml.setAttribute("program", 0);
                    stateXml.setAttribute("nvramBase64", factoryNvMb.toBase64Encoding());
                    juce::MemoryBlock factoryState;
                    juce::AudioProcessor::copyXmlToBinary(stateXml, factoryState);
                    restoreProc->setStateInformation(factoryState.getData(), static_cast<int>(factoryState.getSize()));
                    const auto rSnap = restoreProc->getUiSnapshot();
                    const auto* rRamA0 = restoreProc->patchManager().findByUri("ram_a::0");
                    const auto* rRamB0 = restoreProc->patchManager().findByUri("ram_b::0");
                    juce::MemoryBlock restoredNv;
                    const bool multiVerbatim = extractNvram(*restoreProc, restoredNv) &&
                                               std::memcmp(static_cast<const uint8_t*>(restoredNv.getData()) + 0x08000u,
                                                           factoryBoard.nvram.data() + 0x08000u, 0x8000u) == 0;
                    restoreOk = startedSeeded &&
                                restoreProc->getProgramName(0) == "Overture K" &&
                                restoreProc->currentPatchDisplayName() == "[A000] Overture K" &&
                                std::memcmp(rSnap.editBuffer + 240, "Overture K", 10) == 0 &&
                                rRamA0 != nullptr && rRamA0->name == "Overture K" &&
                                rRamB0 != nullptr && rRamB0->name == "Low" &&
                                multiVerbatim;

                    if (restoreProc->loadRomFromFile(romFile, false)) {
                        const auto reSnap = restoreProc->getUiSnapshot();
                        installRomSeedOk = (restoreProc->getProgramName(0) == "BA Air4Lfe" &&
                                            std::strcmp(reSnap.lcdLine0, "  A0  BA Air4Lfe") == 0);
                    }
                }
                check(restoreOk, "setStateInformation overrides seeded NVRAM with saved factory NVRAM verbatim");
                check(installRomSeedOk, "loadRomFromFile (installRomImage) seeds RAM A/B and boots onto A000 BA Air4Lfe");
                (void)tmpDb.deleteFile();
            }

            // nrpnEnabled blocks 11-byte Virus param SysEx without blocking Page A CCs (6/38/98/99).
            {
                const uint8_t pc127[5] = { 0xB0u, 0x20u, 0x02u, 0xC0u, 127u };
                juce::MidiBuffer b;
                b.addEvent(pc127, 3, 0);
                b.addEvent(pc127 + 3, 2, 0);
                runMs(180, &b);
                const auto before = rtProc->getUiSnapshot();
                const uint8_t cutTarget = (before.editBuffer[40] == 73u) ? 51u : 73u;
                const uint8_t cc38Target = (before.editBuffer[38] == 66u) ? 44u : 66u;
                const uint8_t cc98Target = (before.editBuffer[98] == 66u) ? 44u : 66u;
                const uint8_t cc99Target = (before.editBuffer[99] == 66u) ? 44u : 66u;
                const auto cutSyx = makeParamSysex(SysExPage::PageA, 0x40u, 40u, cutTarget);

                ext.rt.nrpnEnabled = false;
                rtProc->applyExtendedSettings(ext);
                juce::MidiBuffer in;
                in.addEvent(cutSyx.data(), static_cast<int>(cutSyx.size()), 0);
                in.addEvent(juce::MidiMessage::controllerEvent(1, 6, 77), 0);
                in.addEvent(juce::MidiMessage::controllerEvent(1, 38, cc38Target), 0);
                in.addEvent(juce::MidiMessage::controllerEvent(1, 98, cc98Target), 0);
                in.addEvent(juce::MidiMessage::controllerEvent(1, 99, cc99Target), 0);
                runMs(100, &in);
                const auto afterBlocked = rtProc->getUiSnapshot();

                ext.rt.nrpnEnabled = true;
                rtProc->applyExtendedSettings(ext);
                juce::MidiBuffer in2;
                in2.addEvent(cutSyx.data(), static_cast<int>(cutSyx.size()), 0);
                runMs(100, &in2);
                const auto afterAllowed = rtProc->getUiSnapshot();

                check(afterBlocked.editBuffer[40] == before.editBuffer[40] &&
                      afterBlocked.editBuffer[38] == cc38Target &&
                      afterBlocked.editBuffer[98] == cc98Target &&
                      afterBlocked.editBuffer[99] == cc99Target &&
                      afterAllowed.editBuffer[40] == cutTarget,
                      "nrpnEnabled gates 11-byte Virus param SysEx while leaving Page A CCs 6/38/98/99 active");
            }

            // LFO 1 Assign Dest past the OS 2.80 table reaches the board as its last entry, 90 (RingMod).
            {
                auto* dest = rtProc->apvts().getParameter("lfo1_assign_dest");
                const float prevNorm = dest->getValue();
                dest->setValueNotifyingHost(dest->convertTo0to1(122.0f));
                runMs(100);
                check(rtProc->getUiSnapshot().editBuffer[128 + 79] == 90u,
                      "LFO 1 Assign Dest 122 reaches the board as 90");
                dest->setValueNotifyingHost(prevNorm);
                runMs(60);
            }

            // aftertouchCurve shapes incoming 0xD0 channel pressure and 0xA0 poly pressure via OS 2.80 SoftThru (PageC #120=1).
            {
                rtProc->uiSendSysExParam(SysExPage::PageC, 0x00u, 120u, 1u);
                runMs(60);
                auto hasMsg = [](const std::vector<std::vector<uint8_t>>& msgs, std::initializer_list<uint8_t> want) {
                    for (const auto& m : msgs) {
                        if (m.size() == want.size() && std::equal(m.begin(), m.end(), want.begin()))
                            return true;
                    }
                    return false;
                };
                const uint8_t hard64 = static_cast<uint8_t>(suite::shapeVelocity127(64, 1.0f));
                const uint8_t soft64 = static_cast<uint8_t>(suite::shapeVelocity127(64, -1.0f));

                ext.rt.aftertouchCurve = 1.0f;
                rtProc->applyExtendedSettings(ext);
                juce::MidiBuffer inHard;
                inHard.addEvent(juce::MidiMessage::channelPressureChange(1, 0), 0);
                inHard.addEvent(juce::MidiMessage::channelPressureChange(1, 64), 0);
                inHard.addEvent(juce::MidiMessage::aftertouchChange(1, 60, 64), 0);
                inHard.addEvent(juce::MidiMessage::aftertouchChange(1, 60, 0), 0);
                std::vector<std::vector<uint8_t>> outHard;
                runMs(80, &inHard, &outHard);

                ext.rt.aftertouchCurve = -1.0f;
                rtProc->applyExtendedSettings(ext);
                juce::MidiBuffer inSoft;
                inSoft.addEvent(juce::MidiMessage::channelPressureChange(1, 64), 0);
                std::vector<std::vector<uint8_t>> outSoft;
                runMs(80, &inSoft, &outSoft);

                ext.rt.aftertouchCurve = 0.0f;
                rtProc->applyExtendedSettings(ext);
                rtProc->uiSendSysExParam(SysExPage::PageC, 0x00u, 120u, 0u);
                runMs(60);

                check(hard64 > 64u && soft64 < 64u &&
                      hasMsg(outHard, { 0xD0u, 0u }) &&
                      hasMsg(outHard, { 0xD0u, hard64 }) &&
                      hasMsg(outHard, { 0xA0u, 60u, hard64 }) &&
                      hasMsg(outHard, { 0xA0u, 60u, 0u }) &&
                      hasMsg(outSoft, { 0xD0u, soft64 }),
                      "aftertouchCurve shapes 0xD0 channel and 0xA0 poly pressure while keeping 0 at 0");
            }

            // Live OS 2.80 accepts global_led_mode (PageC #125) = 9 and rejects 10.
            {
                rtProc->uiSendSysExParam(SysExPage::PageC, 0x00u, 125u, 9u);
                runMs(60);
                const uint8_t v9 = rtProc->getUiSnapshot().globalBuffer[125];
                rtProc->uiSendSysExParam(SysExPage::PageC, 0x00u, 125u, 10u);
                runMs(60);
                const uint8_t v10 = rtProc->getUiSnapshot().globalBuffer[125];
                check(v9 == 9u && v10 == 9u, "Live OS 2.80 accepts global_led_mode=9 and rejects 10");
            }

            // UI Multi preset selection temporarily enables PageC #86, switches to M1, and restores sysRam[0x2456]=0.
            {
                const bool initZero = (rtProc->getUiSnapshot().globalBuffer[86] & 0x7Fu) == 0u;
                rtProc->uiSelectBankProgram(4, 1); // M1 Play K from Single mode
                runMs(1100);
                const auto sM1 = rtProc->getUiSnapshot();
                const bool m1Ok = std::strstr(sM1.lcdLine0, "M1") != nullptr &&
                                  std::strstr(sM1.lcdLine0, "Play") != nullptr &&
                                  (sM1.globalBuffer[86] & 0x7Fu) == 0u;

                // External MIDI PC in Multi mode must still respect MultiPrgChg=0.
                juce::MidiBuffer extPc;
                extPc.addEvent(juce::MidiMessage::programChange(1, 2), 0);
                runMs(300, &extPc);
                const auto sExt = rtProc->getUiSnapshot();
                const bool extBlockedOk = std::strstr(sExt.lcdLine0, "Scream") == nullptr &&
                                          std::strstr(sExt.lcdLine0, "Play") != nullptr;

                // Already-in-Multi UI switch (M1 -> M2 Scream) also restores PageC #86=0.
                rtProc->uiSelectBankProgram(4, 2);
                runMs(700);
                const auto sM2 = rtProc->getUiSnapshot();
                const bool m2Ok = std::strstr(sM2.lcdLine0, "M2") != nullptr &&
                                  std::strstr(sM2.lcdLine0, "Scream") != nullptr &&
                                  (sM2.globalBuffer[86] & 0x7Fu) == 0u;

                // Slow UART (turboMidi=false) UI switch (M2 -> M1 Play) also restores PageC #86=0.
                ext.rt.turboMidi = false;
                rtProc->applyExtendedSettings(ext);
                rtProc->uiSelectBankProgram(4, 1);
                runMs(1100);
                const auto sSlow = rtProc->getUiSnapshot();
                const bool slowOk = std::strstr(sSlow.lcdLine0, "M1") != nullptr &&
                                    std::strstr(sSlow.lcdLine0, "Play") != nullptr &&
                                    (sSlow.globalBuffer[86] & 0x7Fu) == 0u;

                // Explicit external PageC #86=1 cancels pending restore.
                ext.rt.turboMidi = true;
                rtProc->applyExtendedSettings(ext);
                rtProc->uiSelectBankProgram(4, 2);
                runMs(50);
                const auto extEn = makeParamSysex(SysExPage::PageC, 0x00u, 86u, 1u);
                juce::MidiBuffer extEnBuf;
                extEnBuf.addEvent(extEn.data(), static_cast<int>(extEn.size()), 0);
                runMs(500, &extEnBuf);
                const bool cancelOk = (rtProc->getUiSnapshot().globalBuffer[86] & 0x7Fu) == 1u;

                check(initZero && m1Ok && extBlockedOk && m2Ok && slowOk && cancelOk,
                      "UI Multi PC selects M1/M2 (turbo & slow) and restores PageC #86=0; external PC honors 0 and external #86 cancels restore");
            }

            // Deep drawer mixer strip 2 reaches part 2. M1 Play K keys part 2 from MIDI channel 1, so CC 7 on channel 2 does nothing.
            {
                rtProc->uiSelectBankProgram(4, 1);
                runMs(1100);
                auto noteLevel = [&] {
                    juce::MidiBuffer on;
                    on.addEvent(juce::MidiMessage::noteOn(1, 72, static_cast<juce::uint8>(100)), 0);
                    runMs(100, &on);
                    juce::AudioBuffer<float> buf(2, kBlk);
                    juce::MidiBuffer none;
                    double sum = 0.0;
                    for (int i = 0; i < 60; ++i) {
                        buf.clear();
                        rtProc->processBlock(buf, none);
                        for (int ch = 0; ch < 2; ++ch)
                            for (int s = 0; s < kBlk; ++s)
                                sum += static_cast<double>(buf.getSample(ch, s)) * buf.getSample(ch, s);
                    }
                    juce::MidiBuffer off;
                    off.addEvent(juce::MidiMessage::noteOff(1, 72), 0);
                    runMs(1500, &off);
                    return std::sqrt(sum / (120.0 * kBlk));
                };
                const double ref = noteLevel();
                rtProc->uiSendMidi(juce::MidiMessage::controllerEvent(2, 7, 0));
                runMs(100);
                const double afterChannelCc = noteLevel();
                rtProc->uiSendSysExParam(SysExPage::PageA, 1u, 7u, 0u);
                runMs(100);
                const double afterPartSysEx = noteLevel();
                rtProc->uiSendSysExParam(SysExPage::PageA, 1u, 7u, 127u);
                runMs(100);
                std::printf("VA-002 levels: ref %.5f, CC 7 ch 2 %.5f, part 2 SysEx %.5f\n", ref, afterChannelCc, afterPartSysEx);
                check(ref > 1e-4 && std::abs(afterChannelCc - ref) < 0.25 * ref && afterPartSysEx < 0.5 * ref,
                      "Part-addressed Page A #7 mutes M1 part 2 while CC 7 on channel 2 leaves it unchanged");
            }

            // VIRUSA-01 & VIRUSA-03: Multi-out Lookahead 64-sample PDC alignment & Master Volume OUT 1-only scoping.
            {
                auto captureMultiRun = [&](double sr, uint8_t outSel, bool lookaheadOn,
                                           float masterNorm, bool monoOut2,
                                           int& outLat, int& outFirstNz, float& outPeak,
                                           std::vector<float>& outCap) {
                    auto p = std::make_unique<OpenVirusAProcessor>();
                    auto layout = p->getBusesLayout();
                    layout.outputBuses.getReference(0) = juce::AudioChannelSet::stereo();
                    layout.outputBuses.getReference(1) = monoOut2 ? juce::AudioChannelSet::mono()
                                                                  : juce::AudioChannelSet::stereo();
                    layout.outputBuses.getReference(2) = juce::AudioChannelSet::stereo();
                    p->setBusesLayout(layout);

                    auto pe = p->getExtendedSettings();
                    pe.rt.turboMidi = true;
                    pe.rt.zeroLatencyMode = !lookaheadOn;
                    pe.rt.limiterMode = static_cast<int>(lookaheadOn ? suite::SafetyLimiter::Mode::Lookahead
                                                                     : suite::SafetyLimiter::Mode::Off);
                    pe.rt.limiterCeilingDb = 0.0f;
                    pe.rt.postFx.enabled = false;
                    p->applyExtendedSettings(pe);

                    if (auto* mp = p->apvts().getParameter("master_volume"))
                        mp->setValueNotifyingHost(masterNorm);

                    constexpr int kB = 128;
                    p->prepareToPlay(sr, kB);
                    outLat = p->getLatencySamples();

                    const int totalCh = p->getTotalNumOutputChannels();
                    const int busIdx = (outSel == 1u) ? 0 : (outSel == 4u ? 1 : 2);
                    const int probeCh = p->getChannelIndexInProcessBlockBuffer(false, busIdx, 0);

                    auto runBlocks = [&](int ms, const juce::MidiBuffer* firstIn, std::vector<float>* capture) {
                        const int blocks = std::max(1, static_cast<int>(std::ceil((sr * double(ms) / 1000.0) / double(kB))));
                        juce::AudioBuffer<float> buf(totalCh, kB);
                        juce::MidiBuffer midi;
                        for (int b = 0; b < blocks; ++b) {
                            buf.clear();
                            midi.clear();
                            if (b == 0 && firstIn != nullptr)
                                midi.addEvents(*firstIn, 0, -1, 0);
                            p->processBlock(buf, midi);
                            if (capture == nullptr || probeCh < 0 || probeCh >= totalCh)
                                continue;
                            const float* ptr = buf.getReadPointer(probeCh);
                            capture->insert(capture->end(), ptr, ptr + kB);
                        }
                    };

                    const auto toMulti = makeParamSysex(SysExPage::PageC, 0x00u, 0x7Au, 0x02u);
                    juce::MidiBuffer m1;
                    m1.addEvent(toMulti.data(), static_cast<int>(toMulti.size()), 0);
                    runBlocks(500, &m1, nullptr);

                    const auto route = makeParamSysex(SysExPage::PageC, 0x00u, 41u, outSel);
                    juce::MidiBuffer m2;
                    m2.addEvent(route.data(), static_cast<int>(route.size()), 0);
                    runBlocks(150, &m2, nullptr);

                    juce::MidiBuffer note;
                    note.addEvent(juce::MidiMessage::noteOn(1, 60, static_cast<uint8_t>(110)), 0);
                    outCap.clear();
                    runBlocks(200, &note, &outCap);

                    outFirstNz = -1;
                    outPeak = 0.0f;
                    for (int i = 0; i < static_cast<int>(outCap.size()); ++i) {
                        const float v = std::abs(outCap[static_cast<size_t>(i)]);
                        if (outFirstNz < 0 && v > 1e-4f)
                            outFirstNz = i;
                        outPeak = std::max(outPeak, v);
                    }
                };
                auto isExactShift64 = [](const std::vector<float>& offBuf, const std::vector<float>& onBuf) {
                    if (offBuf.size() <= 64u || onBuf.size() != offBuf.size())
                        return false;
                    for (size_t i = 0; i < 64u; ++i) {
                        if (onBuf[i] != 0.0f)
                            return false;
                    }
                    for (size_t i = 0; i + 64u < offBuf.size(); ++i) {
                        if (std::abs(onBuf[i + 64u] - offBuf[i]) > 1e-6f)
                            return false;
                    }
                    return true;
                };

                bool pdcOk = true;
                for (double sr : { 44100.0, 48000.0, 96000.0 }) {
                    int latOff = 0, latOn1 = 0, latOn2 = 0, latOn3 = 0, latMono = 0;
                    int nzOff1 = -1, nzOff2 = -1, nzOff3 = -1;
                    int nzOn1 = -1, nzOn2 = -1, nzOn3 = -1, nzMono = -1;
                    float pk = 0.0f;
                    std::vector<float> off1, off2, off3, on1, on2, on3, onMono;
                    captureMultiRun(sr, 1u, false, 1.0f, false, latOff, nzOff1, pk, off1);
                    captureMultiRun(sr, 4u, false, 1.0f, false, latOff, nzOff2, pk, off2);
                    captureMultiRun(sr, 7u, false, 1.0f, false, latOff, nzOff3, pk, off3);
                    captureMultiRun(sr, 1u, true,  1.0f, false, latOn1, nzOn1, pk, on1);
                    captureMultiRun(sr, 4u, true,  1.0f, false, latOn2, nzOn2, pk, on2);
                    captureMultiRun(sr, 7u, true,  1.0f, false, latOn3, nzOn3, pk, on3);
                    captureMultiRun(sr, 4u, true,  1.0f, true,  latMono, nzMono, pk, onMono);
                    const bool rateOk = (latOn1 == latOff + 64 && latOn2 == latOn1 && latOn3 == latOn1 &&
                                         latMono == latOn1 &&
                                         nzOff1 >= 0 && nzOff2 >= 0 && nzOff3 == nzOff2 &&
                                         nzOn1 == nzOff1 + 64 && nzOn2 == nzOff2 + 64 &&
                                         nzOn3 == nzOff3 + 64 && nzMono == nzOn2 &&
                                         isExactShift64(off1, on1) && isExactShift64(off2, on2) &&
                                         isExactShift64(off3, on3) && isExactShift64(off2, onMono));
                    if (!rateOk)
                        pdcOk = false;
                }

                // Toggling Lookahead Off->On and calling reset() must leave zero stale aux ring samples.
                {
                    auto p = std::make_unique<OpenVirusAProcessor>();
                    auto layout = p->getBusesLayout();
                    layout.outputBuses.getReference(0) = juce::AudioChannelSet::stereo();
                    layout.outputBuses.getReference(1) = juce::AudioChannelSet::stereo();
                    layout.outputBuses.getReference(2) = juce::AudioChannelSet::stereo();
                    p->setBusesLayout(layout);
                    auto pe = p->getExtendedSettings();
                    pe.rt.turboMidi = true;
                    pe.rt.zeroLatencyMode = false;
                    pe.rt.limiterMode = static_cast<int>(suite::SafetyLimiter::Mode::Lookahead);
                    pe.rt.limiterCeilingDb = 0.0f;
                    pe.rt.postFx.enabled = false;
                    p->applyExtendedSettings(pe);
                    p->prepareToPlay(48000.0, 128);
                    const int totalCh = p->getTotalNumOutputChannels();
                    const int ch2L = p->getChannelIndexInProcessBlockBuffer(false, 1, 0);
                    juce::AudioBuffer<float> buf(totalCh, 128);
                    juce::MidiBuffer midi;
                    const auto toMulti = makeParamSysex(SysExPage::PageC, 0x00u, 0x7Au, 0x02u);
                    midi.addEvent(toMulti.data(), static_cast<int>(toMulti.size()), 0);
                    p->processBlock(buf, midi);
                    for (int b = 0; b < 200; ++b) { buf.clear(); midi.clear(); p->processBlock(buf, midi); }
                    const auto route = makeParamSysex(SysExPage::PageC, 0x00u, 41u, 4u);
                    buf.clear(); midi.clear(); midi.addEvent(route.data(), static_cast<int>(route.size()), 0); p->processBlock(buf, midi);
                    for (int b = 0; b < 60; ++b) { buf.clear(); midi.clear(); p->processBlock(buf, midi); }
                    buf.clear(); midi.clear(); midi.addEvent(juce::MidiMessage::noteOn(1, 60, uint8_t(110)), 0); p->processBlock(buf, midi);
                    for (int b = 0; b < 20; ++b) { buf.clear(); midi.clear(); p->processBlock(buf, midi); }

                    // Toggle Lookahead Off -> On and reset() -> next 64 samples on OUT 2 must be silent (cleared ring).
                    pe.rt.zeroLatencyMode = true;
                    pe.rt.limiterMode = static_cast<int>(suite::SafetyLimiter::Mode::Off);
                    p->applyExtendedSettings(pe);
                    buf.clear(); midi.clear(); p->processBlock(buf, midi);
                    pe.rt.zeroLatencyMode = false;
                    pe.rt.limiterMode = static_cast<int>(suite::SafetyLimiter::Mode::Lookahead);
                    p->applyExtendedSettings(pe);
                    p->reset();
                    buf.clear(); midi.clear(); p->processBlock(buf, midi);
                    float stalePk = 0.0f;
                    for (int s = 0; s < 64; ++s)
                        stalePk = std::max(stalePk, std::abs(buf.getSample(ch2L, s)));
                    pdcOk = pdcOk && (stalePk == 0.0f);
                }
                check(pdcOk, "Multi-out OUT 1/2/3 (incl. mono OUT 2) align with exact +64-sample Lookahead PDC at 44.1/48/96 kHz");

                // VIRUSA-03: master_volume affects OUT 1 only; OUT 2 and OUT 3 keep constant nominal level.
                // (OS 2.80 Multi Part 1 itself outputs OUT 1 ~12 dB below direct OUT 2/3, so assert scaling invariance.)
                int dummyLat = 0, dummyNz = -1;
                float o1Zero = 0.0f, o1Nom = 0.0f, o1Full = 0.0f;
                float o2Zero = 0.0f, o2Nom = 0.0f, o2Full = 0.0f;
                float o3Zero = 0.0f, o3Nom = 0.0f, o3Full = 0.0f;
                std::vector<float> tmp;
                captureMultiRun(48000.0, 1u, false, 0.0f,  false, dummyLat, dummyNz, o1Zero, tmp);
                captureMultiRun(48000.0, 1u, false, 0.88f, false, dummyLat, dummyNz, o1Nom,  tmp);
                captureMultiRun(48000.0, 1u, false, 1.0f,  false, dummyLat, dummyNz, o1Full, tmp);
                captureMultiRun(48000.0, 4u, false, 0.0f,  false, dummyLat, dummyNz, o2Zero, tmp);
                captureMultiRun(48000.0, 4u, false, 0.88f, false, dummyLat, dummyNz, o2Nom,  tmp);
                captureMultiRun(48000.0, 4u, false, 1.0f,  false, dummyLat, dummyNz, o2Full, tmp);
                captureMultiRun(48000.0, 7u, false, 0.0f,  false, dummyLat, dummyNz, o3Zero, tmp);
                captureMultiRun(48000.0, 7u, false, 0.88f, false, dummyLat, dummyNz, o3Nom,  tmp);
                captureMultiRun(48000.0, 7u, false, 1.0f,  false, dummyLat, dummyNz, o3Full, tmp);
                check(o1Zero == 0.0f && o1Full > 0.05f && std::abs((o1Nom / o1Full) - 0.88f) < 1e-3f &&
                          o2Zero > 0.05f && std::abs(o2Zero - o2Nom) < 1e-5f && std::abs(o2Full - o2Nom) < 1e-5f &&
                          o3Zero > 0.05f && std::abs(o3Zero - o3Nom) < 1e-5f && std::abs(o3Full - o3Nom) < 1e-5f &&
                          std::abs(o2Full - o3Full) < 1e-5f,
                      "Panel master_volume scales OUT 1 only while OUT 2 and OUT 3 stay at nominal level");
            }
        }
    }

    // SoftClip passes a -6 dBFS 1 kHz sine bit-identical and holds a +6 dBFS sine at the ceiling.
    {
        suite::SafetyLimiter lim;
        lim.prepare(48000.0);
        lim.setMode(suite::SafetyLimiter::Mode::SoftClip);
        std::vector<float> sineIn(4800), clipL(4800), clipR(4800);
        for (size_t i = 0; i < sineIn.size(); ++i)
            sineIn[i] = 0.5012f * std::sin(2.0f * juce::MathConstants<float>::pi * 1000.0f * static_cast<float>(i) / 48000.0f);
        clipL = sineIn;
        clipR = sineIn;
        lim.process(clipL.data(), clipR.data(), static_cast<int>(clipL.size()));
        check(clipL == sineIn && clipR == sineIn, "SoftClip passes a -6 dBFS sine unchanged");
        for (size_t i = 0; i < sineIn.size(); ++i)
            clipL[i] = clipR[i] = 3.981f * sineIn[i];
        lim.process(clipL.data(), clipR.data(), static_cast<int>(clipL.size()));
        const float loudPeak = std::abs(*std::max_element(clipL.begin(), clipL.end(),
                                                          [](float a, float b) { return std::abs(a) < std::abs(b); }));
        check(loudPeak <= 0.96606f && loudPeak > 0.9f, "SoftClip holds a +6 dBFS sine at or below the -0.3 dB ceiling");
    }

    // Crash recovery reads the file that the Standalone app writes (src/suite/LowLatencyStandaloneApp.cpp).
    {
        juce::PropertiesFile::Options standaloneOptions;
        standaloneOptions.applicationName = "OpenAM-VirusA";
        standaloneOptions.filenameSuffix = ".settings";
        standaloneOptions.osxLibrarySubFolder = "Application Support";
        const auto recoveryFile = proc->lastSessionForTesting().standaloneSettingsFile();
        std::printf("SUITE-011 crash recovery reads %s\n", recoveryFile.getFullPathName().toRawUTF8());
        check(recoveryFile == standaloneOptions.getDefaultFile(), "Crash recovery checks the Standalone app settings file");
        check(suite::LastSessionState::isPluginHelperProcessName("python") &&
                  suite::LastSessionState::isPluginHelperProcessName("python3") &&
                  suite::LastSessionState::isPluginHelperProcessName("python3.12") &&
                  suite::LastSessionState::isPluginHelperProcessName("pythonw") &&
                  !suite::LastSessionState::isPluginHelperProcessName("reaper"),
              "LastSessionState excludes python/python3*/pythonw helper processes");
    }

    // 24-voice dual-board routing: idle board sleep, single-voice parity, 24-voice split, param sync, sustain & mono.
    if (proc->getUiSnapshot().booted) {
        auto p24 = std::make_unique<OpenVirusAProcessor>();
        constexpr int kBlk = 256;
        auto pe = p24->getExtendedSettings();
        pe.rt.turboMidi = true;
        pe.rt.postFx.enabled = false;
        pe.rt.limiterMode = static_cast<int>(suite::SafetyLimiter::Mode::Off);
        p24->applyExtendedSettings(pe);
        p24->prepareToPlay(48000.0, kBlk);

        auto runAudioMs = [&](int ms, const juce::MidiBuffer* firstIn, float* outPeak = nullptr) {
            const int blocks = std::max(1, (ms * 48 + kBlk - 1) / kBlk);
            juce::AudioBuffer<float> buf(2, kBlk);
            juce::MidiBuffer midi;
            double sumSq = 0.0;
            float peak = 0.0f;
            for (int b = 0; b < blocks; ++b) {
                buf.clear();
                midi.clear();
                if (b == 0 && firstIn != nullptr)
                    midi.addEvents(*firstIn, 0, -1, 0);
                p24->processBlock(buf, midi);
                for (int ch = 0; ch < 2; ++ch) {
                    const float* ptr = buf.getReadPointer(ch);
                    for (int s = 0; s < kBlk; ++s) {
                        const float v = ptr[s];
                        sumSq += static_cast<double>(v) * v;
                        peak = std::max(peak, std::abs(v));
                    }
                }
            }
            if (outPeak != nullptr)
                *outPeak = peak;
            return static_cast<float>(std::sqrt(sumSq / (2.0 * static_cast<double>(blocks) * kBlk)));
        };

        // Load clean dry saw C127 - START - with zero delay and short release, then let board 1 sleep.
        p24->uiSelectBankProgram(2, 127);
        runAudioMs(300, nullptr);
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 113u, 0u);  // Delay Mix = 0
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 105u, 0u);  // Chorus Mix = 0
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 40u, 127u); // Cutoff open
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 59u, 0u);   // Amp Attack = 0
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 61u, 127u); // Amp Sustain = 127
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 63u, 16u);  // Amp Release short
        runAudioMs(350, nullptr);
        const bool idleAsleep = !p24->isSecondaryBoardActiveForTesting();

        // Single voice routes to board 0 only, keeping board 1 asleep (0% extra CPU, 1-board loudness).
        const uint64_t steppedBeforeSingle = p24->secondaryBoardSteppedBlocksForTesting();
        juce::MidiBuffer oneOn, oneOff;
        oneOn.addEvent(juce::MidiMessage::noteOn(1, 60, static_cast<uint8_t>(100)), 0);
        oneOff.addEvent(juce::MidiMessage::noteOff(1, 60), 0);
        const float singleRms = runAudioMs(120, &oneOn);
        const bool singleCountsOk = (p24->boardLatchedNoteCountForTesting(0) == 1 &&
                                     p24->boardLatchedNoteCountForTesting(1) == 0 &&
                                     p24->secondaryBoardSteppedBlocksForTesting() == steppedBeforeSingle);
        runAudioMs(550, &oneOff);
        check(idleAsleep && singleCountsOk && singleRms > 0.02f && !p24->isSecondaryBoardActiveForTesting(),
              "Single voice uses board 0 only while board 1 stays asleep");

        // 24 simultaneous notes distribute 12/12 across boards 0 and 1; releasing board 0 leaves board 1 sounding.
        juce::MidiBuffer chordOn, b0Off, b1Off;
        for (int i = 0; i < OpenVirusAProcessor::kTotalPolyphony; ++i) {
            const int note = 48 + i;
            chordOn.addEvent(juce::MidiMessage::noteOn(1, note, static_cast<uint8_t>(90)), 0);
            if ((i & 1) == 0)
                b0Off.addEvent(juce::MidiMessage::noteOff(1, note), 0);
            if ((i & 1) != 0)
                b1Off.addEvent(juce::MidiMessage::noteOff(1, note), 0);
        }
        const float chord24Rms = runAudioMs(120, &chordOn);
        const bool split24Ok = (p24->boardLatchedNoteCountForTesting(0) == 12 &&
                                p24->boardLatchedNoteCountForTesting(1) == 12 &&
                                p24->isSecondaryBoardActiveForTesting());
        runAudioMs(260, &b0Off);
        const bool b0ReleasedOk = (p24->boardLatchedNoteCountForTesting(0) == 0 &&
                                   p24->boardLatchedNoteCountForTesting(1) == 12);
        const float board1OnlyRms = runAudioMs(100, nullptr);
        runAudioMs(550, &b1Off);
        float afterReleasePeak = 1.0f;
        runAudioMs(80, nullptr, &afterReleasePeak);
        check(split24Ok && chord24Rms > singleRms * 3.0f && b0ReleasedOk && board1OnlyRms > 0.05f &&
                  p24->boardLatchedNoteCountForTesting(1) == 0 && afterReleasePeak < 1e-4f &&
                  !p24->isSecondaryBoardActiveForTesting(),
              "24-voice chord splits 12/12 across both boards, board 1 synthesizes independently, and returns to sleep");

        // Parameter change while board 1 is asleep mirrors to board 1 and matches board 0 single-voice loudness.
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 40u, 8u); // Cutoff very dark
        runAudioMs(200, nullptr);
        juce::MidiBuffer pairOn, firstOff, secondOff;
        pairOn.addEvent(juce::MidiMessage::noteOn(1, 61, static_cast<uint8_t>(100)), 0);
        pairOn.addEvent(juce::MidiMessage::noteOn(1, 60, static_cast<uint8_t>(100)), 0);
        firstOff.addEvent(juce::MidiMessage::noteOff(1, 61), 0);
        secondOff.addEvent(juce::MidiMessage::noteOff(1, 60), 0);
        runAudioMs(60, &pairOn);
        runAudioMs(260, &firstOff);
        const float darkB1Rms = runAudioMs(100, nullptr);
        runAudioMs(550, &secondOff);

        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 40u, 127u); // Cutoff bright
        runAudioMs(200, nullptr);
        runAudioMs(60, &pairOn);
        runAudioMs(260, &firstOff);
        const float brightB1Rms = runAudioMs(100, nullptr);
        runAudioMs(550, &secondOff);
        check(brightB1Rms > darkB1Rms * 2.0f && std::abs(brightB1Rms - singleRms) < singleRms * 0.15f,
              "Parameter edits mirror to sleeping board 1 and single-voice loudness matches board 0");

        // Sustain pedal holds 24 released notes across both boards and releases cleanly when CC 64=0.
        juce::MidiBuffer susChord, susUp;
        susChord.addEvent(juce::MidiMessage::controllerEvent(1, 64, 127), 0);
        for (int i = 0; i < OpenVirusAProcessor::kTotalPolyphony; ++i) {
            susChord.addEvent(juce::MidiMessage::noteOn(1, 48 + i, static_cast<uint8_t>(90)), 0);
            susChord.addEvent(juce::MidiMessage::noteOff(1, 48 + i), 1);
        }
        susUp.addEvent(juce::MidiMessage::controllerEvent(1, 64, 0), 0);
        runAudioMs(120, &susChord);
        const bool susSplitOk = (p24->boardLatchedNoteCountForTesting(0) == 12 &&
                                 p24->boardLatchedNoteCountForTesting(1) == 12);
        const float susRms = runAudioMs(80, nullptr);
        runAudioMs(550, &susUp);
        float afterSusPeak = 1.0f;
        runAudioMs(80, nullptr, &afterSusPeak);
        check(susSplitOk && susRms > 0.05f &&
                  p24->boardLatchedNoteCountForTesting(0) == 0 && p24->boardLatchedNoteCountForTesting(1) == 0 &&
                  afterSusPeak < 1e-4f && !p24->isSecondaryBoardActiveForTesting(),
              "Sustain pedal holds 24 voices across both boards and returns board 1 to sleep on release");

        // Mono mode routes overlapping notes exclusively to board 0 without waking board 1.
        p24->uiSendSysExParam(virusa::params::SysExPage::PageA, 0x40u, 94u, 1u); // Mono 1
        runAudioMs(200, nullptr);
        const uint64_t steppedBeforeMono = p24->secondaryBoardSteppedBlocksForTesting();
        juce::MidiBuffer monoOn, monoOff;
        monoOn.addEvent(juce::MidiMessage::noteOn(1, 60, static_cast<uint8_t>(100)), 0);
        monoOn.addEvent(juce::MidiMessage::noteOn(1, 64, static_cast<uint8_t>(100)), 0);
        monoOn.addEvent(juce::MidiMessage::noteOn(1, 67, static_cast<uint8_t>(100)), 0);
        monoOff.addEvent(juce::MidiMessage::noteOff(1, 60), 0);
        monoOff.addEvent(juce::MidiMessage::noteOff(1, 64), 0);
        monoOff.addEvent(juce::MidiMessage::noteOff(1, 67), 0);
        runAudioMs(80, &monoOn);
        const bool monoOk = (p24->boardLatchedNoteCountForTesting(0) == 3 &&
                             p24->boardLatchedNoteCountForTesting(1) == 0 &&
                             p24->secondaryBoardSteppedBlocksForTesting() == steppedBeforeMono);
        runAudioMs(120, &monoOff);
        check(monoOk, "Mono mode routes overlapping notes to board 0 only without waking board 1");
    }

    // VA-c8..VA-c16 + Wave 2 UI Bug-Bash Regression Suite
    {
        auto regEd = std::make_unique<OpenVirusAEditor>(*proc);
        regEd->setSize(virusa::ui::kCanvasW, virusa::ui::kHeroH);
        auto& regPanel = regEd->panel();

        // VA-c8: HD44780 mirrored CGRAM codes 0x08..0x0F decode slot (ch & 7)
        uint8_t cgram[64]{};
        cgram[3] = 0x15u;
        check(virusa::ui::hd44780GlyphRow(0x08u, 3, cgram) == 0x15u &&
              virusa::ui::hd44780GlyphRow(0x00u, 3, cgram) == 0x15u,
              "VA-c8: HD44780 mirrored CGRAM 0x08..0x0F decodes custom glyphs (MIDI activity icon)");

        // VA-c9 & VA-c12: Multi Mix strips read actual Multi part Vol/Pan and provide right-click Value menu
        auto mSnap = proc->getUiSnapshot();
        mSnap.hasMultiParts = true;
        mSnap.multiPartVol[0] = 73;
        mSnap.multiPartPan[0] = 28;
        mSnap.multiPartVol[10] = 114;
        mSnap.multiPartPan[10] = 96;
        regEd->deepDrawer().syncMultiFromSnapshot(mSnap);
        check(regEd->deepDrawer().multiPartVolume(0) == 73 &&
              regEd->deepDrawer().multiPartPan(0) == 28 &&
              regEd->deepDrawer().multiPartVolume(10) == 114 &&
              regEd->deepDrawer().multiPartPan(10) == 96,
              "VA-c9: Multi Mix strips adopt actual Multi part volume and pan without 100/64 jump");

        std::vector<int> multiPanVals;
        auto multiPanMenu = regEd->deepDrawer().buildMultiCellContextMenu(0, true, multiPanVals);
        check(multiPanMenu.getNumItems() >= 3 &&
              std::find(multiPanVals.begin(), multiPanVals.end(), 64) != multiPanVals.end(),
              "VA-c12: Multi Mix Pan context menu exposes Value submenu including +0 center (64)");
        check(regEd->deepDrawer().applyMultiCellContextMenuResult(0, true, 2, multiPanVals) &&
              regEd->deepDrawer().multiPartPan(0) == 64,
              "VA-c12: Multi Mix Pan context menu Reset to Default centers part pan at 64");

        // VA-c10: F1+F2 linked filter Value menu applies to both Filter 1 and Filter 2
        juce::PopupMenu resMenu;
        std::vector<float> resVals;
        virusa::ui::buildParamContextMenu(proc->midiCc(), regEd->look(), "flt_resonance", resMenu, resVals);
        check(resVals.size() >= 5 &&
              virusa::ui::applyParamContextMenuResult(*proc, "flt_resonance", "flt_res2", 20004, resVals),
              "VA-c10: applyParamContextMenuResult succeeds on F1+F2 linked filter");
        const auto* r1 = proc->apvts().getParameter("flt_resonance");
        const auto* r2 = proc->apvts().getParameter("flt_res2");
        check(r1 != nullptr && r2 != nullptr && std::abs(r1->getValue() - r2->getValue()) < 1e-4f,
              "VA-c10: F1+F2 linked Value menu sets both Filter 1 and Filter 2 identically");

        // VA-c11 & ATC1-c11: Bipolar 0..127 Value submenu includes center 64 (+0) and parses formatted text
        juce::PopupMenu semiMenu;
        std::vector<float> semiVals;
        virusa::ui::buildParamContextMenu(proc->midiCc(), regEd->look(), "osc2_semitone", semiMenu, semiVals);
        auto* pSemi = proc->apvts().getParameter("osc2_semitone");
        bool foundCenter64 = false;
        for (float nv : semiVals) {
            if (pSemi != nullptr && juce::roundToInt(pSemi->convertFrom0to1(nv)) == 64)
                foundCenter64 = true;
        }
        check(foundCenter64, "VA-c11: Bipolar 0..127 Value submenu includes exact +0 center (64)");
        check(pSemi != nullptr &&
              juce::roundToInt(pSemi->convertFrom0to1(pSemi->getValueForText("12"))) == 76 &&
              juce::roundToInt(pSemi->convertFrom0to1(pSemi->getValueForText("+0"))) == 64,
              "ATC1-c11: Bipolar parameter parses formatted '12' -> 76 and '+0' -> 64");

        // VA-c16: ExtendedSettingsDialog Interface & HW ROM status label is top-left aligned without clipping
        if (auto* setBtn = findButtonByText(*regEd, "SETTINGS")) {
            if (setBtn->onClick != nullptr)
                setBtn->onClick();
            juce::TabbedComponent* tabs = findDescendant<juce::TabbedComponent>(*regEd, [](const juce::TabbedComponent&) { return true; });
            juce::Label* romLbl = nullptr;
            if (tabs != nullptr) {
                for (int t = 0; t < tabs->getNumTabs() && romLbl == nullptr; ++t) {
                    auto* tabComp = tabs->getTabContentComponent(t);
                    if (auto* vp = dynamic_cast<juce::Viewport*>(tabComp))
                        tabComp = vp->getViewedComponent();
                    if (tabComp != nullptr) {
                        romLbl = findDescendant<juce::Label>(*tabComp, [](const juce::Label& l) {
                            return l.getText().contains("SHA-256:");
                        });
                    }
                }
            }
            check(romLbl != nullptr &&
                  romLbl->getJustificationType() == juce::Justification::topLeft &&
                  romLbl->getHeight() >= 160,
                  "VA-c16: Interface & HW ROM status label uses top-left justification and unclipped height");
            if (setBtn->onClick != nullptr)
                setBtn->onClick();
        }

        // Wave 2: Double-click & resetParamToDefault clear active MIDI CC override even when host param equals default
        if (auto* uDet = proc->apvts().getParameter("openam_unison_detune")) {
            uDet->setValueNotifyingHost(uDet->getDefaultValue());
            const float defRaw = uDet->convertFrom0to1(uDet->getDefaultValue());
            proc->midiCc().assignCc("openam_unison_detune", 93);
            proc->midiCc().applyCc(93, 127);
            check(std::abs(proc->midiCc().valueFor("openam_unison_detune") - defRaw) > 5.0f,
                  "CC override moves effective value away from default while host stays at default");
            const juce::Point<float> detPt(1568.0f, 507.0f);
            regPanel.mouseDoubleClick(makeMouse(regPanel, detPt, juce::ModifierKeys::leftButtonModifier, detPt, 2));
            check(std::abs(proc->midiCc().valueFor("openam_unison_detune") - defRaw) < 0.05f,
                  "Wave 2: Double-click clears MIDI CC override even when host param equals default");
            proc->midiCc().applyCc(93, 127);
            proc->midiCc().resetParamToDefault("openam_unison_detune");
            check(std::abs(proc->midiCc().valueFor("openam_unison_detune") - defRaw) < 0.05f,
                  "Wave 2: resetParamToDefault clears MIDI CC override even when host param equals default");
            proc->midiCc().assignCc("openam_unison_detune", -1);
        }

        // Wave 2: Off-keybed glissando drag releases stuck mouse note & JUCE 8 secondary right-button mouseUp guard
        const auto kb = regPanel.keybedLogicalRect();
        const juce::Point<float> keyPt(kb.getX() + 25.0f, kb.getBottom() - 20.0f);
        regPanel.mouseDown(makeMouse(regPanel, keyPt, juce::ModifierKeys::leftButtonModifier, keyPt));
        pumpAudio(*proc);
        check(proc->heldNotesLo.load() != 0ULL || proc->heldNotesHi.load() != 0ULL,
              "Keybed mouseDown triggers note-on");
        regPanel.mouseUp(makeMouse(regPanel, keyPt, juce::ModifierKeys::rightButtonModifier, keyPt));
        pumpAudio(*proc);
        check(proc->heldNotesLo.load() != 0ULL || proc->heldNotesHi.load() != 0ULL,
              "Wave 2: Secondary right-button mouseUp does not kill active left-button keybed note");
        const juce::Point<float> offKbPt(kb.getX() + 25.0f, kb.getY() - 30.0f);
        regPanel.mouseDrag(makeMouse(regPanel, offKbPt, juce::ModifierKeys::leftButtonModifier, keyPt));
        pumpAudio(*proc);
        check(proc->heldNotesLo.load() == 0ULL && proc->heldNotesHi.load() == 0ULL,
              "Wave 2: Off-keybed glissando drag immediately releases held mouse note");
        regPanel.mouseUp(makeMouse(regPanel, offKbPt, juce::ModifierKeys::leftButtonModifier, keyPt));

        // MIDI Learn: arming via menu item 6, CC 120/121/123/124 guard, CC 0-119 capture, immediate apply, flushHostNotification, unlearn, banner & Esc cancel
        {
            const int childrenBefore = regEd->getNumChildComponents();
            juce::PopupMenu m;
            std::vector<float> mVals;
            virusa::ui::buildParamContextMenu(proc->midiCc(), regEd->look(), "flt_cutoff1", m, mVals);
            check(virusa::ui::applyParamContextMenuResult(*proc, "flt_cutoff1", {}, 6, mVals, &regPanel),
                  "MIDI Learn: menu item 6 arms flt_cutoff1");
            check(proc->midiCc().isLearning("flt_cutoff1"), "MIDI Learn: flt_cutoff1 is armed");
            check(proc->midiCc().learningDisplayName().isNotEmpty() &&
                  proc->midiCc().learningDisplayName() != "flt_cutoff1",
                  "MIDI Learn: learningDisplayName() returns friendly name");
            check(regEd->getNumChildComponents() == childrenBefore + 1,
                  "MIDI Learn: attaches LearnBanner to AudioProcessorEditor");

            // Armed menu shows Cancel MIDI Learn
            juce::PopupMenu armedMenu;
            virusa::ui::buildParamContextMenu(proc->midiCc(), regEd->look(), "flt_cutoff1", armedMenu, mVals);
            juce::PopupMenu::MenuItemIterator itArmed(armedMenu);
            std::vector<juce::String> armedLabels;
            while (itArmed.next())
                armedLabels.push_back(itArmed.getItem().text);
            check(armedLabels.size() >= 2 && armedLabels[1] == "Cancel MIDI Learn",
                  "MIDI Learn: armed context menu labels item 6 as Cancel MIDI Learn");

            // CC 120, 121, 123, 124 must not hijack armed MIDI Learn
            {
                juce::AudioBuffer<float> buf(2, 128);
                juce::MidiBuffer midi;
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 120, 0), 0);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 121, 0), 16);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 123, 0), 32);
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 124, 0), 48);
                proc->processBlock(buf, midi);
            }
            check(proc->midiCc().isLearning("flt_cutoff1") && proc->midiCc().assignment("flt_cutoff1") == -1,
                  "MIDI Learn: CC 120/121/123/124 ignored while armed");

            // CC 74 captured through processBlock and immediately applied
            {
                juce::AudioBuffer<float> buf(2, 128);
                juce::MidiBuffer midi;
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 74, 102), 8);
                proc->processBlock(buf, midi);
            }
            check(!proc->midiCc().isLearning() && proc->midiCc().assignment("flt_cutoff1") == 74,
                  "MIDI Learn: CC 74 captured onto flt_cutoff1 through processBlock");
            check(juce::roundToInt(proc->midiCc().valueFor("flt_cutoff1")) == 102,
                  "MIDI Learn: captured CC 74 immediately applies value 102");
            check(proc->midiCc().flushHostNotification(),
                  "MIDI Learn: flushHostNotification() fires once after capture");
            check(!proc->midiCc().flushHostNotification(),
                  "MIDI Learn: flushHostNotification() clears after flush");

            // CC 32 can be learned without changing currentBank
            const int bankBefore = proc->currentBank.load(std::memory_order_relaxed);
            proc->midiCc().startLearn("flt_resonance", &regPanel);
            {
                juce::AudioBuffer<float> buf(2, 128);
                juce::MidiBuffer midi;
                midi.addEvent(juce::MidiMessage::controllerEvent(1, 32, 3), 8);
                proc->processBlock(buf, midi);
            }
            check(!proc->midiCc().isLearning() && proc->midiCc().assignment("flt_resonance") == 32 &&
                  proc->currentBank.load(std::memory_order_relaxed) == bankBefore,
                  "MIDI Learn: CC 32 captured onto flt_resonance without switching bank");
            (void)proc->midiCc().flushHostNotification();

            // Unlearn via menu item 7 clears assignment and override
            check(virusa::ui::applyParamContextMenuResult(*proc, "flt_cutoff1", {}, 7, mVals, &regPanel),
                  "MIDI Learn: menu item 7 unlearns flt_cutoff1");
            check(proc->midiCc().assignment("flt_cutoff1") == -1,
                  "MIDI Learn: flt_cutoff1 unassigned after menu item 7");
            proc->midiCc().assignCc("flt_resonance", -1);

            // Esc cancels armed MIDI Learn on both editor and panel and dismisses LearnBanner
            proc->midiCc().startLearn("flt_cutoff1", &regPanel);
            check(regPanel.keyPressed(juce::KeyPress(juce::KeyPress::escapeKey)),
                  "MIDI Learn: Esc on panel cancels armed learn");
            check(!proc->midiCc().isLearning() && regEd->getNumChildComponents() == childrenBefore,
                  "MIDI Learn: panel Esc cancels learn and dismisses LearnBanner");

            proc->midiCc().startLearn("flt_cutoff1", &regPanel);
            check(regEd->keyPressed(juce::KeyPress(juce::KeyPress::escapeKey)),
                  "MIDI Learn: Esc on editor cancels armed learn");
            check(!proc->midiCc().isLearning() && regEd->getNumChildComponents() == childrenBefore,
                  "MIDI Learn: editor Esc cancels learn and dismisses LearnBanner");
        }

        // TX81Z-c13: Right-click + 1px drag on top-bar button never fires onClick
        if (auto* syxBtn = findButtonByText(*regEd, "SYX")) {
            bool rightFired = false;
            auto orig = syxBtn->onClick;
            syxBtn->onClick = [&]() { rightFired = true; };
            auto* bc = static_cast<juce::Component*>(syxBtn);
            const juce::Point<float> p0(8.0f, 8.0f);
            bc->mouseDown(makeMouse(*syxBtn, p0, juce::ModifierKeys::rightButtonModifier, p0));
            bc->mouseDrag(makeMouse(*syxBtn, p0.translated(1.0f, 1.0f), juce::ModifierKeys::rightButtonModifier, p0));
            bc->mouseUp(makeMouse(*syxBtn, p0.translated(1.0f, 1.0f), juce::ModifierKeys::rightButtonModifier, p0));
            syxBtn->onClick = std::move(orig);
            check(!rightFired, "TX81Z-c13: Right-click + 1px drag on top-bar button does not fire onClick");
        }
    }

    // Patch Volume changes every 16 samples: the board keeps the host value, and the next note plays as in a run
    // without them.
    {
        auto playAfter = [](bool automate, int& boardValue, int& hostValue) {
            auto floodProc = std::make_unique<OpenVirusAProcessor>();
            floodProc->prepareToPlay(48000.0, 512);
            auto run = [&](int numSamples, int blk, const juce::MidiBuffer& events, auto&& perBlock) {
                juce::AudioBuffer<float> buf(2, blk);
                double sum = 0.0;
                for (int pos = 0; pos < numSamples; pos += blk) {
                    perBlock();
                    buf.clear();
                    juce::MidiBuffer midi;
                    midi.addEvents(events, pos, blk, -pos);
                    floodProc->processBlock(buf, midi);
                    for (int c = 0; c < 2; ++c)
                        for (int i = 0; i < blk; ++i)
                            sum += static_cast<double>(buf.getSample(c, i)) * buf.getSample(c, i);
                }
                return 10.0 * std::log10(sum / (2.0 * numSamples) + 1e-30);
            };
            auto none = [] {};
            juce::MidiBuffer note;
            note.addEvent(juce::MidiMessage::noteOn(1, 48, static_cast<juce::uint8>(100)), 0);
            note.addEvent(juce::MidiMessage::noteOff(1, 48), 23040);
            floodProc->setCurrentProgram(0);
            run(120320, 512, {}, none);
            if (!floodProc->getUiSnapshot().booted)
                return std::numeric_limits<double>::quiet_NaN();
            auto* vol = floodProc->apvts().getParameter("patch_volume");
            const float start = vol->getValue();
            hostValue = juce::roundToInt(vol->convertFrom0to1(start));
            run(24000, 16, note, none);
            juce::Random rng(99);
            run(24000, 16, note, [&] {
                if (automate)
                    vol->setValueNotifyingHost(rng.nextFloat());
            });
            vol->setValueNotifyingHost(start);
            run(96256, 512, {}, none);
            const double after = run(24000, 16, note, none);
            boardValue = floodProc->getUiSnapshot().editBuffer[91];
            return after;
        };
        int boardValue = 0, hostValue = 0;
        const double control = playAfter(false, boardValue, hostValue);
        const double automated = playAfter(true, boardValue, hostValue);
        if (std::isfinite(control)) {
            std::printf("VA-c1 next note %.2f dB after the changes, %.2f dB without them; Patch Volume %d on the board, %d in the host\n",
                        automated, control, boardValue, hostValue);
            check(std::abs(automated - control) < 1.0 && boardValue == hostValue,
                  "After Patch Volume changes every 16 samples, the board keeps the host value and the next note keeps its level");
        }
    }

    std::printf("[SUMMARY] test_virusa_ui: %d passed, %d failed\n", gPass, gFail);
    return (gFail == 0) ? 0 : 1;
}
