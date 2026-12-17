/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "PluginEditor.h"
#include "PluginProcessor.h"
#include "VirusAParams.h"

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

    // Initial UNDO/REDO button enable state and empty-stack Cmd+Z.
    {
        auto* undoBtn = findButtonByText(*editor, "UNDO");
        auto* redoBtn = findButtonByText(*editor, "REDO");
        check(undoBtn != nullptr && !undoBtn->isEnabled(), "UNDO button starts disabled when stack is empty");
        check(redoBtn != nullptr && !redoBtn->isEnabled(), "REDO button starts disabled when stack is empty");
        check(!editor->keyPressed(juce::KeyPress('z', juce::ModifierKeys::commandModifier, 0)),
              "Cmd+Z returns false when undo stack is empty");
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
                  VirusADeepDrawer::formatParamValue(*d, 0) == "0" &&
                  VirusADeepDrawer::formatParamValue(*d, 64) == "64",
                  "arp_swing is unipolar (default 0)");
        }
        {
            const auto* d = findDeepParam("flt_kt_base");
            check(d != nullptr && !d->bipolar && d->defaultVal == 36 &&
                  VirusADeepDrawer::formatParamValue(*d, 36) == "36",
                  "flt_kt_base is unipolar (default 36)");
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
        {
            const auto* d = findDeepParam("osc2_fm_mode");
            check(d != nullptr && d->page == SysExPage::PageB && d->paramIdx == 34 && d->maxVal == 11 &&
                  !d->bipolar && VirusADeepDrawer::formatParamValue(*d, 0) == "0",
                  "osc2_fm_mode is PageB #34 unipolar (0..11)");
        }
        const auto* w1 = findDeepParam("osc1_wave_sel");
        const auto* w2 = findDeepParam("osc2_wave_sel");
        check(w1 != nullptr && w1->maxVal == 63 && w2 != nullptr && w2->maxVal == 63,
              "osc1_wave_sel and osc2_wave_sel maxVal is 63");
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
        const bool badRename = proc->renameUserPatchBank("user_ValidBank", "../nope");
        const bool renamed = proc->renameUserPatchBank("user_ValidBank", "RenamedBank");
        const bool duped = proc->duplicateUserPatchBank("user_RenamedBank");
        const bool del1 = proc->deleteUserPatchBank("user_RenamedBank");
        const bool del2 = proc->deleteUserPatchBank("user_RenamedBank Copy");
        check(created && saved && !badRename && renamed && duped && del1 && del2,
              "Valid user-bank create/save/rename/duplicate/delete succeed under isolated root");

        (void)tmpRoot.deleteRecursively();
    }

    // 13. Snapshot ROM CRC32, ExtendedSettingsDialog scroll/zero-latency sync, and NaN host BPM guard.
    {
        const auto snap = proc->getUiSnapshot();
        check(!snap.romOfficial || snap.romCrc32 == 0x087cd808u,
              "UiSnapshotPod exposes official OS 2.80 ROM CRC32");

        suite::ExtendedSettings extInit;
        extInit.rt.zeroLatencyMode = true;
        extInit.rt.limiterMode = static_cast<int>(suite::SafetyLimiter::Mode::Lookahead);
        suite::ExtendedSettings latest = extInit;
        suite::ExtendedSettingsDialog::Callbacks cb;
        cb.onSettingsChanged = [&latest](const suite::ExtendedSettings& next) { latest = next; };
        suite::ExtendedSettingsDialog dlg(extInit, nullptr, nullptr, {}, std::move(cb), "OpenAM-VirusA");
        dlg.setSize(848, 318);

        auto* tabs = findDescendant<juce::TabbedComponent>(dlg, [](const juce::TabbedComponent&) { return true; });
        auto* vp = (tabs != nullptr) ? dynamic_cast<juce::Viewport*>(tabs->getTabContentComponent(0)) : nullptr;
        check(vp != nullptr && vp->getViewedComponent() != nullptr && vp->getViewedComponent()->getHeight() >= 304,
              "Audio & Latency tab wraps controls in a Viewport tall enough for minimum editor size");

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

    std::printf("[SUMMARY] test_virusa_ui: %d passed, %d failed\n", gPass, gFail);
    return (gFail == 0) ? 0 : 1;
}
