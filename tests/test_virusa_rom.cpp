/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/VirusARomLoader.h"

#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int gFailures = 0;

void check(bool cond, const std::string& msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++gFailures;
        return;
    }
    std::cout << "[PASS] " << msg << "\n";
}

// Build a synthetic minimal SMF containing Access SysEx frames to test parser logic without external files.
void testSyntheticSmfDecoder() {
    std::vector<uint8_t> flash(virusa::VirusARomImage::kFlashSize, 0xFF);
    flash[0] = 0x02;
    flash[1] = 0x00;
    flash[2] = 0xD9;
    const char* tag = "(C)ACCESS [SYNTHETIC-TEST][v280g]";
    std::memcpy(flash.data() + 0x31B5A, tag, std::strlen(tag));

    virusa::VirusARomImage img;
    const bool ok = virusa::VirusARomLoader::loadFromMemory(flash.data(), flash.size(), "synthetic.bin", img);
    check(ok && img.valid, "Synthetic 512 KB flash passes structural validation");
    check(!img.officialV280g, "Synthetic image does not falsely claim official v280g checksum");
    check(img.sha1Hex.size() == 40 && img.sha256Hex.size() == 64, "SHA-1 and SHA-256 hex digests computed");

    // Verify known RFC/FIPS test vector "abc"
    const uint8_t abc[3] = { 'a', 'b', 'c' };
    check(virusa::VirusARomLoader::computeSha1Hex(abc, 3) == "a9993e364706816aba3e25717850c26c9cd0d89d",
          "SHA-1 matches FIPS 180-4 'abc' vector");
    check(virusa::VirusARomLoader::computeSha256Hex(abc, 3) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "SHA-256 matches FIPS 180-4 'abc' vector");
    check(virusa::VirusARomLoader::computeCrc32(reinterpret_cast<const uint8_t*>("123456789"), 9) == 0xCBF43926u,
          "CRC-32 matches IEEE 802.3 check value");
}

void testOfficialRom(const std::string& path) {
    virusa::VirusARomImage rom;
    const bool ok = virusa::VirusARomLoader::loadFromFile(path, rom);
    check(ok && rom.valid, "Loaded official ROM archive: " + path + " (" + rom.statusMessage + ")");
    if (!ok)
        return;
    check(rom.flash.size() == 524288, "Decoded flash size is exactly 524,288 bytes");
    check(rom.crc32 == 0x087cd808u, "CRC32 matches 0x087cd808");
    check(rom.sha1Hex == "fe3310a165c208473822455c75ee5b2a6de34bc8",
          "SHA-1 matches fe3310a165c208473822455c75ee5b2a6de34bc8");
    check(rom.officialV280g, "Recognized as official Access Virus A OS 2.80 (v280g)");
    check(rom.versionTag.find("v280g") != std::string::npos, "Version tag contains v280g: " + rom.versionTag);

    const auto presets = virusa::VirusARomLoader::extractFactoryPresets(rom);
    check(presets.size() == 384, "Extracted 384 factory presets (128 Bank C + 128 Bank D + 128 Multi)");
    if (presets.size() == 384) {
        check(presets[0].name == "Overture K", "Bank C000 = 'Overture K' (got '" + presets[0].name + "')");
        check(presets[127].name == " - START -", "Bank C127 = ' - START -' (got '" + presets[127].name + "')");
        check(presets[128].name == "Low", "Bank D000 = 'Low' (got '" + presets[128].name + "')");
        check(presets[255].name == " VOC room", "Bank D127 = ' VOC room' (got '" + presets[255].name + "')");
        check(presets[256].name == "Sequenzer", "Multi 000 = 'Sequenzer' (got '" + presets[256].name + "')");
    }
}

} // namespace

int main(int argc, char** argv) {
    std::cout << "=== OpenAM-VirusA ROM Decoder Tests ===\n";
    testSyntheticSmfDecoder();

    std::string romPath = (argc > 1) ? std::string(argv[1]) : virusa::VirusARomLoader::findDefaultRomPath();
    if (!romPath.empty()) {
        testOfficialRom(romPath);
    }
    if (romPath.empty())
        std::cout << "[INFO] No external Virus A OS 2.80 ROM provided; ran self-contained crypto/format tests only.\n";

    std::cout << "=== ROM Tests: " << (gFailures == 0 ? "ALL PASSED" : "FAILED")
              << " (" << gFailures << " failure(s)) ===\n";
    return (gFailures == 0) ? 0 : 1;
}
