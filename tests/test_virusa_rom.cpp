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

// Build a synthetic minimal SMF containing Virus A SysEx frames to test parser logic without external files.
void testSyntheticSmfDecoder() {
    std::vector<uint8_t> flash(virusa::VirusARomImage::kFlashSize, 0xFF);
    flash[0] = 0x02;
    flash[1] = 0x00;
    flash[2] = 0xD9;
    static constexpr char kTag[] = {
        '(', 'C', ')', char(0x41), char(0x43), char(0x43), char(0x45), char(0x53), char(0x53),
        ' ', '[', 'S', 'Y', 'N', 'T', 'H', 'E', 'T', 'I', 'C', '-', 'T', 'E', 'S', 'T', ']',
        '[', 'v', '2', '8', '0', 'g', ']', '\0'
    };
    std::memcpy(flash.data() + 0x31B5A, kTag, sizeof(kTag) - 1);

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

void writeLE16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void writeLE32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1u] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    buf[off + 2u] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    buf[off + 3u] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void testMalformedZipBounds() {
    auto buildZipWithLocOff = [](uint32_t locOff, uint32_t compSz, uint32_t uncompSz,
                                 uint16_t extraLen, uint16_t cmtLen) {
        const std::string name = "rom.bin";
        const size_t cdOff = 30u;
        const size_t cdSz = 46u + name.size();
        const size_t eocdOff = cdOff + cdSz;
        std::vector<uint8_t> z(eocdOff + 22u, 0u);
        // Local header magic so loadFromMemory dispatches to the ZIP parser.
        writeLE32(z, 0u, 0x04034B50u);
        // Central directory entry.
        writeLE32(z, cdOff + 0u, 0x02014B50u);
        writeLE16(z, cdOff + 10u, 0u); // stored
        writeLE32(z, cdOff + 20u, compSz);
        writeLE32(z, cdOff + 24u, uncompSz);
        writeLE16(z, cdOff + 28u, static_cast<uint16_t>(name.size()));
        writeLE16(z, cdOff + 30u, extraLen);
        writeLE16(z, cdOff + 32u, cmtLen);
        writeLE32(z, cdOff + 42u, locOff);
        std::memcpy(z.data() + cdOff + 46u, name.data(), name.size());
        // EOCD record.
        writeLE32(z, eocdOff + 0u, 0x06054B50u);
        writeLE16(z, eocdOff + 8u, 1u);
        writeLE16(z, eocdOff + 10u, 1u);
        writeLE32(z, eocdOff + 12u, static_cast<uint32_t>(cdSz));
        writeLE32(z, eocdOff + 16u, static_cast<uint32_t>(cdOff));
        return z;
    };

    virusa::VirusARomImage img;
    const auto zWrap = buildZipWithLocOff(0xFFFFFFF0u, 16u, 16u, 0u, 0u);
    check(!virusa::VirusARomLoader::loadFromMemory(zWrap.data(), zWrap.size(), "wrap.zip", img) && !img.valid,
          "Malformed ZIP with locOff=0xFFFFFFF0 (locOff+30 overflow) is cleanly rejected");
    const auto zMax = buildZipWithLocOff(0xFFFFFFFFu, 16u, 16u, 0u, 0u);
    check(!virusa::VirusARomLoader::loadFromMemory(zMax.data(), zMax.size(), "max.zip", img) && !img.valid,
          "Malformed ZIP with locOff=0xFFFFFFFF is cleanly rejected");
    const auto zHuge = buildZipWithLocOff(0u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0u, 0u);
    check(!virusa::VirusARomLoader::loadFromMemory(zHuge.data(), zHuge.size(), "huge.zip", img) && !img.valid,
          "Malformed ZIP with oversized compSize/uncompSz is cleanly rejected");
    const auto zSpan = buildZipWithLocOff(0u, 0u, 0u, 0xFFFFu, 0xFFFFu);
    check(!virusa::VirusARomLoader::loadFromMemory(zSpan.data(), zSpan.size(), "span.zip", img) && !img.valid,
          "Malformed ZIP with oversized central directory extra/comment fields is cleanly rejected");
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
    check(rom.officialV280g, "Recognized as official Virus A OS 2.80 (v280g)");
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
    testMalformedZipBounds();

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
