/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace virusa {

struct VirusARomImage {
    static constexpr size_t kFlashSize = 524288; // AM29F040 512 KB (16 x 32 KB sectors)
    static constexpr size_t kSectorSize = 32768;
    static constexpr uint32_t kOfficialV280gCrc32 = 0x087cd808u;
    static constexpr const char* kOfficialV280gSha1 = "fe3310a165c208473822455c75ee5b2a6de34bc8";
    static constexpr const char* kOfficialDownloadUrl =
        "https://www.virus.info/download/248/Virus-A-Series-OS-2.80-English";

    std::vector<uint8_t> flash; // 524,288 bytes
    uint32_t crc32 = 0;
    std::string sha1Hex;
    std::string sha256Hex;
    std::string versionTag;
    std::string sourcePath;
    std::string statusMessage;
    bool valid = false;
    bool officialV280g = false;
};

struct FactoryPresetInfo {
    std::string name;
    uint8_t bank = 0;    // 0=A, 1=B, 2=C, 3=D, 4=Multi
    uint8_t program = 0; // 0..127
    uint8_t category1 = 0;
    uint8_t category2 = 0;
};

class VirusARomLoader {
public:
    static bool loadFromFile(const std::string& path, VirusARomImage& out);
    static bool loadFromMidPair(const std::string& firstMidPath,
                                const std::string& secondMidPath,
                                VirusARomImage& out);
    static bool loadFromMemory(const uint8_t* data, size_t size,
                               const std::string& sourceLabel, VirusARomImage& out);
    static bool loadFromMidBuffers(const uint8_t* firstData, size_t firstSize,
                                   const uint8_t* secondData, size_t secondSize,
                                   const std::string& sourceLabel, VirusARomImage& out);

    // Search standard user Documents / Downloads / workspace directories.
    static std::string findDefaultRomPath();

    // Parse all 128 Bank C, 128 Bank D, and 128 Multi presets directly from ROM sectors 9..11.
    static std::vector<FactoryPresetInfo> extractFactoryPresets(const VirusARomImage& rom);

    // Pure checksum helpers (no external dependencies).
    static uint32_t computeCrc32(const uint8_t* data, size_t size);
    static std::string computeSha1Hex(const uint8_t* data, size_t size);
    static std::string computeSha256Hex(const uint8_t* data, size_t size);
    static bool inflateRaw(const uint8_t* src, size_t srcLen,
                           std::vector<uint8_t>& out, size_t expectedLen = 0);
};

} // namespace virusa
