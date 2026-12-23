/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 Alan Marcero (OpenAM-VirusA) */
#include "hw/VirusARomLoader.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#if defined(_WIN32)
 #ifndef NOMINMAX
  #define NOMINMAX
 #endif
 #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
 #endif
 #include <windows.h>
#else
 #include <dirent.h>
 #include <sys/stat.h>
 #include <unistd.h>
#endif

namespace virusa {

namespace {

constexpr size_t kMaxInflateBytes = 16u * 1024u * 1024u;
constexpr size_t kMaxInitialReserveBytes = 2u * 1024u * 1024u;

inline uint16_t readLE16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8));
}

inline uint32_t readLE32(const uint8_t* p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

inline uint32_t readBE32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline uint32_t rotl32(uint32_t v, int n) {
    return (v << n) | (v >> (32 - n));
}

inline uint32_t rotr32(uint32_t v, int n) {
    return (v >> n) | (v << (32 - n));
}

std::string toLowerCopy(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::string bytesToHex(const uint8_t* bytes, size_t len) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(len * 2, '0');
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(bytes[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[bytes[i] & 0x0Fu];
    }
    return out;
}

bool readFileBytes(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f)
        return false;
    const auto sz = f.tellg();
    if (sz <= 0 || sz > 32 * 1024 * 1024)
        return false;
    out.resize(static_cast<size_t>(sz));
    f.seekg(0);
    return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), sz));
}

// Minimal canonical Huffman table for RFC 1951 DEFLATE.
struct HuffTable {
    static constexpr int kMaxBits = 15;
    std::array<int, kMaxBits + 1> count{};
    std::vector<int> symbols;

    bool build(const int* lengths, int numSymbols) {
        count.fill(0);
        for (int i = 0; i < numSymbols; ++i) {
            if (lengths[i] < 0 || lengths[i] > kMaxBits)
                return false;
            ++count[static_cast<size_t>(lengths[i])];
        }
        if (count[0] == numSymbols) {
            symbols.clear();
            return true;
        }
        std::array<int, kMaxBits + 1> offs{};
        int left = 1;
        for (int len = 1; len <= kMaxBits; ++len) {
            left <<= 1;
            left -= count[static_cast<size_t>(len)];
            if (left < 0)
                return false;
        }
        offs[1] = 0;
        for (int len = 1; len < kMaxBits; ++len)
            offs[static_cast<size_t>(len + 1)] =
                offs[static_cast<size_t>(len)] + count[static_cast<size_t>(len)];
        symbols.assign(static_cast<size_t>(offs[kMaxBits] + count[kMaxBits]), 0);
        for (int sym = 0; sym < numSymbols; ++sym) {
            if (lengths[sym] == 0)
                continue;
            const auto l = static_cast<size_t>(lengths[sym]);
            symbols[static_cast<size_t>(offs[l]++)] = sym;
        }
        return true;
    }
};

struct BitReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;
    uint32_t bitBuf = 0;
    int bitCount = 0;

    bool ensure(int n) {
        while (bitCount < n) {
            if (pos >= size)
                return false;
            bitBuf |= uint32_t(data[pos++]) << bitCount;
            bitCount += 8;
        }
        return true;
    }

    int readBits(int n) {
        if (n == 0)
            return 0;
        if (!ensure(n))
            return -1;
        const int val = static_cast<int>(bitBuf & ((1u << n) - 1u));
        bitBuf >>= n;
        bitCount -= n;
        return val;
    }

    void alignByte() {
        bitBuf = 0;
        bitCount = 0;
    }

    int decode(const HuffTable& h) {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len <= HuffTable::kMaxBits; ++len) {
            const int b = readBits(1);
            if (b < 0)
                return -1;
            code |= b;
            const int cnt = h.count[static_cast<size_t>(len)];
            if (code - cnt < first)
                return h.symbols[static_cast<size_t>(index + (code - first))];
            index += cnt;
            first = (first + cnt) << 1;
            code <<= 1;
        }
        return -1;
    }
};

bool readSmfVlq(const uint8_t* data, size_t end, size_t& p, uint32_t& out) {
    out = 0;
    for (int i = 0; i < 4; ++i) {
        if (p >= end)
            return false;
        const uint8_t b = data[p++];
        out = (out << 7) | (b & 0x7Fu);
        if ((b & 0x80u) == 0)
            return true;
    }
    return false;
}

bool applyVirusASysexFrame(const uint8_t* msg, size_t len,
                           int& currentSector,
                           std::vector<uint8_t>& flash,
                           uint32_t& framesApplied) {
    if (len < 11 || msg[0] != 0xF0 || msg[len - 1] != 0xF7)
        return true;
    if (msg[1] != 0x00 || msg[2] != 0x20 || msg[3] != 0x33 || msg[4] != 0x01 || msg[5] != 0x50)
        return true;

    if (len == 11 && msg[6] == 0x7F) {
        const uint32_t ck = (uint32_t(msg[5]) + msg[6] + msg[7] + msg[8]) & 0x7Fu;
        if (ck != msg[9])
            return false;
        const uint8_t sec = msg[7];
        // Ignore 0x7F/0x7E programmer stub markers so Sectors 7 and 15 remain 0xFF.
        currentSector = (sec < 16) ? static_cast<int>(sec) : -1;
        return true;
    }

    if (len != 138)
        return true;

    uint32_t sum = 0;
    for (size_t i = 5; i < 136; ++i)
        sum += msg[i];
    if ((sum & 0x7Fu) != msg[136])
        return false;

    if (currentSector < 0 || currentSector >= 16)
        return true;

    const uint32_t hi = msg[6];
    const uint32_t lo = msg[7];
    const size_t secOff = (((hi << 2) | (lo & 3u)) * 64u);
    if (secOff + 64u > VirusARomImage::kSectorSize)
        return false;
    const size_t base = static_cast<size_t>(currentSector) * VirusARomImage::kSectorSize + secOff;
    if (base + 64u > flash.size())
        return false;

    // Virus A flash frames encode each byte low-nibble first.
    for (size_t k = 0; k < 64; ++k) {
        const uint8_t loNib = msg[8 + k * 2] & 0x0Fu;
        const uint8_t hiNib = msg[8 + k * 2 + 1] & 0x0Fu;
        flash[base + k] = static_cast<uint8_t>(loNib | (hiNib << 4));
    }
    ++framesApplied;
    return true;
}

bool decodeSmfToFlash(const uint8_t* data, size_t size,
                      std::vector<uint8_t>& flash,
                      uint32_t& framesApplied) {
    if (!data || size < 14 || std::memcmp(data, "MThd", 4) != 0)
        return false;
    const uint32_t hdrLen = readBE32(data + 4);
    if (size_t(hdrLen) > size - 8u)
        return false;
    size_t pos = 8u + size_t(hdrLen);
    int currentSector = -1;

    while (size - pos >= 8u) {
        const bool isTrack = std::memcmp(data + pos, "MTrk", 4) == 0;
        const uint32_t chunkLen = readBE32(data + pos + 4);
        pos += 8u;
        const size_t end = pos + std::min(size - pos, size_t(chunkLen));
        if (!isTrack) {
            pos = end;
            continue;
        }

        size_t p = pos;
        std::vector<uint8_t> frame;
        frame.reserve(160);
        while (p < end) {
            uint32_t delta = 0;
            if (!readSmfVlq(data, end, p, delta) || p >= end)
                break;
            const uint8_t st = data[p];
            if (st == 0xF0 || st == 0xF7) {
                ++p;
                uint32_t slen = 0;
                if (!readSmfVlq(data, end, p, slen) || size_t(slen) > end - p)
                    return false;
                if (st == 0xF0 && (slen == 10u || slen == 137u)) {
                    frame.clear();
                    frame.push_back(0xF0);
                    frame.insert(frame.end(), data + p, data + p + size_t(slen));
                    if (!applyVirusASysexFrame(frame.data(), frame.size(), currentSector, flash, framesApplied))
                        return false;
                }
                p += size_t(slen);
                continue;
            }
            if (st == 0xFF) {
                if (end - p < 2u)
                    break;
                p += 2u;
                uint32_t mlen = 0;
                if (!readSmfVlq(data, end, p, mlen) || size_t(mlen) > end - p)
                    break;
                p += size_t(mlen);
                continue;
            }
            break;
        }
        pos = end;
    }
    return true;
}

bool finalizeFlashImage(std::vector<uint8_t>&& flash,
                        const std::string& sourceLabel,
                        VirusARomImage& out) {
    out = VirusARomImage{};
    out.sourcePath = sourceLabel;
    if (flash.size() != VirusARomImage::kFlashSize) {
        out.statusMessage = "Expected 524,288-byte Virus A flash image";
        return false;
    }

    // Validate 8051 reset vector (LJMP 0x00D9) and firmware version signature.
    const bool hasReset = (flash[0] == 0x02 && flash[1] == 0x00 && flash[2] == 0xD9);
    std::string tag;
    static constexpr size_t kTagOff = 0x31B5A;
    for (size_t i = 0; i < 40 && kTagOff + i < flash.size(); ++i) {
        const uint8_t c = flash[kTagOff + i];
        if (c < 0x20 || c > 0x7E)
            break;
        tag.push_back(static_cast<char>(c));
    }
    static constexpr char kRomTagPrefix[10] = {
        '(', 'C', ')', char(0x41), char(0x43), char(0x43), char(0x45), char(0x53), char(0x53), '\0'
    };
    const bool hasTag = (tag.find(kRomTagPrefix) != std::string::npos);
    if (!hasReset || !hasTag) {
        out.statusMessage = "Image is not a valid Virus A OS 2.80 (v280g) ROM";
        return false;
    }

    out.crc32 = VirusARomLoader::computeCrc32(flash.data(), flash.size());
    out.sha1Hex = VirusARomLoader::computeSha1Hex(flash.data(), flash.size());
    out.sha256Hex = VirusARomLoader::computeSha256Hex(flash.data(), flash.size());
    out.versionTag = tag;
    out.officialV280g = (out.crc32 == VirusARomImage::kOfficialV280gCrc32 &&
                         out.sha1Hex == VirusARomImage::kOfficialV280gSha1);
    out.flash = std::move(flash);
    out.valid = true;
    out.statusMessage = out.officialV280g
        ? "Virus A OS 2.80 (v280g) verified"
        : ("Virus A ROM loaded (" + tag + ")");
    return true;
}

bool tryLoadFromZipBuffer(const uint8_t* data, size_t size,
                          const std::string& label, VirusARomImage& out) {
    if (size < 22)
        return false;
    const size_t searchStart = (size > 65557) ? (size - 65557) : 0;
    size_t eocd = size;
    for (size_t i = size - 22;; --i) {
        if (data[i] == 0x50 && data[i + 1] == 0x4B &&
            data[i + 2] == 0x05 && data[i + 3] == 0x06) {
            eocd = i;
            break;
        }
        if (i == searchStart)
            break;
    }
    if (eocd == size)
        return false;

    const uint16_t numEntries = readLE16(data + eocd + 10);
    const uint32_t cdOffset = readLE32(data + eocd + 16);
    if (size_t(cdOffset) >= size)
        return false;

    std::vector<uint8_t> firstMid;
    std::vector<uint8_t> secondMid;
    std::vector<uint8_t> rawBin;

    size_t pos = size_t(cdOffset);
    for (uint16_t e = 0; e < numEntries && size - pos >= 46u; ++e) {
        if (readLE32(data + pos) != 0x02014B50u)
            break;
        const uint16_t method = readLE16(data + pos + 10);
        const uint32_t compSize = readLE32(data + pos + 20);
        const uint32_t uncompSz = readLE32(data + pos + 24);
        const uint16_t nameLen = readLE16(data + pos + 28);
        const uint16_t extraLen = readLE16(data + pos + 30);
        const uint16_t cmtLen = readLE16(data + pos + 32);
        const uint32_t locOff = readLE32(data + pos + 42);
        if (size_t(nameLen) > size - pos - 46u)
            break;
        const std::string entryName(reinterpret_cast<const char*>(data + pos + 46u), nameLen);
        const size_t entrySpan = 46u + size_t(nameLen) + size_t(extraLen) + size_t(cmtLen);
        if (entrySpan > size - pos)
            break;
        pos += entrySpan;

        const std::string low = toLowerCopy(entryName);
        if (low.find("os chunks") != std::string::npos)
            continue;

        const bool isFirst = (low.find("first_a_28.mid") != std::string::npos);
        const bool isSecond = (low.find("second_a_28.mid") != std::string::npos);
        const bool isBin = (uncompSz == VirusARomImage::kFlashSize && low.size() >= 4 &&
                            low.compare(low.size() - 4, 4, ".bin") == 0);
        if (!isFirst && !isSecond && !isBin)
            continue;
        if (size_t(uncompSz) > kMaxInflateBytes || size_t(compSize) > kMaxInflateBytes)
            continue;
        if (size_t(locOff) > size || size - size_t(locOff) < 30u ||
            readLE32(data + size_t(locOff)) != 0x04034B50u)
            continue;

        const uint16_t lNameLen = readLE16(data + size_t(locOff) + 26u);
        const uint16_t lExtraLen = readLE16(data + size_t(locOff) + 28u);
        const size_t localHdrLen = 30u + size_t(lNameLen) + size_t(lExtraLen);
        if (localHdrLen > size - size_t(locOff))
            continue;
        const size_t dataOff = size_t(locOff) + localHdrLen;
        if (size_t(compSize) > size - dataOff)
            continue;

        std::vector<uint8_t> extracted;
        if (method == 0) {
            extracted.assign(data + dataOff, data + dataOff + size_t(compSize));
        }
        if (method == 8 &&
            !VirusARomLoader::inflateRaw(data + dataOff, size_t(compSize), extracted, size_t(uncompSz)))
            continue;
        if (method != 0 && method != 8)
            continue;

        if (isFirst)
            firstMid = std::move(extracted);
        if (isSecond)
            secondMid = std::move(extracted);
        if (isBin)
            rawBin = std::move(extracted);
    }

    if (!firstMid.empty() && !secondMid.empty())
        return VirusARomLoader::loadFromMidBuffers(firstMid.data(), firstMid.size(),
                                                   secondMid.data(), secondMid.size(),
                                                   label, out);
    if (rawBin.size() == VirusARomImage::kFlashSize)
        return finalizeFlashImage(std::move(rawBin), label, out);
    return false;
}

std::string cleanAsciiName(const uint8_t* p, size_t len) {
    std::string s;
    s.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        const uint8_t c = p[i];
        s.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : ' ');
    }
    while (!s.empty() && s.back() == ' ')
        s.pop_back();
    return s;
}

} // namespace

uint32_t VirusARomLoader::computeCrc32(const uint8_t* data, size_t size) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

std::string VirusARomLoader::computeSha1Hex(const uint8_t* data, size_t size) {
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    const uint64_t bitLen = uint64_t(size) * 8ULL;
    const size_t total = ((size + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(total, 0);
    if (size > 0)
        std::memcpy(msg.data(), data, size);
    msg[size] = 0x80;
    for (int i = 0; i < 8; ++i)
        msg[total - 1 - static_cast<size_t>(i)] = static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFu);

    uint32_t w[80]{};
    for (size_t off = 0; off < total; off += 64) {
        for (int i = 0; i < 16; ++i)
            w[i] = readBE32(msg.data() + off + size_t(i) * 4);
        for (int i = 16; i < 80; ++i)
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0;
            uint32_t k = 0;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            }
            if (i >= 20 && i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            }
            if (i >= 40 && i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            }
            if (i >= 60) {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl32(b, 30);
            b = a;
            a = temp;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    uint8_t digest[20]{};
    for (int i = 0; i < 5; ++i) {
        digest[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
    return bytesToHex(digest, sizeof(digest));
}

std::string VirusARomLoader::computeSha256Hex(const uint8_t* data, size_t size) {
    static constexpr uint32_t kK[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    const uint64_t bitLen = uint64_t(size) * 8ULL;
    const size_t total = ((size + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(total, 0);
    if (size > 0)
        std::memcpy(msg.data(), data, size);
    msg[size] = 0x80;
    for (int i = 0; i < 8; ++i)
        msg[total - 1 - static_cast<size_t>(i)] = static_cast<uint8_t>((bitLen >> (i * 8)) & 0xFFu);

    uint32_t w[64]{};
    for (size_t off = 0; off < total; off += 64) {
        for (int i = 0; i < 16; ++i)
            w[i] = readBE32(msg.data() + off + size_t(i) * 4);
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + s1 + ch + kK[i] + w[i];
            const uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = s0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    uint8_t digest[32]{};
    for (int i = 0; i < 8; ++i) {
        digest[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFFu);
    }
    return bytesToHex(digest, sizeof(digest));
}

bool VirusARomLoader::inflateRaw(const uint8_t* src, size_t srcLen,
                                 std::vector<uint8_t>& out, size_t expectedLen) {
    static constexpr int kLenBase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static constexpr int kLenExt[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static constexpr int kDistBase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static constexpr int kDistExt[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    static constexpr int kCodeOrder[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };

    out.clear();
    if ((!src && srcLen > 0) || expectedLen > kMaxInflateBytes)
        return false;
    if (expectedLen > 0)
        out.reserve(std::min(expectedLen, kMaxInitialReserveBytes));

    BitReader br{ src, srcLen, 0, 0, 0 };
    int bfinal = 0;
    do {
        bfinal = br.readBits(1);
        const int btype = br.readBits(2);
        if (bfinal < 0 || btype < 0 || btype == 3)
            return false;

        if (btype == 0) {
            br.alignByte();
            if (br.size - br.pos < 4u)
                return false;
            const uint16_t len = readLE16(br.data + br.pos);
            const uint16_t nlen = readLE16(br.data + br.pos + 2u);
            br.pos += 4u;
            if ((len ^ 0xFFFFu) != nlen || size_t(len) > br.size - br.pos ||
                size_t(len) > kMaxInflateBytes - out.size())
                return false;
            out.insert(out.end(), br.data + br.pos, br.data + br.pos + size_t(len));
            br.pos += size_t(len);
            continue;
        }

        HuffTable litLenHuff;
        HuffTable distHuff;
        if (btype == 1) {
            int ll[288]{};
            int dl[32]{};
            for (int i = 0; i <= 143; ++i) ll[i] = 8;
            for (int i = 144; i <= 255; ++i) ll[i] = 9;
            for (int i = 256; i <= 279; ++i) ll[i] = 7;
            for (int i = 280; i <= 287; ++i) ll[i] = 8;
            for (int i = 0; i < 32; ++i) dl[i] = 5;
            if (!litLenHuff.build(ll, 288) || !distHuff.build(dl, 32))
                return false;
        }
        if (btype == 2) {
            const int hlitRaw = br.readBits(5);
            const int hdistRaw = br.readBits(5);
            const int hclenRaw = br.readBits(4);
            if (hlitRaw < 0 || hdistRaw < 0 || hclenRaw < 0)
                return false;
            const int hlit = hlitRaw + 257;
            const int hdist = hdistRaw + 1;
            const int hclen = hclenRaw + 4;
            if (hlit > 286 || hdist > 30 || hclen > 19)
                return false;

            int cl[19]{};
            for (int i = 0; i < hclen; ++i) {
                const int v = br.readBits(3);
                if (v < 0)
                    return false;
                cl[kCodeOrder[i]] = v;
            }
            HuffTable codeHuff;
            if (!codeHuff.build(cl, 19))
                return false;

            std::vector<int> lengths(static_cast<size_t>(hlit + hdist), 0);
            int idx = 0;
            while (idx < hlit + hdist) {
                const int sym = br.decode(codeHuff);
                if (sym < 0 || sym > 18)
                    return false;
                if (sym < 16) {
                    lengths[static_cast<size_t>(idx++)] = sym;
                    continue;
                }
                if (sym == 16) {
                    if (idx == 0)
                        return false;
                    const int repRaw = br.readBits(2);
                    if (repRaw < 0)
                        return false;
                    const int rep = repRaw + 3;
                    if (idx + rep > hlit + hdist)
                        return false;
                    const int prev = lengths[static_cast<size_t>(idx - 1)];
                    for (int r = 0; r < rep; ++r)
                        lengths[static_cast<size_t>(idx++)] = prev;
                    continue;
                }
                const int repRaw = (sym == 17) ? br.readBits(3) : br.readBits(7);
                if (repRaw < 0)
                    return false;
                const int rep = repRaw + ((sym == 17) ? 3 : 11);
                if (idx + rep > hlit + hdist)
                    return false;
                idx += rep;
            }
            if (!litLenHuff.build(lengths.data(), hlit) ||
                !distHuff.build(lengths.data() + hlit, hdist))
                return false;
        }

        for (;;) {
            const int sym = br.decode(litLenHuff);
            if (sym < 0)
                return false;
            if (sym < 256) {
                if (out.size() >= kMaxInflateBytes)
                    return false;
                out.push_back(static_cast<uint8_t>(sym));
                continue;
            }
            if (sym == 256)
                break;

            const int lidx = sym - 257;
            if (lidx < 0 || lidx >= 29)
                return false;
            const int ext = br.readBits(kLenExt[lidx]);
            if (ext < 0)
                return false;
            const int matchLen = kLenBase[lidx] + ext;

            const int dsym = br.decode(distHuff);
            if (dsym < 0 || dsym >= 30)
                return false;
            const int dext = br.readBits(kDistExt[dsym]);
            if (dext < 0)
                return false;
            const size_t dist = static_cast<size_t>(kDistBase[dsym] + dext);
            if (dist == 0 || dist > out.size() ||
                static_cast<size_t>(matchLen) > kMaxInflateBytes - out.size())
                return false;
            const size_t mpos = out.size() - dist;
            for (int k = 0; k < matchLen; ++k)
                out.push_back(out[mpos + static_cast<size_t>(k)]);
        }
    } while (!bfinal);
    return true;
}

bool VirusARomLoader::loadFromMidBuffers(const uint8_t* firstData, size_t firstSize,
                                         const uint8_t* secondData, size_t secondSize,
                                         const std::string& sourceLabel, VirusARomImage& out) {
    std::vector<uint8_t> flash(VirusARomImage::kFlashSize, 0xFF);
    uint32_t frames = 0;
    if (!decodeSmfToFlash(firstData, firstSize, flash, frames) ||
        !decodeSmfToFlash(secondData, secondSize, flash, frames)) {
        out = VirusARomImage{};
        out.statusMessage = "Failed decoding Virus A OS 2.80 MIDI SysEx stream";
        return false;
    }
    if (frames < 7000) {
        out = VirusARomImage{};
        out.statusMessage = "Incomplete Virus A OS 2.80 MIDI image (missing First/Second pair)";
        return false;
    }
    return finalizeFlashImage(std::move(flash), sourceLabel, out);
}

bool VirusARomLoader::loadFromMidPair(const std::string& firstMidPath,
                                      const std::string& secondMidPath,
                                      VirusARomImage& out) {
    std::vector<uint8_t> a;
    std::vector<uint8_t> b;
    if (!readFileBytes(firstMidPath, a) || !readFileBytes(secondMidPath, b)) {
        out = VirusARomImage{};
        out.statusMessage = "Unable to read First_A_28.mid / second_A_28.mid pair";
        return false;
    }
    return loadFromMidBuffers(a.data(), a.size(), b.data(), b.size(), firstMidPath, out);
}

bool VirusARomLoader::loadFromMemory(const uint8_t* data, size_t size,
                                     const std::string& sourceLabel, VirusARomImage& out) {
    out = VirusARomImage{};
    out.sourcePath = sourceLabel;
    if (!data || size < 64) {
        out.statusMessage = "File too small to be a Virus A OS 2.80 ROM";
        return false;
    }

    if (data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04) {
        if (tryLoadFromZipBuffer(data, size, sourceLabel, out))
            return true;
    }

    if (size == VirusARomImage::kFlashSize) {
        std::vector<uint8_t> copy(data, data + size);
        return finalizeFlashImage(std::move(copy), sourceLabel, out);
    }

    out.statusMessage = "Not a recognized Virus A OS 2.80 archive (.zip, .mid pair, or 512 KB .bin)";
    return false;
}

namespace {

std::string pathBaseName(const std::string& p) {
    const size_t pos = p.find_last_of("/\\");
    if (pos == std::string::npos)
        return p;
    return p.substr(pos + 1);
}

std::string pathParentDir(const std::string& p) {
    const size_t pos = p.find_last_of("/\\");
    if (pos == std::string::npos)
        return ".";
    if (pos == 0)
        return p.substr(0, 1);
    return p.substr(0, pos);
}

std::string pathJoin(const std::string& a, const std::string& b) {
    if (a.empty())
        return b;
    const char last = a.back();
    if (last == '/' || last == '\\')
        return a + b;
#if defined(_WIN32)
    return a + "\\" + b;
#else
    return a + "/" + b;
#endif
}

std::string currentWorkDir() {
#if defined(_WIN32)
    char buf[MAX_PATH]{};
    const DWORD n = GetCurrentDirectoryA(MAX_PATH, buf);
    return (n > 0 && n < MAX_PATH) ? std::string(buf, n) : ".";
#else
    char buf[4096]{};
    return (getcwd(buf, sizeof(buf)) != nullptr) ? std::string(buf) : ".";
#endif
}

// Portable directory listing without std::filesystem.
std::vector<std::string> listRegularFilesInDir(const std::string& dir) {
    std::vector<std::string> out;
#if defined(_WIN32)
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA(pathJoin(dir, "*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE)
        return out;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            out.emplace_back(fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR* d = opendir(dir.c_str());
    if (d == nullptr)
        return out;
    while (struct dirent* ent = readdir(d)) {
        if (ent->d_name[0] == '.' && (ent->d_name[1] == '\0' || (ent->d_name[1] == '.' && ent->d_name[2] == '\0')))
            continue;
        struct stat st{};
        const std::string full = pathJoin(dir, ent->d_name);
        if (stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode))
            out.emplace_back(ent->d_name);
    }
    closedir(d);
#endif
    return out;
}

} // namespace

bool VirusARomLoader::loadFromFile(const std::string& path, VirusARomImage& out) {
    const std::string low = toLowerCopy(pathBaseName(path));

    // If user selected First_A_28.mid or second_A_28.mid, pair it automatically with its sibling.
    if (low.size() >= 4 && low.compare(low.size() - 4, 4, ".mid") == 0) {
        const std::string dir = pathParentDir(path);
        std::string firstPath;
        std::string secondPath;
        for (const auto& name : listRegularFilesInDir(dir)) {
            const std::string fn = toLowerCopy(name);
            if (fn.find("first_a_28.mid") != std::string::npos)
                firstPath = pathJoin(dir, name);
            if (fn.find("second_a_28.mid") != std::string::npos)
                secondPath = pathJoin(dir, name);
        }
        if (!firstPath.empty() && !secondPath.empty())
            return loadFromMidPair(firstPath, secondPath, out);
    }

    std::vector<uint8_t> buf;
    if (!readFileBytes(path, buf)) {
        out = VirusARomImage{};
        out.statusMessage = "Unable to open ROM file: " + path;
        return false;
    }
    return loadFromMemory(buf.data(), buf.size(), path, out);
}

std::string VirusARomLoader::findDefaultRomPath() {
    std::vector<std::string> searchDirs;

    auto addHomeDirs = [&searchDirs](const char* root) {
        if (root == nullptr || root[0] == '\0')
            return;
        const std::string home(root);
        searchDirs.push_back(pathJoin(pathJoin(pathJoin(home, "Documents"), "Alan Marcero"), pathJoin("OpenAM-VirusA", "ROMs")));
        searchDirs.push_back(pathJoin(pathJoin(home, "Documents"), pathJoin("OpenAM-VirusA", "ROMs")));
        searchDirs.push_back(pathJoin(home, "Downloads"));
    };
    addHomeDirs(std::getenv("USERPROFILE"));
    addHomeDirs(std::getenv("HOME"));
    const std::string cwd = currentWorkDir();
    searchDirs.push_back(cwd);
    searchDirs.push_back(pathJoin(cwd, "roms"));

    auto matchesVirusA = [](const std::string& name) {
        const std::string low = toLowerCopy(name);
        const bool isVirus = (low.find("virus") != std::string::npos) ||
                             (low.find("first_a_28") != std::string::npos);
        const bool okExt = (low.size() >= 4 &&
                            (low.compare(low.size() - 4, 4, ".zip") == 0 ||
                             low.compare(low.size() - 4, 4, ".bin") == 0 ||
                             low.compare(low.size() - 4, 4, ".mid") == 0));
        return isVirus && okExt;
    };

    for (const auto& dir : searchDirs) {
        for (const auto& name : listRegularFilesInDir(dir)) {
            if (!matchesVirusA(name))
                continue;
            const std::string full = pathJoin(dir, name);
            VirusARomImage probe;
            if (loadFromFile(full, probe) && probe.valid)
                return full;
        }
    }
    return {};
}

std::vector<FactoryPresetInfo> VirusARomLoader::extractFactoryPresets(const VirusARomImage& rom) {
    std::vector<FactoryPresetInfo> list;
    if (!rom.valid || rom.flash.size() != VirusARomImage::kFlashSize)
        return list;
    list.reserve(384);

    // Sector 10 = Bank C (128 Singles, 256 B each, name at +240..+249, cat1/cat2 at +251/+252).
    for (uint8_t p = 0; p < 128; ++p) {
        const uint8_t* slot = rom.flash.data() + 0x50000u + size_t(p) * 256u;
        FactoryPresetInfo info;
        info.bank = 2;
        info.program = p;
        info.name = cleanAsciiName(slot + 240, 10);
        info.category1 = slot[251];
        info.category2 = slot[252];
        list.push_back(std::move(info));
    }
    // Sector 11 = Bank D (128 Singles).
    for (uint8_t p = 0; p < 128; ++p) {
        const uint8_t* slot = rom.flash.data() + 0x58000u + size_t(p) * 256u;
        FactoryPresetInfo info;
        info.bank = 3;
        info.program = p;
        info.name = cleanAsciiName(slot + 240, 10);
        info.category1 = slot[251];
        info.category2 = slot[252];
        list.push_back(std::move(info));
    }
    // Sector 9 = Multi (128 Multis, 256 B each, name at +4..+13).
    for (uint8_t p = 0; p < 128; ++p) {
        const uint8_t* slot = rom.flash.data() + 0x48000u + size_t(p) * 256u;
        FactoryPresetInfo info;
        info.bank = 4;
        info.program = p;
        info.name = cleanAsciiName(slot + 4, 10);
        list.push_back(std::move(info));
    }
    return list;
}

} // namespace virusa
