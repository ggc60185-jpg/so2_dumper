// so2_dumper by kvuco.

#include "sha256.h"

#include <array>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace standoff2 {
namespace {

constexpr std::array<uint32_t, 64> kRoundConstants = {
        0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1,
        0x923F82A4, 0xAB1C5ED5, 0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
        0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174, 0xE49B69C1, 0xEFBE4786,
        0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
        0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147,
        0x06CA6351, 0x14292967, 0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
        0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85, 0xA2BFE8A1, 0xA81A664B,
        0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
        0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A,
        0x5B9CCA4F, 0x682E6FF3, 0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
        0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
};

uint32_t rotate_right(uint32_t value, uint32_t count) {
    return (value >> count) | (value << (32U - count));
}

class Sha256 {
public:
    void update(const uint8_t *data, size_t size) {
        for (size_t index = 0; index < size; ++index) {
            block_[block_size_++] = data[index];
            if (block_size_ == block_.size()) {
                transform();
                bit_count_ += 512;
                block_size_ = 0;
            }
        }
    }

    std::array<uint8_t, 32> finish() {
        bit_count_ += static_cast<uint64_t>(block_size_) * 8U;
        block_[block_size_++] = 0x80;

        if (block_size_ > 56) {
            while (block_size_ < block_.size()) {
                block_[block_size_++] = 0;
            }
            transform();
            block_size_ = 0;
        }
        while (block_size_ < 56) {
            block_[block_size_++] = 0;
        }
        for (int shift = 56; shift >= 0; shift -= 8) {
            block_[block_size_++] = static_cast<uint8_t>(bit_count_ >> shift);
        }
        transform();

        std::array<uint8_t, 32> result{};
        for (size_t index = 0; index < state_.size(); ++index) {
            result[index * 4] = static_cast<uint8_t>(state_[index] >> 24U);
            result[index * 4 + 1] = static_cast<uint8_t>(state_[index] >> 16U);
            result[index * 4 + 2] = static_cast<uint8_t>(state_[index] >> 8U);
            result[index * 4 + 3] = static_cast<uint8_t>(state_[index]);
        }
        return result;
    }

private:
    void transform() {
        std::array<uint32_t, 64> words{};
        for (size_t index = 0; index < 16; ++index) {
            words[index] = (static_cast<uint32_t>(block_[index * 4]) << 24U) |
                           (static_cast<uint32_t>(block_[index * 4 + 1]) << 16U) |
                           (static_cast<uint32_t>(block_[index * 4 + 2]) << 8U) |
                           static_cast<uint32_t>(block_[index * 4 + 3]);
        }
        for (size_t index = 16; index < words.size(); ++index) {
            const uint32_t s0 = rotate_right(words[index - 15], 7) ^
                                rotate_right(words[index - 15], 18) ^
                                (words[index - 15] >> 3U);
            const uint32_t s1 = rotate_right(words[index - 2], 17) ^
                                rotate_right(words[index - 2], 19) ^
                                (words[index - 2] >> 10U);
            words[index] = words[index - 16] + s0 + words[index - 7] + s1;
        }

        uint32_t a = state_[0];
        uint32_t b = state_[1];
        uint32_t c = state_[2];
        uint32_t d = state_[3];
        uint32_t e = state_[4];
        uint32_t f = state_[5];
        uint32_t g = state_[6];
        uint32_t h = state_[7];
        for (size_t index = 0; index < words.size(); ++index) {
            const uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
            const uint32_t choice = (e & f) ^ (~e & g);
            const uint32_t temporary1 = h + sum1 + choice + kRoundConstants[index] + words[index];
            const uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
            const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temporary2 = sum0 + majority;
            h = g;
            g = f;
            f = e;
            e = d + temporary1;
            d = c;
            c = b;
            b = a;
            a = temporary1 + temporary2;
        }
        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<uint8_t, 64> block_{};
    size_t block_size_ = 0;
    uint64_t bit_count_ = 0;
    std::array<uint32_t, 8> state_ = {
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    };
};

std::string to_hex(const std::array<uint8_t, 32> &bytes) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (const uint8_t value : bytes) {
        output << std::setw(2) << static_cast<uint32_t>(value);
    }
    return output.str();
}

} // namespace

std::string sha256(const uint8_t *data, size_t size) {
    Sha256 hash;
    hash.update(data, size);
    return to_hex(hash.finish());
}

bool sha256_file(const std::string &path, std::string &digest, uint64_t &size) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return false;
    }
    Sha256 hash;
    std::vector<uint8_t> buffer(1024 * 1024);
    size = 0;
    while (input) {
        input.read(reinterpret_cast<char *>(buffer.data()),
                   static_cast<std::streamsize>(buffer.size()));
        const std::streamsize read = input.gcount();
        if (read > 0) {
            hash.update(buffer.data(), static_cast<size_t>(read));
            size += static_cast<uint64_t>(read);
        }
    }
    if (!input.eof()) {
        return false;
    }
    digest = to_hex(hash.finish());
    return true;
}

} // namespace standoff2
