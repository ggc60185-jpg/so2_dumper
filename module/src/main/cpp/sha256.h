// so2_dumper by kvuco. Minimal SHA-256 used for exact build fingerprints.

#ifndef SO2_DUMPER_SHA256_H
#define SO2_DUMPER_SHA256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace standoff2 {

class Sha256Hasher {
public:
    void update(const uint8_t *data, size_t size);
    std::string finish();

private:
    void transform();

    std::array<uint8_t, 64> block_{};
    size_t block_size_ = 0;
    uint64_t bit_count_ = 0;
    std::array<uint32_t, 8> state_ = {
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
            0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    };
};

std::string sha256(const uint8_t *data, size_t size);
bool sha256_file(const std::string &path, std::string &digest, uint64_t &size);

} // namespace standoff2

#endif // SO2_DUMPER_SHA256_H
