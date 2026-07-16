// so2_dumper by kvuco. Minimal SHA-256 used for exact build fingerprints.

#ifndef SO2_DUMPER_SHA256_H
#define SO2_DUMPER_SHA256_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace standoff2 {

std::string sha256(const uint8_t *data, size_t size);
bool sha256_file(const std::string &path, std::string &digest, uint64_t &size);

} // namespace standoff2

#endif // SO2_DUMPER_SHA256_H
