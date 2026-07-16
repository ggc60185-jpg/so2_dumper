// so2_dumper by kvuco. Generates dump.cs without exported IL2CPP APIs.

#ifndef SO2_DUMPER_STANDOFF2_DUMP_H
#define SO2_DUMPER_STANDOFF2_DUMP_H

#include <cstdint>
#include <vector>

namespace standoff2 {

bool generate_dump_cs(const void *libunity_base,
                      const std::vector<uint8_t> &metadata,
                      const char *game_data_dir);

} // namespace standoff2

#endif // SO2_DUMPER_STANDOFF2_DUMP_H
