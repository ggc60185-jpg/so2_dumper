// so2_dumper by kvuco. Generates dump.cs without exported IL2CPP APIs.

#ifndef SO2_DUMPER_STANDOFF2_DUMP_H
#define SO2_DUMPER_STANDOFF2_DUMP_H

#include <cstdint>
#include <vector>

namespace standoff2 {

struct DumpStats {
    uint32_t types = 0;
    uint32_t methods = 0;
    uint32_t fields = 0;
    uint32_t properties = 0;
    uint32_t events = 0;
    uint32_t field_defaults = 0;
    uint32_t parameter_defaults = 0;
    uint32_t generic_constraints = 0;
};

bool validate_dump_runtime(const void *libunity_base,
                           const std::vector<uint8_t> &metadata);

bool generate_dump_cs(const void *libunity_base,
                      const std::vector<uint8_t> &metadata,
                      const char *game_data_dir,
                      DumpStats &stats);

} // namespace standoff2

#endif // SO2_DUMPER_STANDOFF2_DUMP_H
