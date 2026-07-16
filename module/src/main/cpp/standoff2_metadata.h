//
// so2_dumper by kvuco. Rebuilds the protected Standoff 2 metadata layout.
//

#ifndef SO2_DUMPER_STANDOFF2_METADATA_H
#define SO2_DUMPER_STANDOFF2_METADATA_H

namespace standoff2 {

// Returns true only when the exact supported libunity build is detected and
// all verified outputs are published atomically.
bool dump_protected_metadata(const void *libunity_base,
                             const char *libunity_path,
                             const char *game_data_dir);

} // namespace standoff2

#endif // SO2_DUMPER_STANDOFF2_METADATA_H
