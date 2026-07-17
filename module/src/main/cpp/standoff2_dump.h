// so2_dumper by kvuco. Generates dump.cs without exported IL2CPP APIs.

#ifndef SO2_DUMPER_STANDOFF2_DUMP_H
#define SO2_DUMPER_STANDOFF2_DUMP_H

#include "standoff2_profile.h"

#include <cstdint>
#include <string>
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

struct DumpResult {
    DumpStats stats{};
    uint64_t dump_size = 0;
    std::string dump_sha256;
    uint64_t readable_dump_size = 0;
    std::string readable_dump_sha256;
    uint32_t aliases = 0;
    uint64_t aliases_size = 0;
    std::string aliases_sha256;
    uint32_t semantic_xrefs = 0;
    uint64_t semantic_xrefs_size = 0;
    std::string semantic_xrefs_sha256;
    uint32_t version_diff_rows = 0;
    uint64_t version_diff_size = 0;
    std::string version_diff_sha256;
    uint32_t event_di_edges = 0;
    uint64_t event_di_graph_size = 0;
    std::string event_di_graph_sha256;
    uint32_t native_symbols = 0;
    uint64_t native_symbols_size = 0;
    std::string native_symbols_sha256;
    uint64_t ida_import_size = 0;
    std::string ida_import_sha256;
    uint64_t ghidra_import_size = 0;
    std::string ghidra_import_sha256;
    uint32_t ai_context_records = 0;
    uint64_t ai_context_size = 0;
    std::string ai_context_sha256;
    uint32_t ai_context_index_records = 0;
    uint64_t ai_context_index_size = 0;
    std::string ai_context_index_sha256;
    uint64_t so2_query_size = 0;
    std::string so2_query_sha256;
    uint64_t so2_ctl_size = 0;
    std::string so2_ctl_sha256;
    uint32_t ai_overrides_total = 0;
    uint32_t ai_overrides_applied = 0;
    uint32_t ai_overrides_rejected = 0;
    uint32_t ai_overrides_unmatched = 0;
    uint64_t ai_overrides_status_size = 0;
    std::string ai_overrides_status_sha256;
    uint64_t ai_overrides_example_size = 0;
    std::string ai_overrides_example_sha256;
    uint32_t previous_aliases = 0;
    uint32_t migrated_aliases = 0;
};

bool validate_dump_runtime(const void *libunity_base,
                           const std::vector<uint8_t> &metadata,
                           const VersionProfile &profile);

bool generate_dump_cs(const void *libunity_base,
                      const std::vector<uint8_t> &metadata,
                      const char *libunity_path,
                      const char *game_data_dir,
                      const std::string &previous_alias_map,
                      const std::string &ai_overrides,
                      const VersionProfile &profile,
                      DumpResult &result);

} // namespace standoff2

#endif // SO2_DUMPER_STANDOFF2_DUMP_H
