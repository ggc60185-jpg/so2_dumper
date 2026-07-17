// so2_dumper by kvuco.

#include "standoff2_metadata.h"

#include "log.h"
#include "sha256.h"
#include "standoff2_dump.h"
#include "standoff2_profile.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <fcntl.h>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unordered_map>
#include <unistd.h>
#include <vector>

namespace standoff2 {
namespace {

constexpr uint32_t kMetadataMagic = 0xFAB11BAF;
constexpr size_t kSectionCount = 31;
constexpr size_t kHeaderSize = 8 + kSectionCount * 12;
constexpr char kModuleVersion[] = "v1.8.0";
constexpr uint64_t kMaxPreviousAliasMapSize = 64ULL * 1024ULL * 1024ULL;
#if defined(SO2_DUMPER_HOST_TEST)
constexpr uint32_t kRuntimeReadyAttempts = 2;
#else
constexpr uint32_t kRuntimeReadyAttempts = 120;
#endif
constexpr useconds_t kRuntimeReadyDelayUs = 250000;

using Transform = void (*)(const uint8_t *, uint8_t *);

struct SectionSpec {
    const char *name;
    uint32_t source_offset;
    uint32_t source_size;
    uint32_t count;
    uint16_t source_record_size;
    uint16_t output_record_size;
    Transform transform;
};

struct OutputPaths {
    explicit OutputPaths(const char *game_data_dir)
            : files_dir(std::string(game_data_dir) + "/files/"),
              metadata(files_dir + "global-metadata.dat"),
              dump(files_dir + "dump.cs"),
              readable_dump(files_dir + "dump-readable.cs"),
              aliases(files_dir + "deobfuscation-map.csv"),
              semantic_xrefs(files_dir + "semantic-xrefs.csv"),
              version_diff(files_dir + "version-diff.csv"),
              event_di_graph(files_dir + "event-di-graph.csv"),
              native_symbols(files_dir + "native-symbols.csv"),
              ida_import(files_dir + "ida-import.py"),
              ghidra_import(files_dir + "ghidra-import.py"),
              ai_context(files_dir + "ai-context.jsonl"),
              ai_context_index(files_dir + "ai-context-index.csv"),
              so2_query(files_dir + "so2-query.py"),
              so2_ctl(files_dir + "so2ctl.py"),
              ai_overrides_status(files_dir + "ai-overrides-status.csv"),
              ai_overrides_example(files_dir + "ai-overrides.example.csv"),
              unsupported_build(files_dir + "unsupported-build.json"),
              info(files_dir + "so2-dump-info.txt"),
              error(files_dir + "so2-dump-error.txt"),
              force(files_dir + "so2-force-redump"),
              export_ready(files_dir + "so2-export-ready") {
    }

    std::string files_dir;
    std::string metadata;
    std::string dump;
    std::string readable_dump;
    std::string aliases;
    std::string semantic_xrefs;
    std::string version_diff;
    std::string event_di_graph;
    std::string native_symbols;
    std::string ida_import;
    std::string ghidra_import;
    std::string ai_context;
    std::string ai_context_index;
    std::string so2_query;
    std::string so2_ctl;
    std::string ai_overrides_status;
    std::string ai_overrides_example;
    std::string unsupported_build;
    std::string info;
    std::string error;
    std::string force;
    std::string export_ready;
};

struct FileIdentity {
    uint64_t size = 0;
    uint64_t device = 0;
    uint64_t inode = 0;
    uint64_t modified = 0;

    bool operator==(const FileIdentity &other) const {
        return size == other.size && device == other.device && inode == other.inode &&
               modified == other.modified;
    }
};

void remove_file(const std::string &path) {
    std::remove(path.c_str());
}

void cleanup_temporary_outputs(const OutputPaths &paths) {
    remove_file(paths.metadata + ".tmp");
    remove_file(paths.dump + ".tmp");
    remove_file(paths.readable_dump + ".tmp");
    remove_file(paths.aliases + ".tmp");
    remove_file(paths.semantic_xrefs + ".tmp");
    remove_file(paths.version_diff + ".tmp");
    remove_file(paths.event_di_graph + ".tmp");
    remove_file(paths.native_symbols + ".tmp");
    remove_file(paths.ida_import + ".tmp");
    remove_file(paths.ghidra_import + ".tmp");
    remove_file(paths.ai_context + ".tmp");
    remove_file(paths.ai_context_index + ".tmp");
    remove_file(paths.so2_query + ".tmp");
    remove_file(paths.so2_ctl + ".tmp");
    remove_file(paths.ai_overrides_status + ".tmp");
    remove_file(paths.ai_overrides_example + ".tmp");
    remove_file(paths.unsupported_build + ".tmp");
    remove_file(paths.info + ".tmp");
    remove_file(paths.error + ".tmp");
    remove_file(paths.export_ready + ".tmp");
}

void cleanup_all_outputs(const OutputPaths &paths) {
    cleanup_temporary_outputs(paths);
    remove_file(paths.metadata);
    remove_file(paths.dump);
    remove_file(paths.readable_dump);
    remove_file(paths.aliases);
    remove_file(paths.semantic_xrefs);
    remove_file(paths.version_diff);
    remove_file(paths.event_di_graph);
    remove_file(paths.native_symbols);
    remove_file(paths.ida_import);
    remove_file(paths.ghidra_import);
    remove_file(paths.ai_context);
    remove_file(paths.ai_context_index);
    remove_file(paths.so2_query);
    remove_file(paths.so2_ctl);
    remove_file(paths.ai_overrides_status);
    remove_file(paths.ai_overrides_example);
    remove_file(paths.unsupported_build);
    remove_file(paths.info);
    remove_file(paths.export_ready);
}

bool write_atomic(const std::string &path, const uint8_t *data, size_t size) {
    const std::string temporary_path = path + ".tmp";
    remove_file(temporary_path);
    std::ofstream output(temporary_path, std::ios::binary | std::ios::trunc);
    if (!output) {
        return false;
    }
    output.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(size));
    output.flush();
    output.close();
    if (!output || std::rename(temporary_path.c_str(), path.c_str()) != 0) {
        remove_file(temporary_path);
        return false;
    }
    return true;
}

bool write_atomic(const std::string &path, const std::string &data) {
    return write_atomic(path, reinterpret_cast<const uint8_t *>(data.data()), data.size());
}

bool write_export_marker(const OutputPaths &paths, const char *reason) {
    std::ostringstream marker;
    marker << "module_version=" << kModuleVersion << "\n"
           << "reason=" << (reason ? reason : "unknown") << "\n";
    return write_atomic(paths.export_ready, marker.str());
}

bool fail_with_report(const OutputPaths &paths,
                      const char *code,
                      const std::string &message,
                      bool preserve_verified_outputs,
                      const std::string *unsupported_diagnostics = nullptr) {
    if (preserve_verified_outputs) {
        cleanup_temporary_outputs(paths);
    } else {
        cleanup_all_outputs(paths);
    }
    std::ostringstream report;
    report << "project=so2_dumper\n"
           << "module_version=" << kModuleVersion << "\n"
           << "package=com.axlebolt.standoff2\n"
           << "code=" << code << "\n"
           << "message=" << message << "\n"
           << "complete=false\n";
    if (!write_atomic(paths.error, report.str())) {
        LOGE("Failed writing %s", paths.error.c_str());
    }
    if (unsupported_diagnostics) {
        if (!write_atomic(paths.unsupported_build, *unsupported_diagnostics)) {
            LOGE("Failed writing %s", paths.unsupported_build.c_str());
        }
    } else {
        remove_file(paths.unsupported_build);
    }
    if (!write_export_marker(paths, "failure")) {
        LOGE("Failed writing MediaStore export marker %s", paths.export_ready.c_str());
    }
    return false;
}

bool read_info(const std::string &path,
               std::unordered_map<std::string, std::string> &values) {
    std::ifstream input(path);
    if (!input) {
        return false;
    }
    std::string line;
    while (std::getline(input, line)) {
        const size_t separator = line.find('=');
        if (separator == std::string::npos || separator == 0) {
            return false;
        }
        const std::string key = line.substr(0, separator);
        if (!values.emplace(key, line.substr(separator + 1)).second) {
            return false;
        }
    }
    return input.eof();
}

bool parse_uint64(const std::string &text, uint64_t &value) {
    if (text.empty() || text[0] == '-') {
        return false;
    }
    errno = 0;
    char *end = nullptr;
    const unsigned long long parsed = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end != text.c_str() + text.size() ||
        parsed > std::numeric_limits<uint64_t>::max()) {
        return false;
    }
    value = static_cast<uint64_t>(parsed);
    return true;
}

bool regular_file_identity(const std::string &path, FileIdentity &identity) {
    struct stat status{};
    if (stat(path.c_str(), &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_size < 0 || status.st_mtime < 0) {
        return false;
    }
    identity.size = static_cast<uint64_t>(status.st_size);
    identity.device = static_cast<uint64_t>(status.st_dev);
    identity.inode = static_cast<uint64_t>(status.st_ino);
    identity.modified = static_cast<uint64_t>(status.st_mtime);
    return true;
}

bool read_file_limited(const std::string &path, uint64_t maximum_size, std::string &data) {
    data.clear();
    FileIdentity identity{};
    if (!regular_file_identity(path, identity) || identity.size > maximum_size) {
        return false;
    }
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input || input.tellg() < 0 ||
        static_cast<uint64_t>(input.tellg()) != identity.size) {
        return false;
    }
    data.resize(static_cast<size_t>(identity.size));
    input.seekg(0);
    if (!data.empty()) {
        input.read(data.data(), static_cast<std::streamsize>(data.size()));
    }
    return input.good() || (input.eof() && input.gcount() ==
                            static_cast<std::streamsize>(data.size()));
}

bool value_is(const std::unordered_map<std::string, std::string> &values,
              const char *key,
              const std::string &expected) {
    const auto value = values.find(key);
    return value != values.end() && value->second == expected;
}

bool number_is(const std::unordered_map<std::string, std::string> &values,
               const char *key,
               uint64_t expected) {
    const auto value = values.find(key);
    uint64_t parsed = 0;
    return value != values.end() && parse_uint64(value->second, parsed) && parsed == expected;
}

bool number_at_least(const std::unordered_map<std::string, std::string> &values,
                     const char *key, uint64_t minimum) {
    const auto value = values.find(key);
    uint64_t parsed = 0;
    return value != values.end() && parse_uint64(value->second, parsed) && parsed >= minimum;
}

bool recorded_hash_matches(const std::unordered_map<std::string, std::string> &values,
                           const char *size_key, const char *hash_key,
                           const std::string &path) {
    const auto size_value = values.find(size_key);
    const auto hash_value = values.find(hash_key);
    uint64_t recorded_size = 0;
    if (size_value == values.end() || hash_value == values.end() ||
        hash_value->second.size() != 64 ||
        !parse_uint64(size_value->second, recorded_size)) {
        return false;
    }
    std::string actual_hash;
    uint64_t actual_size = 0;
    return sha256_file(path, actual_hash, actual_size) && actual_size == recorded_size &&
           actual_hash == hash_value->second;
}

bool cached_outputs_valid(const OutputPaths &paths, const char *libunity_path,
                          const VersionProfile &profile, uint64_t ai_overrides_size,
                          const std::string &ai_overrides_sha256) {
    std::unordered_map<std::string, std::string> values;
    FileIdentity libunity{};
    if (!read_info(paths.info, values) ||
        !regular_file_identity(libunity_path, libunity) ||
        libunity.size != profile.libunity_size) {
        return false;
    }
    if (!value_is(values, "project", "so2_dumper") ||
        !value_is(values, "module_version", kModuleVersion) ||
        !value_is(values, "profile", profile.id) ||
        !value_is(values, "package", profile.package_name) ||
        !value_is(values, "game_version_name", profile.game_version_name) ||
        !value_is(values, "game_version_code", profile.game_version_code) ||
        !value_is(values, "libunity", libunity_path) ||
        !number_is(values, "libunity_size", profile.libunity_size) ||
        !number_is(values, "libunity_device", libunity.device) ||
        !number_is(values, "libunity_inode", libunity.inode) ||
        !number_is(values, "libunity_mtime", libunity.modified) ||
        !value_is(values, "libunity_sha256", profile.libunity_sha256) ||
        !value_is(values, "metadata", paths.metadata) ||
        !number_is(values, "metadata_size", profile.rebuilt_metadata_size) ||
        !value_is(values, "metadata_sha256", profile.rebuilt_metadata_sha256) ||
        !value_is(values, "dump_cs", paths.dump) ||
        !number_is(values, "dump_cs_size", profile.canonical_dump_size) ||
        !value_is(values, "dump_cs_sha256", profile.canonical_dump_sha256) ||
        !value_is(values, "readable_dump", paths.readable_dump) ||
        !number_at_least(values, "readable_dump_size", 1) ||
        !value_is(values, "deobfuscation_map", paths.aliases) ||
        !number_at_least(values, "deobfuscation_map_size", 1) ||
        !value_is(values, "semantic_xrefs", paths.semantic_xrefs) ||
        !number_at_least(values, "semantic_xrefs_size", 1) ||
        !number_at_least(values, "semantic_xrefs_count", 1) ||
        !value_is(values, "version_diff", paths.version_diff) ||
        !number_at_least(values, "version_diff_size", 1) ||
        !number_at_least(values, "version_diff_rows", 0) ||
        !value_is(values, "event_di_graph", paths.event_di_graph) ||
        !number_at_least(values, "event_di_graph_size", 1) ||
        !number_at_least(values, "event_di_edges", 1) ||
        !value_is(values, "native_symbols", paths.native_symbols) ||
        !number_at_least(values, "native_symbols_size", 1) ||
        !number_at_least(values, "native_symbol_count", 1) ||
        !value_is(values, "ida_import", paths.ida_import) ||
        !number_at_least(values, "ida_import_size", 1) ||
        !value_is(values, "ghidra_import", paths.ghidra_import) ||
        !number_at_least(values, "ghidra_import_size", 1) ||
        !value_is(values, "ai_context", paths.ai_context) ||
        !number_at_least(values, "ai_context_records", 1) ||
        !number_at_least(values, "ai_context_size", 1) ||
        !value_is(values, "ai_context_index", paths.ai_context_index) ||
        !number_at_least(values, "ai_context_index_records", 1) ||
        !number_at_least(values, "ai_context_index_size", 1) ||
        !value_is(values, "so2_query", paths.so2_query) ||
        !number_at_least(values, "so2_query_size", 1) ||
        !value_is(values, "so2_ctl", paths.so2_ctl) ||
        !number_at_least(values, "so2_ctl_size", 1) ||
        !value_is(values, "ai_overrides_status", paths.ai_overrides_status) ||
        !number_at_least(values, "ai_overrides_status_size", 1) ||
        !value_is(values, "ai_overrides_example", paths.ai_overrides_example) ||
        !number_at_least(values, "ai_overrides_example_size", 1) ||
        !number_is(values, "ai_overrides_input_size", ai_overrides_size) ||
        !value_is(values, "ai_overrides_input_sha256", ai_overrides_sha256) ||
        !number_at_least(values, "ai_overrides_total", 0) ||
        !number_at_least(values, "ai_overrides_applied", 0) ||
        !number_at_least(values, "ai_overrides_rejected", 0) ||
        !number_at_least(values, "ai_overrides_unmatched", 0) ||
        !number_at_least(values, "previous_aliases", 0) ||
        !number_at_least(values, "migrated_aliases", 0) ||
        !number_is(values, "structural_aliases", profile.counts.aliases) ||
        !number_is(values, "types", profile.counts.type_definitions) ||
        !number_is(values, "methods", profile.counts.methods) ||
        !number_is(values, "fields", profile.counts.fields) ||
        !number_is(values, "properties", profile.counts.properties) ||
        !number_is(values, "events", profile.counts.events) ||
        !number_is(values, "field_defaults", profile.counts.field_defaults) ||
        !number_is(values, "parameter_defaults", profile.counts.parameter_defaults) ||
        !number_is(values, "generic_constraints", profile.counts.generic_constraints) ||
        !value_is(values, "complete", "true")) {
        return false;
    }
    return recorded_hash_matches(values, "metadata_size", "metadata_sha256", paths.metadata) &&
           recorded_hash_matches(values, "dump_cs_size", "dump_cs_sha256", paths.dump) &&
           recorded_hash_matches(values, "readable_dump_size", "readable_dump_sha256",
                                 paths.readable_dump) &&
           recorded_hash_matches(values, "deobfuscation_map_size", "deobfuscation_map_sha256",
                                 paths.aliases) &&
           recorded_hash_matches(values, "semantic_xrefs_size", "semantic_xrefs_sha256",
                                 paths.semantic_xrefs) &&
           recorded_hash_matches(values, "version_diff_size", "version_diff_sha256",
                                 paths.version_diff) &&
           recorded_hash_matches(values, "event_di_graph_size", "event_di_graph_sha256",
                                 paths.event_di_graph) &&
           recorded_hash_matches(values, "native_symbols_size", "native_symbols_sha256",
                                 paths.native_symbols) &&
           recorded_hash_matches(values, "ida_import_size", "ida_import_sha256",
                                 paths.ida_import) &&
           recorded_hash_matches(values, "ghidra_import_size", "ghidra_import_sha256",
                                 paths.ghidra_import) &&
           recorded_hash_matches(values, "ai_context_size", "ai_context_sha256",
                                 paths.ai_context) &&
           recorded_hash_matches(values, "ai_context_index_size",
                                 "ai_context_index_sha256", paths.ai_context_index) &&
           recorded_hash_matches(values, "so2_query_size", "so2_query_sha256",
                                 paths.so2_query) &&
           recorded_hash_matches(values, "so2_ctl_size", "so2_ctl_sha256",
                                 paths.so2_ctl) &&
           recorded_hash_matches(values, "ai_overrides_status_size",
                                 "ai_overrides_status_sha256", paths.ai_overrides_status) &&
           recorded_hash_matches(values, "ai_overrides_example_size",
                                 "ai_overrides_example_sha256", paths.ai_overrides_example);
}

uint16_t read_u16(const uint8_t *data, size_t offset) {
    uint16_t value;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

uint32_t read_u32(const uint8_t *data, size_t offset) {
    uint32_t value;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

uint64_t read_u64(const uint8_t *data, size_t offset) {
    uint64_t value;
    std::memcpy(&value, data + offset, sizeof(value));
    return value;
}

struct ElfLoadSegment {
    uint64_t file_offset = 0;
    uint64_t virtual_address = 0;
    uint64_t file_size = 0;
    uint64_t memory_size = 0;
    uint32_t flags = 0;
};

class ReadOnlyMapping {
public:
    explicit ReadOnlyMapping(const char *path) {
        descriptor_ = open(path, O_RDONLY | O_CLOEXEC);
        struct stat status{};
        if (descriptor_ < 0 || fstat(descriptor_, &status) != 0 ||
            status.st_size <= 0 ||
            static_cast<uint64_t>(status.st_size) >
                    static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
            return;
        }
        size_ = static_cast<size_t>(status.st_size);
        void *mapping = mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, descriptor_, 0);
        if (mapping == MAP_FAILED) {
            size_ = 0;
            return;
        }
        data_ = static_cast<const uint8_t *>(mapping);
    }

    ~ReadOnlyMapping() {
        if (data_) munmap(const_cast<uint8_t *>(data_), size_);
        if (descriptor_ >= 0) close(descriptor_);
    }

    ReadOnlyMapping(const ReadOnlyMapping &) = delete;
    ReadOnlyMapping &operator=(const ReadOnlyMapping &) = delete;

    const uint8_t *data() const { return data_; }
    size_t size() const { return size_; }
    bool valid() const { return data_ != nullptr; }

private:
    int descriptor_ = -1;
    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
};

bool range_within(uint64_t offset, uint64_t length, size_t size) {
    return offset <= size && length <= static_cast<uint64_t>(size) - offset;
}

std::string json_escape(std::string_view value) {
    std::ostringstream output;
    output << '"';
    for (const unsigned char character : value) {
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20) {
                    output << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
                           << static_cast<unsigned int>(character) << std::dec;
                } else {
                    output << static_cast<char>(character);
                }
        }
    }
    output << '"';
    return output.str();
}

std::string hexadecimal(uint64_t value) {
    std::ostringstream output;
    output << "0x" << std::hex << std::uppercase << value;
    return output.str();
}

std::string segment_flags(uint32_t flags) {
    std::string result;
    result += (flags & 4U) != 0 ? 'R' : '-';
    result += (flags & 2U) != 0 ? 'W' : '-';
    result += (flags & 1U) != 0 ? 'X' : '-';
    return result;
}

bool parse_elf_layout(const ReadOnlyMapping &mapping,
                      std::vector<ElfLoadSegment> &segments,
                      std::string &build_id) {
    segments.clear();
    build_id.clear();
    const uint8_t *data = mapping.data();
    const size_t size = mapping.size();
    if (!data || size < 64 || data[0] != 0x7F || data[1] != 'E' ||
        data[2] != 'L' || data[3] != 'F' || data[4] != 2 || data[5] != 1) {
        return false;
    }
    const uint64_t program_offset = read_u64(data, 32);
    const uint16_t entry_size = read_u16(data, 54);
    const uint16_t entry_count = read_u16(data, 56);
    if (entry_size < 56 || entry_count == 0 || entry_count > 4096 ||
        !range_within(program_offset,
                      static_cast<uint64_t>(entry_size) * entry_count, size)) {
        return false;
    }

    std::vector<ElfLoadSegment> notes;
    for (uint16_t index = 0; index < entry_count; ++index) {
        const uint64_t offset = program_offset + static_cast<uint64_t>(index) * entry_size;
        const uint32_t type = read_u32(data, static_cast<size_t>(offset));
        ElfLoadSegment segment{};
        segment.flags = read_u32(data, static_cast<size_t>(offset + 4));
        segment.file_offset = read_u64(data, static_cast<size_t>(offset + 8));
        segment.virtual_address = read_u64(data, static_cast<size_t>(offset + 16));
        segment.file_size = read_u64(data, static_cast<size_t>(offset + 32));
        segment.memory_size = read_u64(data, static_cast<size_t>(offset + 40));
        if (!range_within(segment.file_offset, segment.file_size, size)) continue;
        if (type == 1) segments.push_back(segment);
        if (type == 4) notes.push_back(segment);
    }
    if (segments.empty()) return false;

    for (const ElfLoadSegment &note : notes) {
        uint64_t cursor = note.file_offset;
        const uint64_t end = note.file_offset + note.file_size;
        while (cursor <= end && end - cursor >= 12) {
            const uint32_t name_size = read_u32(data, static_cast<size_t>(cursor));
            const uint32_t description_size = read_u32(data, static_cast<size_t>(cursor + 4));
            const uint32_t type = read_u32(data, static_cast<size_t>(cursor + 8));
            const uint64_t name_offset = cursor + 12;
            const uint64_t description_offset = name_offset +
                                                ((static_cast<uint64_t>(name_size) + 3U) & ~3ULL);
            const uint64_t next = description_offset +
                                  ((static_cast<uint64_t>(description_size) + 3U) & ~3ULL);
            if (next > end || description_offset > next) break;
            if (type == 3 && name_size >= 3 && description_size > 0 &&
                std::memcmp(data + name_offset, "GNU", 3) == 0) {
                std::ostringstream digest;
                digest << std::hex << std::setfill('0');
                for (uint32_t byte = 0; byte < description_size; ++byte) {
                    digest << std::setw(2) <<
                              static_cast<unsigned int>(data[description_offset + byte]);
                }
                build_id = digest.str();
                break;
            }
            cursor = next;
        }
        if (!build_id.empty()) break;
    }
    return true;
}

struct CountProbe {
    const char *name;
    uint32_t value;
    std::vector<std::pair<uint64_t, uint64_t>> hits;
};

std::string build_unsupported_diagnostics(const char *libunity_path,
                                          uint64_t libunity_size,
                                          const std::string &libunity_sha256,
                                          const std::string &app_version_name,
                                          const std::string &app_version_code) {
    ReadOnlyMapping mapping(libunity_path);
    std::vector<ElfLoadSegment> segments;
    std::string build_id;
    const bool valid_elf = mapping.valid() && parse_elf_layout(mapping, segments, build_id);

    std::array<CountProbe, 5> probes = {{
            {"runtime_types", kActiveProfile.counts.runtime_types, {}},
            {"type_definitions", kActiveProfile.counts.type_definitions, {}},
            {"methods", kActiveProfile.counts.methods, {}},
            {"fields", kActiveProfile.counts.fields, {}},
            {"codegen_modules", kActiveProfile.counts.codegen_modules, {}},
    }};
    if (valid_elf) {
        std::vector<size_t> scan_order;
        scan_order.reserve(segments.size());
        for (size_t index = 0; index < segments.size(); ++index) {
            if ((segments[index].flags & 2U) != 0) scan_order.push_back(index);
        }
        for (size_t index = 0; index < segments.size(); ++index) {
            if ((segments[index].flags & 2U) == 0) scan_order.push_back(index);
        }
        for (const size_t segment_index : scan_order) {
            const ElfLoadSegment &segment = segments[segment_index];
            const uint64_t end = segment.file_offset + segment.file_size;
            uint64_t offset = (segment.file_offset + 3U) & ~3ULL;
            for (; offset <= end && end - offset >= sizeof(uint32_t); offset += 4) {
                const uint32_t value = read_u32(mapping.data(), static_cast<size_t>(offset));
                for (CountProbe &probe : probes) {
                    if (value == probe.value && probe.hits.size() < 16) {
                        probe.hits.emplace_back(
                                offset, segment.virtual_address + offset - segment.file_offset);
                    }
                }
            }
        }
    }

    std::ostringstream output;
    output << "{\n"
           << "  \"schema\":\"so2.unsupported-build.v1\",\n"
           << "  \"project\":\"so2_dumper\",\n"
           << "  \"module_version\":" << json_escape(kModuleVersion) << ",\n"
           << "  \"package\":\"com.axlebolt.standoff2\",\n"
           << "  \"app_version_name\":" << json_escape(app_version_name) << ",\n"
           << "  \"app_version_code\":" << json_escape(app_version_code) << ",\n"
           << "  \"libunity\":{\"path\":" << json_escape(libunity_path)
           << ",\"size\":" << libunity_size << ",\"sha256\":"
           << json_escape(libunity_sha256) << "},\n"
           << "  \"elf\":{\"valid\":" << (valid_elf ? "true" : "false")
           << ",\"build_id\":" << json_escape(build_id) << ",\"load_segments\":[";
    for (size_t index = 0; index < segments.size(); ++index) {
        const ElfLoadSegment &segment = segments[index];
        if (index != 0) output << ',';
        output << "{\"file_offset\":" << json_escape(hexadecimal(segment.file_offset))
               << ",\"vaddr\":" << json_escape(hexadecimal(segment.virtual_address))
               << ",\"file_size\":" << segment.file_size
               << ",\"memory_size\":" << segment.memory_size
               << ",\"flags\":" << json_escape(segment_flags(segment.flags)) << '}';
    }
    output << "]},\n  \"expected_profiles\":[";
    for (size_t index = 0; index < std::size(kSupportedProfiles); ++index) {
        const VersionProfile &profile = kSupportedProfiles[index];
        if (index != 0) output << ',';
        output << "{\"id\":" << json_escape(profile.id)
               << ",\"game_version_name\":" << json_escape(profile.game_version_name)
               << ",\"game_version_code\":" << json_escape(profile.game_version_code)
               << ",\"libunity_size\":" << profile.libunity_size
               << ",\"libunity_sha256\":" << json_escape(profile.libunity_sha256)
               << ",\"size_matches\":"
               << (libunity_size == profile.libunity_size ? "true" : "false")
               << ",\"sha256_matches\":"
               << (libunity_sha256 == profile.libunity_sha256 ? "true" : "false")
               << ",\"code_registration_rva\":"
               << json_escape(hexadecimal(profile.code_registration_offset))
               << ",\"metadata_registration_rva\":"
               << json_escape(hexadecimal(profile.metadata_registration_offset)) << '}';
    }
    output << "],\n  \"registration_count_hits\":[";
    for (size_t index = 0; index < probes.size(); ++index) {
        if (index != 0) output << ',';
        const CountProbe &probe = probes[index];
        output << "{\"name\":" << json_escape(probe.name)
               << ",\"value\":" << probe.value << ",\"hits\":[";
        for (size_t hit = 0; hit < probe.hits.size(); ++hit) {
            if (hit != 0) output << ',';
            output << "{\"file_offset\":" << json_escape(hexadecimal(probe.hits[hit].first))
                   << ",\"rva\":" << json_escape(hexadecimal(probe.hits[hit].second)) << '}';
        }
        output << "]}";
    }
    output << "]\n}\n";
    return output.str();
}

void write_u16(uint8_t *data, size_t offset, uint16_t value) {
    std::memcpy(data + offset, &value, sizeof(value));
}

void write_u32(uint8_t *data, size_t offset, uint32_t value) {
    std::memcpy(data + offset, &value, sizeof(value));
}

void write_u64(uint8_t *data, size_t offset, uint64_t value) {
    std::memcpy(data + offset, &value, sizeof(value));
}

void transform_event(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {4, 12, 0, 8, 16, 20};
    for (size_t i = 0; i < 6; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_property(const uint8_t *source, uint8_t *output) {
    // get/set are deliberately reversed in the protected record.
    constexpr size_t fields[] = {4, 12, 8, 16, 0};
    for (size_t i = 0; i < 5; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_method(const uint8_t *source, uint8_t *output) {
    write_u32(output, 0, read_u32(source, 24));   // nameIndex
    write_u16(output, 4, read_u16(source, 8));    // declaringType
    write_u32(output, 6, read_u32(source, 0));    // returnType
    write_u32(output, 10, read_u32(source, 10));  // returnParameterToken
    write_u32(output, 14, read_u32(source, 18));  // parameterStart
    write_u16(output, 18, read_u16(source, 14));  // genericContainerIndex
    write_u32(output, 20, read_u32(source, 4));   // token
    write_u16(output, 24, read_u16(source, 28));  // flags
    write_u16(output, 26, read_u16(source, 16));  // iflags
    write_u16(output, 28, read_u16(source, 22));  // slot
    write_u16(output, 30, read_u16(source, 30));  // parameterCount
}

void transform_default_value(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {0, 8, 4};
    for (size_t i = 0; i < 3; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_marshaled_size(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {4, 0, 8};
    for (size_t i = 0; i < 3; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_parameter(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {8, 4, 0};
    for (size_t i = 0; i < 3; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_field(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {0, 8, 4};
    for (size_t i = 0; i < 3; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_generic_parameter(const uint8_t *source, uint8_t *output) {
    write_u16(output, 0, read_u16(source, 2));
    write_u32(output, 2, read_u32(source, 10));
    write_u16(output, 6, read_u16(source, 8));
    write_u16(output, 8, read_u16(source, 4));
    write_u16(output, 10, read_u16(source, 6));
    write_u16(output, 12, read_u16(source, 0));
}

void transform_generic_container(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {8, 4, 0, 12};
    for (size_t i = 0; i < 4; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
}

void transform_type_definition(const uint8_t *source, uint8_t *output) {
    constexpr size_t u32_source[] = {
            52, 74, 10, 18, 64, 6, 2, 30, 34, 14, 42, 58, 70, 26, 48, 22,
    };
    constexpr size_t u32_output[] = {
            0, 4, 8, 12, 16, 22, 26, 30, 34, 38, 42, 46, 50, 54, 74, 78,
    };
    for (size_t i = 0; i < 16; ++i) {
        write_u32(output, u32_output[i], read_u32(source, u32_source[i]));
    }

    write_u16(output, 20, read_u16(source, 80)); // genericContainerIndex
    constexpr size_t u16_source[] = {62, 40, 0, 38, 68, 78, 46, 56};
    for (size_t i = 0; i < 8; ++i) {
        write_u16(output, 58 + i * 2, read_u16(source, u16_source[i]));
    }
}

void transform_image(const uint8_t *source, uint8_t *output) {
    write_u32(output, 0, read_u32(source, 4));
    write_u32(output, 4, read_u32(source, 8));
    write_u16(output, 8, read_u16(source, 34));
    write_u32(output, 10, read_u32(source, 22));
    write_u16(output, 14, read_u16(source, 20));
    write_u32(output, 16, read_u32(source, 0));
    write_u32(output, 20, read_u32(source, 12));
    write_u32(output, 24, read_u32(source, 26));
    write_u32(output, 28, read_u32(source, 16));
    write_u32(output, 32, read_u32(source, 30));
}

void transform_assembly(const uint8_t *source, uint8_t *output) {
    constexpr size_t fields[] = {0, 8, 4, 16, 12, 48, 36, 40, 44, 60, 24, 20, 64, 52, 56};
    for (size_t i = 0; i < 15; ++i) {
        write_u32(output, i * 4, read_u32(source, fields[i]));
    }
    write_u64(output, 60, read_u64(source, 28));
}

void transform_field_ref(const uint8_t *source, uint8_t *output) {
    write_u32(output, 0, read_u32(source, 4));
    write_u32(output, 4, read_u32(source, 0));
}

constexpr SectionSpec kSections[] = {
        {"stringLiterals", 0x0D7B52C, 125464, 31366, 0, 0, nullptr},
        {"stringLiteralData", 0x15A5834, 939544, 31365, 0, 0, nullptr},
        {"strings", 0x1149678, 3902268, 212084, 0, 0, nullptr},
        {"events", 0x0AA35D4, 0, 653, 24, 24, transform_event},
        {"properties", 0x01C59DC, 0, 40662, 20, 20, transform_property},
        {"methods", 0x04A8218, 0, 194219, 32, 32, transform_method},
        {"parameterDefaultValues", 0x113C310, 0, 4510, 12, 12, transform_default_value},
        {"fieldDefaultValues", 0x0EF8C44, 0, 29489, 12, 12, transform_default_value},
        {"fieldAndParameterDefaultValueData", 0x1515F8C, 545727, 545727, 0, 0, nullptr},
        {"fieldMarshaledSizes", 0x168AE4C, 0, 6525, 12, 12, transform_marshaled_size},
        {"parameters", 0x029E0CC, 0, 170535, 12, 12, transform_parameter},
        {"fields", 0x0D99F44, 0, 119744, 12, 12, transform_field},
        {"genericParameters", 0x169E028, 0, 5159, 14, 14, transform_generic_parameter},
        {"genericParameterConstraints", 0x0491AA0, 6800, 1700, 0, 0, nullptr},
        {"genericContainers", 0x1507B7C, 0, 3649, 16, 16, transform_generic_container},
        {"nestedTypes", 0x0A99890, 40260, 10065, 0, 0, nullptr},
        {"interfaces", 0x0493530, 85224, 21306, 0, 0, nullptr},
        {"vtableMethods", 0x0F52218, 1234496, 308624, 0, 0, nullptr},
        {"interfaceOffsets", 0x0AA730C, 289240, 36155, 0, 0, nullptr},
        {"typeDefinitions", 0x0AEDCE4, 0, 32644, 82, 82, transform_type_definition},
        {"images", 0x0F4F290, 0, 338, 36, 36, transform_image},
        {"assemblies", 0x15021B4, 0, 338, 68, 68, transform_assembly},
        {"fieldRefs", 0x107F858, 0, 1548, 8, 8, transform_field_ref},
        {"referencedAssemblies", 0x0A95778, 16664, 4166, 0, 0, nullptr},
        {"attributeData", 0x000017C, 1857630, 1857630, 0, 0, nullptr},
        {"attributeDataRanges", 0x10828B8, 760408, 95051, 0, 0, nullptr},
        {"unresolvedIndirectCallParameterTypes", 0x028C294, 61676, 15419, 0, 0, nullptr},
        {"unresolvedIndirectCallParameterRanges", 0x159B34C, 42216, 5277, 0, 0, nullptr},
        {"windowsRuntimeTypeNames", 0, 0, 0, 0, 0, nullptr},
        {"windowsRuntimeStrings", 0, 0, 0, 0, 0, nullptr},
        {"exportedTypeDefinitions", 0x029B380, 11596, 2899, 0, 0, nullptr},
};

static_assert(sizeof(kSections) / sizeof(kSections[0]) == kSectionCount);

bool is_supported_build(const uint8_t *metadata) {
    static constexpr char kStringSignature[] = "Assembly-CSharp";
    return std::memcmp(metadata + 0x1149678, kStringSignature, sizeof(kStringSignature) - 1) == 0 &&
           read_u32(metadata + 0x04A8218, 4) == 0x06000001 &&
           read_u32(metadata + 0x01C59DC, 0) == 0x17000001;
}

bool rebuild(const uint8_t *libunity_base, const VersionProfile &profile,
             std::vector<uint8_t> &output) {
    const uint8_t *metadata = libunity_base + profile.metadata_offset;
    if (!is_supported_build(metadata)) {
        return false;
    }

    output.assign(kHeaderSize, 0);
    write_u32(output.data(), 0, kMetadataMagic);
    write_u32(output.data(), 4, profile.metadata_version);

    for (size_t index = 0; index < kSectionCount; ++index) {
        while ((output.size() & 3U) != 0) {
            output.push_back(0);
        }

        const SectionSpec &section = kSections[index];
        const uint32_t output_offset = static_cast<uint32_t>(output.size());
        if (section.transform) {
            const size_t output_size = static_cast<size_t>(section.count) * section.output_record_size;
            const size_t old_size = output.size();
            output.resize(old_size + output_size, 0);
            for (uint32_t record = 0; record < section.count; ++record) {
                const uint8_t *source = metadata + section.source_offset +
                                        static_cast<size_t>(record) * section.source_record_size;
                uint8_t *destination = output.data() + old_size +
                                       static_cast<size_t>(record) * section.output_record_size;
                section.transform(source, destination);
            }
        } else if (section.source_size != 0) {
            const uint8_t *start = metadata + section.source_offset;
            output.insert(output.end(), start, start + section.source_size);
        }

        const uint32_t output_size = static_cast<uint32_t>(output.size() - output_offset);
        const size_t header_offset = 8 + index * 12;
        write_u32(output.data(), header_offset, output_offset);
        write_u32(output.data(), header_offset + 4, output_size);
        write_u32(output.data(), header_offset + 8, section.count);
    }

    return output.size() == profile.rebuilt_metadata_size;
}

} // namespace

bool dump_protected_metadata(const void *libunity_base,
                             const char *libunity_path,
                             const char *game_data_dir,
                             const std::string &ai_overrides,
                             const std::string &app_version_name,
                             const std::string &app_version_code) {
    if (!libunity_base || !libunity_path || !game_data_dir) {
        return false;
    }

    const OutputPaths paths(game_data_dir);
    cleanup_temporary_outputs(paths);
    const uint64_t ai_overrides_size = ai_overrides.size();
    const std::string ai_overrides_digest = sha256(
            reinterpret_cast<const uint8_t *>(ai_overrides.data()), ai_overrides.size());
    const bool force_redump = access(paths.force.c_str(), F_OK) == 0;
    const VersionProfile *cached_profile = nullptr;
    for (const VersionProfile &candidate : kSupportedProfiles) {
        if (cached_outputs_valid(paths, libunity_path, candidate, ai_overrides_size,
                                 ai_overrides_digest)) {
            cached_profile = &candidate;
            break;
        }
    }
    const bool cache_valid = cached_profile != nullptr;
    if (force_redump) {
        LOGI("Force-redump marker detected; bypassing output cache");
    } else if (cache_valid) {
        remove_file(paths.error);
        remove_file(paths.unsupported_build);
        LOGI("Verified output cache hit; skipping libunity hashing and dump generation");
        return true;
    }

    const bool preserve_verified_outputs = force_redump && cache_valid;
    remove_file(paths.export_ready);
    std::string previous_alias_map;
    if (read_file_limited(paths.aliases, kMaxPreviousAliasMapSize, previous_alias_map)) {
        LOGI("Loaded previous alias map for cross-version migration: %zu bytes",
             previous_alias_map.size());
    }
    LOGI("Output cache miss; generating verified outputs");
    if (preserve_verified_outputs) {
        LOGI("Keeping previous verified outputs until force-redump succeeds");
    } else {
        cleanup_all_outputs(paths);
    }
    remove_file(paths.error);
    const auto fail = [&paths, preserve_verified_outputs](
            const char *code, const std::string &message) {
        return fail_with_report(paths, code, message, preserve_verified_outputs);
    };

    FileIdentity libunity_before{};
    if (!regular_file_identity(libunity_path, libunity_before)) {
        LOGE("Cannot stat %s", libunity_path);
        return fail("libunity_stat_failed", std::string("Cannot stat ") + libunity_path);
    }
    std::string libunity_digest;
    uint64_t libunity_size = 0;
    if (!sha256_file(libunity_path, libunity_digest, libunity_size)) {
        LOGE("Cannot fingerprint %s", libunity_path);
        return fail("libunity_read_failed", std::string("Cannot fingerprint ") + libunity_path);
    }
    FileIdentity libunity_identity{};
    if (!regular_file_identity(libunity_path, libunity_identity) ||
        !(libunity_identity == libunity_before) || libunity_identity.size != libunity_size) {
        LOGE("libunity changed while it was being fingerprinted");
        return fail("libunity_changed", "libunity changed while it was being fingerprinted");
    }
    const VersionProfile *selected_profile = profile_for_libunity(libunity_size, libunity_digest);
    if (!selected_profile) {
        LOGE("Unsupported libunity fingerprint: size=%llu sha256=%s",
             static_cast<unsigned long long>(libunity_size), libunity_digest.c_str());
        std::ostringstream message;
        message << "Unsupported libunity fingerprint: size=" << libunity_size
                << " sha256=" << libunity_digest;
        const std::string diagnostics = build_unsupported_diagnostics(
                libunity_path, libunity_size, libunity_digest,
                app_version_name, app_version_code);
        return fail_with_report(paths, "unsupported_libunity", message.str(),
                                preserve_verified_outputs, &diagnostics);
    }
    const VersionProfile &profile = *selected_profile;
    LOGI("Verified Standoff 2 %s profile %s", profile.game_version_name, profile.id);

    std::vector<uint8_t> metadata;
    if (!rebuild(static_cast<const uint8_t *>(libunity_base), profile, metadata)) {
        LOGW("libunity does not match profile %s protected metadata layout", profile.id);
        return fail("unsupported_metadata_layout",
                    "Protected metadata layout does not match the supported build");
    }
    const std::string metadata_digest = sha256(metadata.data(), metadata.size());
    if (metadata.size() != profile.rebuilt_metadata_size ||
        metadata_digest != profile.rebuilt_metadata_sha256) {
        LOGE("Rebuilt metadata fingerprint mismatch: size=%zu sha256=%s",
             metadata.size(), metadata_digest.c_str());
        std::ostringstream message;
        message << "Rebuilt metadata fingerprint mismatch: size=" << metadata.size()
                << " sha256=" << metadata_digest;
        return fail("metadata_fingerprint_mismatch", message.str());
    }

    bool runtime_ready = false;
    uint32_t runtime_checks = 0;
    for (; runtime_checks < kRuntimeReadyAttempts; ++runtime_checks) {
        if (validate_dump_runtime(libunity_base, metadata, profile)) {
            runtime_ready = true;
            ++runtime_checks;
            break;
        }
        if (runtime_checks == 0) {
            LOGI("Unity runtime is still initializing; polling readiness");
        }
        usleep(kRuntimeReadyDelayUs);
    }
    if (!runtime_ready) {
        LOGE("Unity runtime did not become ready within 30 seconds");
        return fail("runtime_not_ready", "Unity runtime did not become ready within 30 seconds");
    }
    LOGI("Unity runtime ready after %u check(s)", runtime_checks);

    if (!write_atomic(paths.metadata, metadata.data(), metadata.size())) {
        LOGE("Failed atomically writing %s", paths.metadata.c_str());
        return fail("metadata_write_failed", std::string("Failed writing ") + paths.metadata);
    }

    DumpResult result{};
    if (!generate_dump_cs(libunity_base, metadata, libunity_path, game_data_dir,
                          previous_alias_map, ai_overrides, profile, result)) {
        LOGE("Failed generating %s", paths.dump.c_str());
        return fail("dump_generation_failed",
                    "Failed generating dump, aliases, semantic xrefs, or version diff");
    }
    if (result.dump_size != profile.canonical_dump_size ||
        result.dump_sha256 != profile.canonical_dump_sha256 ||
        result.readable_dump_size == 0 || result.readable_dump_sha256.empty() ||
        result.aliases != profile.counts.aliases ||
        result.aliases_size == 0 || result.aliases_sha256.empty() ||
        result.semantic_xrefs == 0 || result.semantic_xrefs_size == 0 ||
        result.semantic_xrefs_sha256.empty() || result.version_diff_size == 0 ||
        result.version_diff_sha256.empty() || result.event_di_edges == 0 ||
        result.event_di_graph_size == 0 || result.event_di_graph_sha256.empty() ||
        result.native_symbols == 0 || result.native_symbols_size == 0 ||
        result.native_symbols_sha256.empty() || result.ida_import_size == 0 ||
        result.ida_import_sha256.empty() || result.ghidra_import_size == 0 ||
        result.ghidra_import_sha256.empty() || result.ai_context_records == 0 ||
        result.ai_context_size == 0 || result.ai_context_sha256.empty() ||
        result.ai_context_index_records != result.ai_context_records ||
        result.ai_context_index_size == 0 || result.ai_context_index_sha256.empty() ||
        result.so2_query_size == 0 || result.so2_query_sha256.empty() ||
        result.so2_ctl_size == 0 || result.so2_ctl_sha256.empty() ||
        result.ai_overrides_status_size == 0 ||
        result.ai_overrides_status_sha256.empty() ||
        result.ai_overrides_example_size == 0 ||
        result.ai_overrides_example_sha256.empty()) {
        std::ostringstream message;
        message << "Generated output fingerprint mismatch: dump=" << result.dump_size << '/'
                << result.dump_sha256 << " readable=" << result.readable_dump_size << '/'
                << result.readable_dump_sha256 << " aliases=" << result.aliases << '/'
                << result.aliases_size << '/' << result.aliases_sha256 << " xrefs="
                << result.semantic_xrefs << '/' << result.semantic_xrefs_size << '/'
                << result.semantic_xrefs_sha256 << " diff=" << result.version_diff_rows << '/'
                << result.version_diff_size << '/' << result.version_diff_sha256 << " graph="
                << result.event_di_edges << '/' << result.event_di_graph_size << '/'
                << result.event_di_graph_sha256 << " native=" << result.native_symbols << '/'
                << result.native_symbols_size << '/' << result.native_symbols_sha256
                << " ai=" << result.ai_context_records << '/' << result.ai_context_size << '/'
                << result.ai_context_sha256 << " ai_index="
                << result.ai_context_index_records << '/' << result.ai_context_index_size << '/'
                << result.ai_context_index_sha256 << " tools=" << result.so2_query_size << '/'
                << result.so2_query_sha256 << ',' << result.so2_ctl_size << '/'
                << result.so2_ctl_sha256;
        LOGE("%s", message.str().c_str());
        return fail("output_fingerprint_mismatch", message.str());
    }

    std::ostringstream info;
    info << "project=so2_dumper\n"
         << "module_version=" << kModuleVersion << "\n"
         << "author=kvuco\n"
         << "profile=" << profile.id << "\n"
         << "package=" << profile.package_name << "\n"
         << "game_version_name=" << profile.game_version_name << "\n"
         << "game_version_code=" << profile.game_version_code << "\n"
         << "installed_game_version_name=" << app_version_name << "\n"
         << "installed_game_version_code=" << app_version_code << "\n"
         << "abi=arm64-v8a\n"
         << "unity=" << profile.unity_version << "\n"
         << "metadata_version=" << profile.metadata_version << "\n"
         << "fingerprint=libunity-sha256:" << libunity_digest << "\n"
         << "address_mode=elf-relative\n"
         << "runtime_base=0x" << std::hex << std::uppercase
         << reinterpret_cast<uintptr_t>(libunity_base) << std::dec << std::nouppercase << "\n"
         << "runtime_readiness_checks=" << runtime_checks << "\n"
         << "libunity=" << libunity_path << "\n"
         << "libunity_size=" << libunity_size << "\n"
         << "libunity_device=" << libunity_identity.device << "\n"
         << "libunity_inode=" << libunity_identity.inode << "\n"
         << "libunity_mtime=" << libunity_identity.modified << "\n"
         << "libunity_sha256=" << libunity_digest << "\n"
         << "metadata=" << paths.metadata << "\n"
         << "metadata_size=" << metadata.size() << "\n"
         << "metadata_sha256=" << metadata_digest << "\n"
         << "dump_cs=" << paths.dump << "\n"
         << "dump_cs_size=" << result.dump_size << "\n"
         << "dump_cs_sha256=" << result.dump_sha256 << "\n"
         << "readable_dump=" << paths.readable_dump << "\n"
         << "readable_dump_size=" << result.readable_dump_size << "\n"
         << "readable_dump_sha256=" << result.readable_dump_sha256 << "\n"
         << "deobfuscation_map=" << paths.aliases << "\n"
         << "deobfuscation_map_size=" << result.aliases_size << "\n"
         << "deobfuscation_map_sha256=" << result.aliases_sha256 << "\n"
         << "semantic_xrefs=" << paths.semantic_xrefs << "\n"
         << "semantic_xrefs_count=" << result.semantic_xrefs << "\n"
         << "semantic_xrefs_size=" << result.semantic_xrefs_size << "\n"
         << "semantic_xrefs_sha256=" << result.semantic_xrefs_sha256 << "\n"
         << "version_diff=" << paths.version_diff << "\n"
         << "version_diff_rows=" << result.version_diff_rows << "\n"
         << "version_diff_size=" << result.version_diff_size << "\n"
         << "version_diff_sha256=" << result.version_diff_sha256 << "\n"
         << "event_di_graph=" << paths.event_di_graph << "\n"
         << "event_di_edges=" << result.event_di_edges << "\n"
         << "event_di_graph_size=" << result.event_di_graph_size << "\n"
         << "event_di_graph_sha256=" << result.event_di_graph_sha256 << "\n"
         << "native_symbols=" << paths.native_symbols << "\n"
         << "native_symbol_count=" << result.native_symbols << "\n"
         << "native_symbols_size=" << result.native_symbols_size << "\n"
         << "native_symbols_sha256=" << result.native_symbols_sha256 << "\n"
         << "ida_import=" << paths.ida_import << "\n"
         << "ida_import_size=" << result.ida_import_size << "\n"
         << "ida_import_sha256=" << result.ida_import_sha256 << "\n"
         << "ghidra_import=" << paths.ghidra_import << "\n"
         << "ghidra_import_size=" << result.ghidra_import_size << "\n"
         << "ghidra_import_sha256=" << result.ghidra_import_sha256 << "\n"
         << "ai_context=" << paths.ai_context << "\n"
         << "ai_context_records=" << result.ai_context_records << "\n"
         << "ai_context_size=" << result.ai_context_size << "\n"
         << "ai_context_sha256=" << result.ai_context_sha256 << "\n"
         << "ai_context_index=" << paths.ai_context_index << "\n"
         << "ai_context_index_records=" << result.ai_context_index_records << "\n"
         << "ai_context_index_size=" << result.ai_context_index_size << "\n"
         << "ai_context_index_sha256=" << result.ai_context_index_sha256 << "\n"
         << "so2_query=" << paths.so2_query << "\n"
         << "so2_query_size=" << result.so2_query_size << "\n"
         << "so2_query_sha256=" << result.so2_query_sha256 << "\n"
         << "so2_ctl=" << paths.so2_ctl << "\n"
         << "so2_ctl_size=" << result.so2_ctl_size << "\n"
         << "so2_ctl_sha256=" << result.so2_ctl_sha256 << "\n"
         << "ai_overrides_input_size=" << ai_overrides_size << "\n"
         << "ai_overrides_input_sha256=" << ai_overrides_digest << "\n"
         << "ai_overrides_total=" << result.ai_overrides_total << "\n"
         << "ai_overrides_applied=" << result.ai_overrides_applied << "\n"
         << "ai_overrides_rejected=" << result.ai_overrides_rejected << "\n"
         << "ai_overrides_unmatched=" << result.ai_overrides_unmatched << "\n"
         << "ai_overrides_status=" << paths.ai_overrides_status << "\n"
         << "ai_overrides_status_size=" << result.ai_overrides_status_size << "\n"
         << "ai_overrides_status_sha256=" << result.ai_overrides_status_sha256 << "\n"
         << "ai_overrides_example=" << paths.ai_overrides_example << "\n"
         << "ai_overrides_example_size=" << result.ai_overrides_example_size << "\n"
         << "ai_overrides_example_sha256=" << result.ai_overrides_example_sha256 << "\n"
         << "download_export=/storage/emulated/0/Download/so2dumper\n"
         << "previous_aliases=" << result.previous_aliases << "\n"
         << "migrated_aliases=" << result.migrated_aliases << "\n"
         << "structural_aliases=" << result.aliases << "\n"
         << "obfuscation_pattern=15-uppercase-A-through-H-with-compiler-wrappers\n"
         << "alias_confidence=exact,inherited,semantic,structural,guess\n"
         << "semantic_analysis=attributes,arm64-reachable-cfg-dataflow,"
            "direct-indirect-and-literal-calls,"
            "virtual-dispatch,delegate-stores,string-xrefs,field-access,interprocedural,"
            "event-di,cfg-shape,generic-sharing\n"
         << "confidence_score=0-100-with-evidence\n"
         << "cross_version_matching=exact,fuzzy_unique,fuzzy_graph\n"
         << "structural_fingerprint=sha256-96\n"
         << "types=" << result.stats.types << "\n"
         << "methods=" << result.stats.methods << "\n"
         << "fields=" << result.stats.fields << "\n"
         << "properties=" << result.stats.properties << "\n"
         << "events=" << result.stats.events << "\n"
         << "field_defaults=" << result.stats.field_defaults << "\n"
         << "parameter_defaults=" << result.stats.parameter_defaults << "\n"
         << "generic_constraints=" << result.stats.generic_constraints << "\n"
         << "cache=miss\n"
         << "complete=true\n";
    if (!write_atomic(paths.info, info.str())) {
        LOGE("Failed atomically writing %s", paths.info.c_str());
        return fail("info_write_failed", std::string("Failed writing ") + paths.info);
    }

    if (force_redump && std::remove(paths.force.c_str()) != 0 && errno != ENOENT) {
        LOGW("Cannot consume successful force-redump marker %s", paths.force.c_str());
    }
    remove_file(paths.error);
    remove_file(paths.unsupported_build);
    if (!write_export_marker(paths, "generated")) {
        LOGE("Failed writing MediaStore export marker %s", paths.export_ready.c_str());
        return fail("export_marker_write_failed", "Failed scheduling Download export");
    }
    LOGI("so2_dumper wrote verified outputs: metadata=%zu dump=%llu readable=%llu aliases=%u "
         "xrefs=%u diff=%u graph=%u native=%u ai=%u",
         metadata.size(), static_cast<unsigned long long>(result.dump_size),
         static_cast<unsigned long long>(result.readable_dump_size), result.aliases,
         result.semantic_xrefs, result.version_diff_rows, result.event_di_edges,
         result.native_symbols, result.ai_context_records);
    return true;
}

} // namespace standoff2
