// so2_dumper by kvuco.

#include "standoff2_dump.h"

#include "embedded_tools.h"
#include "log.h"
#include "sha256.h"
#include "standoff2_profile.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <streambuf>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace standoff2 {
namespace {

constexpr size_t kMaxMethodScan = 0x4000;

constexpr uint32_t kMetadataMagic = 0xFAB11BAF;
constexpr size_t kMetadataSectionCount = 31;

enum MetadataSection : size_t {
    kStringLiterals = 0,
    kStringLiteralData = 1,
    kStrings = 2,
    kEvents = 3,
    kProperties = 4,
    kMethods = 5,
    kParameterDefaultValues = 6,
    kFieldDefaultValues = 7,
    kDefaultValueData = 8,
    kFieldMarshaledSizes = 9,
    kParameters = 10,
    kFields = 11,
    kGenericParameters = 12,
    kGenericParameterConstraints = 13,
    kGenericContainers = 14,
    kNestedTypes = 15,
    kInterfaces = 16,
    kVtableMethods = 17,
    kInterfaceOffsets = 18,
    kTypeDefinitions = 19,
    kImages = 20,
    kAttributeData = 24,
    kAttributeDataRanges = 25,
};

template<typename T>
T read_value(const void *address) {
    T value{};
    std::memcpy(&value, address, sizeof(value));
    return value;
}

struct Section {
    uint32_t offset;
    uint32_t size;
    uint32_t count;
};

class MetadataView {
public:
    MetadataView(const std::vector<uint8_t> &data, uint32_t expected_version) : data_(data) {
        if (data_.size() < 8 + kMetadataSectionCount * 12 ||
            read_value<uint32_t>(data_.data()) != kMetadataMagic ||
            read_value<uint32_t>(data_.data() + 4) != expected_version) {
            return;
        }

        for (size_t index = 0; index < sections_.size(); ++index) {
            const size_t header = 8 + index * 12;
            sections_[index] = {
                    read_value<uint32_t>(data_.data() + header),
                    read_value<uint32_t>(data_.data() + header + 4),
                    read_value<uint32_t>(data_.data() + header + 8),
            };
            const Section &section = sections_[index];
            if (section.offset > data_.size() || section.size > data_.size() - section.offset) {
                return;
            }
        }
        valid_ = true;
    }

    bool valid() const {
        return valid_;
    }

    uint32_t count(MetadataSection section) const {
        return sections_[section].count;
    }

    uint32_t size(MetadataSection section) const {
        return sections_[section].size;
    }

    const uint8_t *record(MetadataSection section, int64_t index, size_t size) const {
        if (!valid_ || index < 0) {
            return nullptr;
        }
        const Section &entry = sections_[section];
        const size_t value = static_cast<size_t>(index);
        if (value >= entry.count || size > entry.size || value > (entry.size - size) / size) {
            return nullptr;
        }
        return data_.data() + entry.offset + value * size;
    }

    const uint8_t *data(MetadataSection section, uint32_t offset, size_t size) const {
        if (!valid_) {
            return nullptr;
        }
        const Section &entry = sections_[section];
        if (offset > entry.size || size > entry.size - offset) {
            return nullptr;
        }
        return data_.data() + entry.offset + offset;
    }

    std::string_view string(uint32_t index) const {
        static constexpr char kInvalidString[] = "<invalid-string>";
        const Section &strings = sections_[kStrings];
        if (!valid_ || index >= strings.size) {
            return kInvalidString;
        }
        const char *start = reinterpret_cast<const char *>(data_.data() + strings.offset + index);
        const size_t remaining = strings.size - index;
        const void *end = std::memchr(start, '\0', remaining);
        if (!end) {
            return kInvalidString;
        }
        return {start, static_cast<size_t>(static_cast<const char *>(end) - start)};
    }

    std::string_view string_literal(uint32_t index) const {
        if (!valid_ || index >= sections_[kStringLiterals].count) {
            return {};
        }
        const uint8_t *record = this->record(kStringLiterals, index, 4);
        if (!record) {
            return {};
        }
        const int32_t start_value = read_value<int32_t>(record);
        int32_t end_value = static_cast<int32_t>(sections_[kStringLiteralData].size);
        if (index + 1 < sections_[kStringLiterals].count) {
            const uint8_t *next = this->record(kStringLiterals, index + 1, 4);
            if (!next) {
                return {};
            }
            end_value = read_value<int32_t>(next);
        }
        if (start_value < 0 || end_value < start_value ||
            static_cast<uint32_t>(end_value) > sections_[kStringLiteralData].size) {
            return {};
        }
        const uint8_t *start = data(kStringLiteralData, static_cast<uint32_t>(start_value),
                                    static_cast<size_t>(end_value - start_value));
        return start ? std::string_view(reinterpret_cast<const char *>(start),
                                        static_cast<size_t>(end_value - start_value))
                     : std::string_view();
    }

private:
    const std::vector<uint8_t> &data_;
    std::array<Section, kMetadataSectionCount> sections_{};
    bool valid_ = false;
};

struct TypeDefinition {
    uint32_t name_index;
    uint32_t namespace_index;
    int32_t byval_type_index;
    int32_t declaring_type_index;
    int32_t parent_index;
    int16_t generic_container_index;
    uint32_t flags;
    int32_t field_start;
    int32_t method_start;
    int32_t event_start;
    int32_t property_start;
    int32_t nested_types_start;
    int32_t interfaces_start;
    int32_t vtable_start;
    int32_t interface_offsets_start;
    uint16_t method_count;
    uint16_t property_count;
    uint16_t field_count;
    uint16_t event_count;
    uint16_t nested_type_count;
    uint16_t vtable_count;
    uint16_t interfaces_count;
    uint16_t interface_offsets_count;
    uint32_t bitfield;
    uint32_t token;

    bool is_value_type() const {
        return (bitfield & 1U) != 0;
    }

    bool is_enum() const {
        return (bitfield & 2U) != 0;
    }
};

struct MethodDefinition {
    uint32_t name_index;
    uint16_t declaring_type;
    int32_t return_type;
    int32_t parameter_start;
    int16_t generic_container_index;
    uint32_t token;
    uint16_t flags;
    uint16_t iflags;
    uint16_t slot;
    uint16_t parameter_count;
};

struct FieldDefinition {
    uint32_t name_index;
    int32_t type_index;
    uint32_t token;
};

struct ParameterDefinition {
    uint32_t name_index;
    uint32_t token;
    int32_t type_index;
};

struct PropertyDefinition {
    uint32_t name_index;
    int32_t get;
    int32_t set;
    uint32_t attrs;
    uint32_t token;
};

struct EventDefinition {
    uint32_t name_index;
    int32_t type_index;
    int32_t add;
    int32_t remove;
    int32_t raise;
    uint32_t token;
};

struct DefaultValueDefinition {
    int32_t owner_index;
    int32_t type_index;
    int32_t data_index;
};

struct GenericParameterDefinition {
    int16_t owner_index;
    uint32_t name_index;
    int16_t constraints_start;
    uint16_t constraints_count;
    uint16_t index_in_owner;
    uint16_t flags;
};

struct ImageDefinition {
    uint32_t name_index;
    uint32_t assembly_index;
    int16_t type_start;
    uint32_t type_count;
    uint32_t token;
    int32_t custom_attribute_start;
    uint32_t custom_attribute_count;
};

struct AttributeRange {
    uint32_t token;
    uint32_t start_offset;
};

struct RuntimeType {
    uintptr_t data;
    uint16_t attrs;
    uint8_t kind;
    bool byref;
    bool value_type;
};

struct ModuleInfo {
    uint64_t method_count;
    uintptr_t method_pointers;
};

enum class OutputMode : uint8_t {
    Canonical,
    Readable,
};

enum class MethodRole : uint8_t {
    None,
    Getter,
    Setter,
    EventAdd,
    EventRemove,
    EventRaise,
};

enum class AliasConfidence : uint8_t {
    None,
    Exact,
    Inherited,
    Semantic,
    Structural,
    Guess,
};

enum class AliasSource : uint8_t {
    None,
    MetadataIndex,
    ParameterPosition,
    GenericPosition,
    MetadataAccessor,
    InterfaceVtable,
    StateMachineAttribute,
    CompilerGenerated,
    SerializationAttribute,
    Arm64CallGraph,
    Arm64StringXref,
    Arm64FieldAccess,
    Interprocedural,
    EventDiGraph,
    AiOverride,
    PreviousVersion,
};

enum class StateMachineKind : uint8_t {
    None,
    Async,
    Iterator,
};

struct StateMachineLink {
    StateMachineKind kind = StateMachineKind::None;
    uint32_t method_index = 0;
};

struct SerializationHint {
    std::string name;
    std::string attribute;
    uint32_t priority = 0;
};

struct SemanticCandidate {
    std::string subject;
    std::string prefix;
    AliasSource source = AliasSource::None;
};

struct AliasAssessment {
    uint32_t score = 0;
    uint32_t evidence_count = 0;
    std::string evidence;
};

struct VirtualDispatchSite {
    uint32_t type_index = 0;
    uint32_t class_offset = 0;

    bool operator<(const VirtualDispatchSite &other) const {
        return type_index != other.type_index ? type_index < other.type_index
                                              : class_offset < other.class_offset;
    }

    bool operator==(const VirtualDispatchSite &other) const {
        return type_index == other.type_index && class_offset == other.class_offset;
    }
};

struct EventDiEdge {
    std::string relation;
    uint32_t source_method = 0;
    uint32_t callee_method = 0;
    int32_t target_method = -1;
    std::string subject;
    std::string evidence;
    uint32_t confidence_score = 0;
};

struct MethodAnalysis {
    std::vector<uint32_t> calls;
    std::vector<uint32_t> indirect_calls;
    std::vector<uint32_t> virtual_calls;
    std::vector<uint32_t> callback_targets;
    std::vector<uint32_t> string_literals;
    std::vector<std::string> native_strings;
    std::vector<uint32_t> fields_read;
    std::vector<uint32_t> fields_written;
    std::vector<VirtualDispatchSite> virtual_dispatches;
    std::vector<uint32_t> propagated_calls;
    std::vector<uint32_t> propagated_string_literals;
    std::vector<std::string> propagated_native_strings;
    std::vector<uint32_t> propagated_fields_read;
    std::vector<uint32_t> propagated_fields_written;
    std::vector<uint32_t> instruction_offsets;
    uint32_t unresolved_indirect_calls = 0;
    uint32_t instruction_count = 0;
    uint32_t basic_block_count = 0;
    uint32_t branch_count = 0;
    uint32_t conditional_branch_count = 0;
    uint8_t interprocedural_depth = 0;
};

struct AiOverrideRow {
    uint32_t line = 0;
    std::string kind;
    std::string fingerprint;
    std::string alias;
    std::string reason;
    std::string status;
    std::string details;
    bool applied = false;
};

struct InstanceField {
    int32_t offset;
    uint32_t index;
};

enum class RegisterKind : uint8_t {
    Unknown,
    IntegerConstant,
    RuntimeAddress,
    StackPointer,
    ThisOffset,
    ObjectInstance,
    ObjectClass,
    VirtualMethod,
};

struct RegisterState {
    RegisterKind kind = RegisterKind::Unknown;
    int64_t value = 0;
    uint32_t type_index = std::numeric_limits<uint32_t>::max();
};

struct Arm64State {
    std::array<RegisterState, 32> registers{};
    std::map<int64_t, RegisterState> stack_slots;
};

struct PreviousAlias {
    std::string kind;
    uint32_t index = 0;
    std::string original;
    std::string alias;
    std::string confidence;
    std::string source;
    std::string structural_fingerprint;
    std::string matching_fingerprint;
    std::string neighborhood_fingerprint;
    uint32_t confidence_score = 0;
    std::string evidence;
    bool seen = false;
};

struct AliasMatchResult {
    int32_t previous_index = -1;
    std::string mode;
    uint32_t similarity_score = 0;
    std::string computed_alias;
    bool symbol_moved = false;
    bool migrated = false;
};

struct VersionDiffRow {
    std::string status;
    std::string match_mode;
    std::string similarity_score;
    std::string kind;
    std::string fingerprint;
    std::string matching_fingerprint;
    std::string old_index;
    std::string new_index;
    std::string old_original;
    std::string new_original;
    std::string old_alias;
    std::string new_alias;
    std::string old_confidence_score;
    std::string new_confidence_score;
    std::string old_evidence;
    std::string new_evidence;
};

class ReadableMaps {
public:
    ReadableMaps(uintptr_t base, size_t span) {
        std::ifstream maps("/proc/self/maps");
        std::string line;
        while (std::getline(maps, line)) {
            unsigned long long start = 0;
            unsigned long long end = 0;
            char permissions[5]{};
            if (std::sscanf(line.c_str(), "%llx-%llx %4s", &start, &end, permissions) != 3 ||
                permissions[0] != 'r') {
                continue;
            }
            const uintptr_t range_start = std::max(base, static_cast<uintptr_t>(start));
            const uintptr_t range_end = std::min(base + span, static_cast<uintptr_t>(end));
            if (range_start >= range_end) {
                continue;
            }
            if (!ranges_.empty() && range_start <= ranges_.back().end) {
                ranges_.back().end = std::max(ranges_.back().end, range_end);
            } else {
                ranges_.push_back({range_start, range_end});
            }
        }
#if !defined(__ANDROID__)
        // The production target exposes /proc/self/maps. The fixed-address host
        // harness uses one mmap region on macOS, where procfs is unavailable.
        if (ranges_.empty()) {
            ranges_.push_back({base, base + span});
        }
#endif
    }

    bool valid() const {
        return !ranges_.empty();
    }

    bool contains(uintptr_t address, size_t size) const {
        if (!size || address > std::numeric_limits<uintptr_t>::max() - size) {
            return false;
        }
        const auto found = std::upper_bound(
                ranges_.begin(), ranges_.end(), address,
                [](uintptr_t value, const Range &range) { return value < range.start; });
        if (found == ranges_.begin()) {
            return false;
        }
        const Range &range = *std::prev(found);
        return address >= range.start && address + size <= range.end;
    }

private:
    struct Range {
        uintptr_t start;
        uintptr_t end;
    };

    std::vector<Range> ranges_;
};

class MappedFile {
public:
    ~MappedFile() {
        close();
    }

    bool open(const char *path, const VersionProfile &profile) {
        close();
        if (!path) {
            return false;
        }
        fd_ = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) {
            return false;
        }
        struct stat status{};
        if (fstat(fd_, &status) != 0 || !S_ISREG(status.st_mode) || status.st_size < 0 ||
            static_cast<uint64_t>(status.st_size) != profile.libunity_size) {
            close();
            return false;
        }
        size_ = static_cast<size_t>(status.st_size);
        void *mapping = mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, fd_, 0);
        if (mapping == MAP_FAILED) {
            close();
            return false;
        }
        data_ = static_cast<const uint8_t *>(mapping);
        profile_ = &profile;
        return true;
    }

    const uint8_t *at(size_t offset, size_t size) const {
        return data_ && offset <= size_ && size <= size_ - offset ? data_ + offset : nullptr;
    }

    const uint8_t *data_at_rva(uintptr_t rva, size_t size) const {
        if (!profile_ || rva < profile_->data_start_rva || rva > profile_->data_end_rva ||
            size > profile_->data_end_rva - rva) {
            return nullptr;
        }
        return at(profile_->data_file_offset +
                  static_cast<size_t>(rva - profile_->data_start_rva), size);
    }

private:
    void close() {
        if (data_) {
            munmap(const_cast<uint8_t *>(data_), size_);
            data_ = nullptr;
        }
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        size_ = 0;
        profile_ = nullptr;
    }

    int fd_ = -1;
    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    const VersionProfile *profile_ = nullptr;
};

class HashingFileBuffer final : public std::streambuf {
public:
    bool open(const std::string &path) {
        setp(buffer_.data(), buffer_.data() + buffer_.size());
        return file_.open(path, std::ios::binary | std::ios::out | std::ios::trunc) != nullptr;
    }

    bool close(std::string &digest, uint64_t &size) {
        if (sync() != 0 || file_.close() == nullptr) {
            return false;
        }
        digest = hasher_.finish();
        size = size_;
        return true;
    }

protected:
    std::streamsize xsputn(const char *data, std::streamsize count) override {
        if (count <= 0) {
            return 0;
        }
        const auto available = static_cast<std::streamsize>(epptr() - pptr());
        if (count <= available) {
            std::memcpy(pptr(), data, static_cast<size_t>(count));
            pbump(static_cast<int>(count));
            return count;
        }
        if (!flush_buffer()) {
            return 0;
        }
        if (count >= static_cast<std::streamsize>(buffer_.size())) {
            const std::streamsize written = file_.sputn(data, count);
            if (written > 0) {
                hasher_.update(reinterpret_cast<const uint8_t *>(data),
                               static_cast<size_t>(written));
                size_ += static_cast<uint64_t>(written);
            }
            return written;
        }
        std::memcpy(pptr(), data, static_cast<size_t>(count));
        pbump(static_cast<int>(count));
        return count;
    }

    int_type overflow(int_type value) override {
        if (!flush_buffer()) {
            return traits_type::eof();
        }
        if (!traits_type::eq_int_type(value, traits_type::eof())) {
            *pptr() = traits_type::to_char_type(value);
            pbump(1);
        }
        return traits_type::not_eof(value);
    }

    int sync() override {
        return flush_buffer() && file_.pubsync() == 0 ? 0 : -1;
    }

private:
    bool flush_buffer() {
        const std::streamsize count = pptr() - pbase();
        if (count > 0) {
            const std::streamsize written = file_.sputn(pbase(), count);
            if (written != count) {
                return false;
            }
            hasher_.update(reinterpret_cast<const uint8_t *>(pbase()),
                           static_cast<size_t>(count));
            size_ += static_cast<uint64_t>(count);
        }
        setp(buffer_.data(), buffer_.data() + buffer_.size());
        return true;
    }

    std::filebuf file_;
    std::array<char, 64 * 1024> buffer_{};
    Sha256Hasher hasher_;
    uint64_t size_ = 0;
};

class BlobReader {
public:
    BlobReader(const uint8_t *data, size_t size) : current_(data), end_(data + size) {
    }

    template<typename T>
    bool read(T &value) {
        if (static_cast<size_t>(end_ - current_) < sizeof(T)) {
            return false;
        }
        value = read_value<T>(current_);
        current_ += sizeof(T);
        return true;
    }

    bool read_compressed_uint32(uint32_t &value) {
        uint8_t first = 0;
        if (!read(first)) {
            return false;
        }
        if ((first & 0x80U) == 0) {
            value = first;
            return true;
        }
        if ((first & 0xC0U) == 0x80U) {
            uint8_t second = 0;
            if (!read(second)) {
                return false;
            }
            value = (static_cast<uint32_t>(first & 0x3FU) << 8U) | second;
            return true;
        }
        if ((first & 0xE0U) == 0xC0U) {
            uint8_t bytes[3]{};
            if (!read(bytes[0]) || !read(bytes[1]) || !read(bytes[2])) {
                return false;
            }
            value = (static_cast<uint32_t>(first & 0x1FU) << 24U) |
                    (static_cast<uint32_t>(bytes[0]) << 16U) |
                    (static_cast<uint32_t>(bytes[1]) << 8U) | bytes[2];
            return true;
        }
        if (first == 0xF0U) {
            return read(value);
        }
        if (first == 0xFEU) {
            value = std::numeric_limits<uint32_t>::max() - 1;
            return true;
        }
        if (first == 0xFFU) {
            value = std::numeric_limits<uint32_t>::max();
            return true;
        }
        return false;
    }

    bool read_compressed_int32(int32_t &value) {
        uint32_t encoded = 0;
        if (!read_compressed_uint32(encoded)) {
            return false;
        }
        if (encoded == std::numeric_limits<uint32_t>::max()) {
            value = std::numeric_limits<int32_t>::min();
            return true;
        }
        const bool negative = (encoded & 1U) != 0;
        encoded >>= 1U;
        value = negative ? -static_cast<int32_t>(encoded + 1U)
                         : static_cast<int32_t>(encoded);
        return true;
    }

    bool read_bytes(size_t size, const uint8_t *&value) {
        if (static_cast<size_t>(end_ - current_) < size) {
            return false;
        }
        value = current_;
        current_ += size;
        return true;
    }

    size_t remaining() const {
        return static_cast<size_t>(end_ - current_);
    }

private:
    const uint8_t *current_;
    const uint8_t *end_;
};

class DumpGenerator {
public:
    DumpGenerator(const void *libunity_base, const std::vector<uint8_t> &metadata,
                  const char *libunity_path, std::string_view previous_alias_map,
                  std::string_view ai_overrides, const VersionProfile &profile, bool quiet)
            : base_(reinterpret_cast<uintptr_t>(libunity_base)),
              metadata_(metadata, profile.metadata_version),
              readable_maps_(base_, profile.runtime_image_span),
              libunity_path_(libunity_path ? libunity_path : ""),
              previous_alias_map_(previous_alias_map),
              ai_overrides_input_(ai_overrides),
              profile_(profile),
              quiet_(quiet) {
    }

    bool validate() {
        if (!initialize()) {
            return false;
        }
        for (uint32_t index = 0; index < type_count_; ++index) {
            type_name(index);
            if (failed_) {
                return false;
            }
        }
        for (uint32_t type_index = 0; type_index < profile_.counts.type_definitions; ++type_index) {
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition)) {
                return false;
            }
            for (uint32_t local = 0; local < definition.field_count; ++local) {
                FieldDefinition field{};
                if (!read_field(static_cast<int64_t>(definition.field_start) + local, field) ||
                    field.type_index < 0 || static_cast<uint32_t>(field.type_index) >= type_count_) {
                    return false;
                }
                const RuntimeType runtime = runtime_type(static_cast<uint32_t>(field.type_index));
                if ((runtime.attrs & kFieldLiteral) == 0) {
                    field_offset(type_index, local, definition.is_value_type(),
                                 (runtime.attrs & kStatic) != 0);
                }
                if (failed_) {
                    return false;
                }
            }
        }
        return true;
    }

    bool generate(const std::string &path, const std::string &readable_path,
                  const std::string &aliases_path, const std::string &xrefs_path,
                  const std::string &version_diff_path,
                  const std::string &event_di_graph_path,
                  const std::string &native_symbols_path,
                  const std::string &ida_import_path,
                  const std::string &ghidra_import_path,
                  const std::string &ai_context_path,
                  const std::string &ai_context_index_path,
                  const std::string &so2_query_path,
                  const std::string &so2_ctl_path,
                  const std::string &ai_overrides_status_path,
                  const std::string &ai_overrides_example_path,
                  DumpResult &result) {
        if (!initialize()) {
            return false;
        }
        if (!mapped_file_.open(libunity_path_.c_str(), profile_)) {
            LOGE("Cannot map verified libunity file %s", libunity_path_.c_str());
            return false;
        }
        load_previous_aliases();
        load_ai_overrides();

        const std::string temporary_event_di_graph_path = event_di_graph_path + ".tmp";
        const std::string temporary_native_symbols_path = native_symbols_path + ".tmp";
        const std::string temporary_ida_import_path = ida_import_path + ".tmp";
        const std::string temporary_ghidra_import_path = ghidra_import_path + ".tmp";
        const std::string temporary_ai_context_path = ai_context_path + ".tmp";
        const std::string temporary_ai_context_index_path = ai_context_index_path + ".tmp";
        const std::string temporary_so2_query_path = so2_query_path + ".tmp";
        const std::string temporary_so2_ctl_path = so2_ctl_path + ".tmp";
        const std::string temporary_ai_overrides_status_path =
                ai_overrides_status_path + ".tmp";
        const std::string temporary_ai_overrides_example_path =
                ai_overrides_example_path + ".tmp";
        const auto cleanup_analysis_exports = [&]() {
            std::remove(temporary_event_di_graph_path.c_str());
            std::remove(temporary_native_symbols_path.c_str());
            std::remove(temporary_ida_import_path.c_str());
            std::remove(temporary_ghidra_import_path.c_str());
            std::remove(temporary_ai_context_path.c_str());
            std::remove(temporary_ai_context_index_path.c_str());
            std::remove(temporary_so2_query_path.c_str());
            std::remove(temporary_so2_ctl_path.c_str());
            std::remove(temporary_ai_overrides_status_path.c_str());
            std::remove(temporary_ai_overrides_example_path.c_str());
        };
        cleanup_analysis_exports();

        const std::string temporary_path = path + ".tmp";
        std::remove(temporary_path.c_str());
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);

        reset_write_counters();
        const bool generated = write_contents(output, OutputMode::Canonical);
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!generated || !stream_ok || !closed || !counts_valid()) {
            std::remove(temporary_path.c_str());
            LOGE("Failed while generating %s after %u types and %u methods (stream=%s)",
                 path.c_str(), written_types_, written_methods_, stream_ok ? "ok" : "failed");
            return false;
        }
        result.stats = stats_;
        result.dump_size = size;
        result.dump_sha256 = std::move(digest);
        const std::string temporary_aliases_path = aliases_path + ".tmp";
        std::remove(temporary_aliases_path.c_str());
        if (!write_alias_map(temporary_aliases_path, result)) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            return false;
        }

        const std::string temporary_xrefs_path = xrefs_path + ".tmp";
        const std::string temporary_version_diff_path = version_diff_path + ".tmp";
        std::remove(temporary_xrefs_path.c_str());
        std::remove(temporary_version_diff_path.c_str());
        if (!write_semantic_xrefs(temporary_xrefs_path, result) ||
            !write_version_diff(temporary_version_diff_path, result) ||
            !write_event_di_graph(temporary_event_di_graph_path, result) ||
            !write_native_symbols(temporary_native_symbols_path, result) ||
            !write_disassembler_imports(temporary_ida_import_path,
                                        temporary_ghidra_import_path, result) ||
            !write_ai_context(temporary_ai_context_path, result) ||
            !write_ai_context_index(temporary_ai_context_path,
                                    temporary_ai_context_index_path, result) ||
            !write_text_artifact(temporary_so2_query_path, kSo2QueryScript,
                                 result.so2_query_size, result.so2_query_sha256) ||
            !write_text_artifact(temporary_so2_ctl_path, kSo2CtlScript,
                                 result.so2_ctl_size, result.so2_ctl_sha256) ||
            !write_ai_override_status(temporary_ai_overrides_status_path, result) ||
            !write_text_artifact(
                    temporary_ai_overrides_example_path,
                    "kind,structural_fingerprint,alias,reason\n"
                    "method,so2:000000000000000000000000,MeaningfulMethodName,"
                    "Replace fingerprint and describe AI evidence\n",
                    result.ai_overrides_example_size,
                    result.ai_overrides_example_sha256)) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_xrefs_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            cleanup_analysis_exports();
            return false;
        }

        const std::string temporary_readable_path = readable_path + ".tmp";
        std::remove(temporary_readable_path.c_str());
        HashingFileBuffer readable_buffer;
        if (!readable_buffer.open(temporary_readable_path)) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_xrefs_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            cleanup_analysis_exports();
            LOGE("Cannot open %s", temporary_readable_path.c_str());
            return false;
        }
        std::ostream readable_output(&readable_buffer);
        reset_write_counters();
        const bool readable_generated = write_contents(readable_output, OutputMode::Readable);
        readable_output.flush();
        const bool readable_stream_ok = readable_output.good();
        std::string readable_digest;
        uint64_t readable_size = 0;
        const bool readable_closed = readable_buffer.close(readable_digest, readable_size);
        if (!readable_generated || !readable_stream_ok || !readable_closed || !counts_valid()) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            std::remove(temporary_xrefs_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            cleanup_analysis_exports();
            LOGE("Failed while generating %s after %u types and %u methods",
                 readable_path.c_str(), written_types_, written_methods_);
            return false;
        }
        result.readable_dump_size = readable_size;
        result.readable_dump_sha256 = std::move(readable_digest);
#if !defined(SO2_DUMPER_CAPTURE_OUTPUTS)
        if (result.dump_size != profile_.canonical_dump_size ||
            result.dump_sha256 != profile_.canonical_dump_sha256 ||
            result.readable_dump_size == 0 || result.readable_dump_sha256.empty() ||
            result.aliases != profile_.counts.aliases || result.aliases_size == 0 ||
            result.aliases_sha256.empty() || result.semantic_xrefs == 0 ||
            result.semantic_xrefs_size == 0 || result.semantic_xrefs_sha256.empty() ||
            result.version_diff_size == 0 || result.version_diff_sha256.empty() ||
            result.event_di_edges == 0 || result.event_di_graph_size == 0 ||
            result.event_di_graph_sha256.empty() || result.native_symbols == 0 ||
            result.native_symbols_size == 0 || result.native_symbols_sha256.empty() ||
            result.ida_import_size == 0 || result.ida_import_sha256.empty() ||
            result.ghidra_import_size == 0 || result.ghidra_import_sha256.empty() ||
            result.ai_context_records == 0 || result.ai_context_size == 0 ||
            result.ai_context_sha256.empty() || result.ai_context_index_records !=
                    result.ai_context_records || result.ai_context_index_size == 0 ||
            result.ai_context_index_sha256.empty() || result.so2_query_size == 0 ||
            result.so2_query_sha256.empty() || result.so2_ctl_size == 0 ||
            result.so2_ctl_sha256.empty() || result.ai_overrides_status_size == 0 ||
            result.ai_overrides_status_sha256.empty() ||
            result.ai_overrides_example_size == 0 ||
            result.ai_overrides_example_sha256.empty()) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            std::remove(temporary_xrefs_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            cleanup_analysis_exports();
            LOGE("Generated output fingerprints do not match the supported build");
            return false;
        }
#endif
        if (std::rename(temporary_xrefs_path.c_str(), xrefs_path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            std::remove(temporary_xrefs_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            cleanup_analysis_exports();
            LOGE("Cannot move generated semantic xrefs to %s", xrefs_path.c_str());
            return false;
        }
        if (std::rename(temporary_event_di_graph_path.c_str(), event_di_graph_path.c_str()) != 0 ||
            std::rename(temporary_native_symbols_path.c_str(), native_symbols_path.c_str()) != 0 ||
            std::rename(temporary_ida_import_path.c_str(), ida_import_path.c_str()) != 0 ||
            std::rename(temporary_ghidra_import_path.c_str(), ghidra_import_path.c_str()) != 0 ||
            std::rename(temporary_ai_context_path.c_str(), ai_context_path.c_str()) != 0 ||
            std::rename(temporary_ai_context_index_path.c_str(),
                        ai_context_index_path.c_str()) != 0 ||
            std::rename(temporary_so2_query_path.c_str(), so2_query_path.c_str()) != 0 ||
            std::rename(temporary_so2_ctl_path.c_str(), so2_ctl_path.c_str()) != 0 ||
            std::rename(temporary_ai_overrides_status_path.c_str(),
                        ai_overrides_status_path.c_str()) != 0 ||
            std::rename(temporary_ai_overrides_example_path.c_str(),
                        ai_overrides_example_path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            cleanup_analysis_exports();
            LOGE("Cannot publish Event/DI or disassembler export artifacts");
            return false;
        }
        if (std::rename(temporary_version_diff_path.c_str(), version_diff_path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            std::remove(temporary_version_diff_path.c_str());
            LOGE("Cannot move generated version diff to %s", version_diff_path.c_str());
            return false;
        }
        if (std::rename(temporary_aliases_path.c_str(), aliases_path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            LOGE("Cannot move generated alias map to %s", aliases_path.c_str());
            return false;
        }
        if (std::rename(temporary_readable_path.c_str(), readable_path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_readable_path.c_str());
            LOGE("Cannot move generated readable dump to %s", readable_path.c_str());
            return false;
        }
        if (std::rename(temporary_path.c_str(), path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            LOGE("Cannot move generated dump to %s", path.c_str());
            return false;
        }

        LOGI("Generated dump.cs: %u types, %u methods, %u fields, %u properties, %u events",
             result.stats.types, result.stats.methods, result.stats.fields,
             result.stats.properties, result.stats.events);
        LOGI("Generated dump-readable.cs: %llu bytes",
             static_cast<unsigned long long>(result.readable_dump_size));
        LOGI("Generated semantic-xrefs.csv: %u rows; version-diff.csv: %u rows",
             result.semantic_xrefs, result.version_diff_rows);
        LOGI("Generated event-di-graph.csv: %u rows; native-symbols.csv: %u rows",
             result.event_di_edges, result.native_symbols);
        LOGI("Generated AI context/index: %u records; AI overrides=%u/%u applied",
             result.ai_context_index_records, result.ai_overrides_applied,
             result.ai_overrides_total);
        return true;
    }

private:
    static constexpr uint32_t kTypeVisibilityMask = 0x00000007;
    static constexpr uint32_t kTypeNotPublic = 0x00000000;
    static constexpr uint32_t kTypePublic = 0x00000001;
    static constexpr uint32_t kTypeNestedPublic = 0x00000002;
    static constexpr uint32_t kTypeNestedPrivate = 0x00000003;
    static constexpr uint32_t kTypeNestedFamily = 0x00000004;
    static constexpr uint32_t kTypeNestedAssembly = 0x00000005;
    static constexpr uint32_t kTypeNestedFamAndAssem = 0x00000006;
    static constexpr uint32_t kTypeNestedFamOrAssem = 0x00000007;
    static constexpr uint32_t kTypeInterface = 0x00000020;
    static constexpr uint32_t kTypeAbstract = 0x00000080;
    static constexpr uint32_t kTypeSealed = 0x00000100;
    static constexpr uint32_t kTypeSerializable = 0x00002000;

    static constexpr uint16_t kMemberAccessMask = 0x0007;
    static constexpr uint16_t kPrivate = 0x0001;
    static constexpr uint16_t kFamAndAssem = 0x0002;
    static constexpr uint16_t kAssembly = 0x0003;
    static constexpr uint16_t kFamily = 0x0004;
    static constexpr uint16_t kFamOrAssem = 0x0005;
    static constexpr uint16_t kPublic = 0x0006;
    static constexpr uint16_t kStatic = 0x0010;
    static constexpr uint16_t kFinal = 0x0020;
    static constexpr uint16_t kVirtual = 0x0040;
    static constexpr uint16_t kNewSlot = 0x0100;
    static constexpr uint16_t kAbstract = 0x0400;
    static constexpr uint16_t kPInvokeImpl = 0x2000;

    static constexpr uint16_t kFieldInitOnly = 0x0020;
    static constexpr uint16_t kFieldLiteral = 0x0040;
    static constexpr uint16_t kParamIn = 0x0001;
    static constexpr uint16_t kParamOut = 0x0002;
    static constexpr uint16_t kGenericReferenceType = 0x0004;
    static constexpr uint16_t kGenericValueType = 0x0008;
    static constexpr uint16_t kGenericDefaultConstructor = 0x0010;

    bool write_contents(std::ostream &output, OutputMode mode) {
        output << "// so2_dumper v1.8.0\n"
               << "// Address mode: ELF-relative (ASLR-independent)\n";
        if (mode == OutputMode::Readable) {
            output << "// Readable aliases are inferred; original names remain in dump.cs\n";
        }
        output << '\n';

        for (uint32_t image_index = 0; image_index < metadata_.count(kImages); ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) {
                failed_ = true;
                break;
            }
            output << "// Image " << image_index << ": "
                   << metadata_.string(image.name_index) << "\n";
        }

        for (uint32_t image_index = 0;
             !failed_ && image_index < metadata_.count(kImages);
             ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) {
                failed_ = true;
                break;
            }
            const std::string image_name(metadata_.string(image.name_index));
            const auto module = modules_.find(image_name);
            if (module == modules_.end()) {
                if (!quiet_) {
                    LOGE("Codegen module not found: %s", image_name.c_str());
                }
                failed_ = true;
                break;
            }

            for (uint32_t local_type = 0; local_type < image.type_count; ++local_type) {
                const int64_t type_index = static_cast<int64_t>(image.type_start) + local_type;
                if (!write_type(output, image_name, type_index, module->second, mode)) {
                    if (!quiet_) {
                        TypeDefinition definition{};
                        const std::string_view name = read_type_definition(type_index, definition)
                                                      ? metadata_.string(definition.name_index)
                                                      : std::string_view("<unreadable>");
                        LOGE("Type generation failed: image=%s index=%lld name=%.*s "
                             "after %u types and %u methods",
                             image_name.c_str(), static_cast<long long>(type_index),
                             static_cast<int>(name.size()), name.data(),
                             written_types_, written_methods_);
                    }
                    failed_ = true;
                    break;
                }
            }
        }

        stats_ = {
                written_types_, written_methods_, written_fields_, written_properties_,
                written_events_, written_field_defaults_, written_parameter_defaults_,
                written_generic_constraints_,
        };
        return !failed_ && output.good();
    }

    void reset_write_counters() {
        stats_ = {};
        written_types_ = 0;
        written_methods_ = 0;
        written_fields_ = 0;
        written_properties_ = 0;
        written_events_ = 0;
        written_field_defaults_ = 0;
        written_parameter_defaults_ = 0;
        written_generic_constraints_ = 0;
    }

    bool counts_valid() const {
        return written_types_ == profile_.counts.type_definitions &&
               written_methods_ == profile_.counts.methods &&
               written_fields_ == profile_.counts.fields &&
               written_properties_ == profile_.counts.properties &&
               written_events_ == profile_.counts.events &&
               written_field_defaults_ == profile_.counts.field_defaults &&
               written_parameter_defaults_ == profile_.counts.parameter_defaults &&
               written_generic_constraints_ == profile_.counts.generic_constraints;
    }

    bool address_valid(uintptr_t address, size_t size) const {
        return address >= base_ && size <= profile_.runtime_image_span &&
               address - base_ <= profile_.runtime_image_span - size &&
               readable_maps_.contains(address, size);
    }

    bool initialize() {
        if (sizeof(void *) != sizeof(uint64_t) || !base_ || !readable_maps_.valid() ||
            !metadata_.valid() ||
            metadata_.count(kTypeDefinitions) != profile_.counts.type_definitions ||
            metadata_.count(kMethods) != profile_.counts.methods ||
            metadata_.count(kFields) != profile_.counts.fields ||
            metadata_.count(kProperties) != profile_.counts.properties ||
            metadata_.count(kEvents) != profile_.counts.events ||
            metadata_.count(kImages) != profile_.counts.codegen_modules) {
            if (!quiet_) {
                LOGE("Unexpected metadata/runtime layout for dump.cs");
            }
            return false;
        }

        const uintptr_t code_registration = base_ + profile_.code_registration_offset;
        const uintptr_t metadata_registration = base_ + profile_.metadata_registration_offset;
        if (!address_valid(code_registration, 16 * sizeof(uint64_t)) ||
            !address_valid(metadata_registration, 16 * sizeof(uint64_t))) {
            return false;
        }

        std::array<uint64_t, 16> code{};
        std::array<uint64_t, 16> registration{};
        std::memcpy(code.data(), reinterpret_cast<const void *>(code_registration), sizeof(code));
        std::memcpy(registration.data(),
                    reinterpret_cast<const void *>(metadata_registration),
                    sizeof(registration));

        type_count_ = static_cast<uint32_t>(registration[5]);
        type_pointers_ = static_cast<uintptr_t>(registration[10]);
        field_offset_count_ = static_cast<uint32_t>(registration[9]);
        field_offsets_ = static_cast<uintptr_t>(registration[11]);
        const uint32_t module_count = static_cast<uint32_t>(code[14]);
        const uintptr_t module_pointers = static_cast<uintptr_t>(code[8]);

        if (type_count_ != profile_.counts.runtime_types ||
            field_offset_count_ != profile_.counts.field_offset_tables ||
            module_count != profile_.counts.codegen_modules ||
            !address_valid(type_pointers_, static_cast<size_t>(type_count_) * sizeof(uint64_t)) ||
            !address_valid(field_offsets_, static_cast<size_t>(field_offset_count_) * sizeof(uint64_t)) ||
            !address_valid(module_pointers, static_cast<size_t>(module_count) * sizeof(uint64_t))) {
            if (!quiet_) {
                LOGE("Registration validation failed: types=%u fields=%u modules=%u",
                     type_count_, field_offset_count_, module_count);
            }
            return false;
        }

        type_names_.resize(type_count_);
        nested_type_names_.resize(type_count_);
        readable_type_names_.resize(type_count_);
        readable_nested_type_names_.resize(type_count_);
        type_name_states_.assign(type_count_, 0);
        nested_type_name_states_.assign(type_count_, 0);
        readable_type_name_states_.assign(type_count_, 0);
        readable_nested_type_name_states_.assign(type_count_, 0);
        type_index_by_pointer_.reserve(type_count_ * 2);
        for (uint32_t index = 0; index < type_count_; ++index) {
            const uintptr_t pointer = read_value<uint64_t>(
                    reinterpret_cast<const void *>(type_pointers_ + index * sizeof(uint64_t)));
            if (!address_valid(pointer, 24)) {
                if (!quiet_) {
                    LOGE("Invalid runtime type pointer %u: %p", index,
                         reinterpret_cast<const void *>(pointer));
                }
                return false;
            }
            type_index_by_pointer_.emplace(pointer, index);
        }

        uint64_t total_method_pointers = 0;
        modules_.reserve(module_count * 2);
        for (uint32_t index = 0; index < module_count; ++index) {
            const uintptr_t module_pointer = read_value<uint64_t>(
                    reinterpret_cast<const void *>(module_pointers + index * sizeof(uint64_t)));
            if (!address_valid(module_pointer, 20 * sizeof(uint64_t))) {
                return false;
            }
            std::array<uint64_t, 20> module{};
            std::memcpy(module.data(), reinterpret_cast<const void *>(module_pointer), sizeof(module));
            const uint64_t method_count = module[0];
            const uintptr_t method_pointers = static_cast<uintptr_t>(module[8]);
            const uintptr_t name_pointer = static_cast<uintptr_t>(module[12]);
            if (method_count > profile_.counts.methods ||
                !address_valid(name_pointer, 1) ||
                (method_count && !address_valid(method_pointers,
                                                static_cast<size_t>(method_count) * sizeof(uint64_t)))) {
                return false;
            }
            const size_t name_length = strnlen(reinterpret_cast<const char *>(name_pointer), 512);
            if (name_length == 0 || name_length == 512) {
                return false;
            }
            modules_.emplace(std::string(reinterpret_cast<const char *>(name_pointer), name_length),
                             ModuleInfo{method_count, method_pointers});
            total_method_pointers += method_count;
        }

        if (modules_.size() != module_count || total_method_pointers != profile_.counts.methods) {
            if (!quiet_) {
                LOGE("Codegen validation failed: modules=%zu pointers=%llu",
                     modules_.size(), static_cast<unsigned long long>(total_method_pointers));
            }
            return false;
        }

        field_defaults_.reserve(metadata_.count(kFieldDefaultValues) * 2);
        for (uint32_t index = 0; index < metadata_.count(kFieldDefaultValues); ++index) {
            DefaultValueDefinition value{};
            if (!read_default_value(kFieldDefaultValues, index, value) || value.owner_index < 0) {
                return false;
            }
            field_defaults_.emplace(value.owner_index, value);
        }

        parameter_defaults_.reserve(metadata_.count(kParameterDefaultValues) * 2);
        for (uint32_t index = 0; index < metadata_.count(kParameterDefaultValues); ++index) {
            DefaultValueDefinition value{};
            if (!read_default_value(kParameterDefaultValues, index, value) || value.owner_index < 0) {
                return false;
            }
            parameter_defaults_.emplace(value.owner_index, value);
        }
        if (field_defaults_.size() != metadata_.count(kFieldDefaultValues) ||
            parameter_defaults_.size() != metadata_.count(kParameterDefaultValues)) {
            return false;
        }
        return true;
    }

    bool read_type_definition(int64_t index, TypeDefinition &result) const {
        const uint8_t *data = metadata_.record(kTypeDefinitions, index, 82);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<uint32_t>(data + 4),
                read_value<int32_t>(data + 8),
                read_value<int32_t>(data + 12),
                read_value<int32_t>(data + 16),
                read_value<int16_t>(data + 20),
                read_value<uint32_t>(data + 22),
                read_value<int32_t>(data + 26),
                read_value<int32_t>(data + 30),
                read_value<int32_t>(data + 34),
                read_value<int32_t>(data + 38),
                read_value<int32_t>(data + 42),
                read_value<int32_t>(data + 46),
                read_value<int32_t>(data + 50),
                read_value<int32_t>(data + 54),
                read_value<uint16_t>(data + 58),
                read_value<uint16_t>(data + 60),
                read_value<uint16_t>(data + 62),
                read_value<uint16_t>(data + 64),
                read_value<uint16_t>(data + 66),
                read_value<uint16_t>(data + 68),
                read_value<uint16_t>(data + 70),
                read_value<uint16_t>(data + 72),
                read_value<uint32_t>(data + 74),
                read_value<uint32_t>(data + 78),
        };
        return true;
    }

    bool read_method(int64_t index, MethodDefinition &result) const {
        const uint8_t *data = metadata_.record(kMethods, index, 32);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<uint16_t>(data + 4),
                read_value<int32_t>(data + 6),
                read_value<int32_t>(data + 14),
                read_value<int16_t>(data + 18),
                read_value<uint32_t>(data + 20),
                read_value<uint16_t>(data + 24),
                read_value<uint16_t>(data + 26),
                read_value<uint16_t>(data + 28),
                read_value<uint16_t>(data + 30),
        };
        return true;
    }

    bool read_field(int64_t index, FieldDefinition &result) const {
        const uint8_t *data = metadata_.record(kFields, index, 12);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<int32_t>(data + 4),
                read_value<uint32_t>(data + 8),
        };
        return true;
    }

    bool read_parameter(int64_t index, ParameterDefinition &result) const {
        const uint8_t *data = metadata_.record(kParameters, index, 12);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<uint32_t>(data + 4),
                read_value<int32_t>(data + 8),
        };
        return true;
    }

    bool read_property(int64_t index, PropertyDefinition &result) const {
        const uint8_t *data = metadata_.record(kProperties, index, 20);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<int32_t>(data + 4),
                read_value<int32_t>(data + 8),
                read_value<uint32_t>(data + 12),
                read_value<uint32_t>(data + 16),
        };
        return true;
    }

    bool read_event(int64_t index, EventDefinition &result) const {
        const uint8_t *data = metadata_.record(kEvents, index, 24);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<int32_t>(data + 4),
                read_value<int32_t>(data + 8),
                read_value<int32_t>(data + 12),
                read_value<int32_t>(data + 16),
                read_value<uint32_t>(data + 20),
        };
        return true;
    }

    bool read_default_value(MetadataSection section, int64_t index,
                            DefaultValueDefinition &result) const {
        const uint8_t *data = metadata_.record(section, index, 12);
        if (!data) {
            return false;
        }
        result = {
                read_value<int32_t>(data),
                read_value<int32_t>(data + 4),
                read_value<int32_t>(data + 8),
        };
        return true;
    }

    bool read_generic_parameter(int64_t index, GenericParameterDefinition &result) const {
        const uint8_t *data = metadata_.record(kGenericParameters, index, 14);
        if (!data) {
            return false;
        }
        result = {
                read_value<int16_t>(data),
                read_value<uint32_t>(data + 2),
                read_value<int16_t>(data + 6),
                read_value<uint16_t>(data + 8),
                read_value<uint16_t>(data + 10),
                read_value<uint16_t>(data + 12),
        };
        return true;
    }

    bool read_image(int64_t index, ImageDefinition &result) const {
        const uint8_t *data = metadata_.record(kImages, index, 36);
        if (!data) {
            return false;
        }
        result = {
                read_value<uint32_t>(data),
                read_value<uint32_t>(data + 4),
                read_value<int16_t>(data + 8),
                read_value<uint32_t>(data + 10),
                read_value<uint32_t>(data + 24),
                read_value<int32_t>(data + 28),
                read_value<uint32_t>(data + 32),
        };
        return true;
    }

    bool read_attribute_range(int64_t index, AttributeRange &result) const {
        const uint8_t *data = metadata_.record(kAttributeDataRanges, index, 8);
        if (!data) {
            return false;
        }
        result = {read_value<uint32_t>(data), read_value<uint32_t>(data + 4)};
        return true;
    }

    RuntimeType runtime_type(uint32_t index) {
        if (index >= type_count_) {
            failed_ = true;
            return {};
        }
        const uintptr_t pointer = read_value<uint64_t>(
                reinterpret_cast<const void *>(type_pointers_ + index * sizeof(uint64_t)));
        return runtime_type_at(pointer);
    }

    RuntimeType runtime_type_at(uintptr_t pointer) {
        if (!address_valid(pointer, 24)) {
            failed_ = true;
            return {};
        }
        const uint64_t packed_attrs = read_value<uint64_t>(reinterpret_cast<const void *>(pointer));
        const uintptr_t data = read_value<uint64_t>(reinterpret_cast<const void *>(pointer + 8));
        const uint64_t packed_kind = read_value<uint64_t>(reinterpret_cast<const void *>(pointer + 16));
        return {
                data,
                static_cast<uint16_t>((packed_attrs >> 5) & 0xFFFF),
                static_cast<uint8_t>(packed_kind & 0xFF),
                ((packed_attrs >> 21) & 1U) != 0,
                ((packed_kind >> 8) & 1U) != 0,
        };
    }

    std::string generic_parameter_display_name(const GenericParameterDefinition &parameter,
                                               OutputMode mode) {
        const std::string_view original = metadata_.string(parameter.name_index);
        if (mode == OutputMode::Readable && is_obfuscated_name(original)) {
            return "T" + std::to_string(parameter.index_in_owner);
        }
        return std::string(original);
    }

    std::string generic_parameters(int16_t container_index,
                                   OutputMode mode = OutputMode::Canonical) {
        const uint8_t *container = metadata_.record(kGenericContainers, container_index, 16);
        if (!container) {
            failed_ = true;
            return "<invalid-generic>";
        }
        const int32_t count = read_value<int32_t>(container + 4);
        const int32_t start = read_value<int32_t>(container + 12);
        if (count < 0 || count > 64) {
            failed_ = true;
            return "<invalid-generic>";
        }
        std::string result = "<";
        for (int32_t index = 0; index < count; ++index) {
            GenericParameterDefinition parameter{};
            if (!read_generic_parameter(start + index, parameter)) {
                failed_ = true;
                return "<invalid-generic>";
            }
            if (index) {
                result += ", ";
            }
            result += generic_parameter_display_name(parameter, mode);
        }
        result += ">";
        return result;
    }

    bool write_generic_constraints(std::ostream &output, int16_t container_index,
                                   std::string_view prefix, OutputMode mode) {
        if (container_index < 0) {
            return true;
        }
        const uint8_t *container = metadata_.record(kGenericContainers, container_index, 16);
        if (!container) {
            return false;
        }
        const int32_t count = read_value<int32_t>(container + 4);
        const int32_t start = read_value<int32_t>(container + 12);
        if (count < 0 || count > 64) {
            return false;
        }

        for (int32_t local = 0; local < count; ++local) {
            GenericParameterDefinition parameter{};
            if (!read_generic_parameter(start + local, parameter)) {
                return false;
            }
            std::vector<std::string> constraints;
            const bool value_type = (parameter.flags & kGenericValueType) != 0;
            if ((parameter.flags & kGenericReferenceType) != 0) {
                constraints.emplace_back("class");
            } else if (value_type) {
                constraints.emplace_back("struct");
            }

            for (uint32_t index = 0; index < parameter.constraints_count; ++index) {
                const uint8_t *constraint = metadata_.record(
                        kGenericParameterConstraints,
                        static_cast<int64_t>(parameter.constraints_start) + index, 4);
                if (!constraint) {
                    return false;
                }
                const int32_t runtime_index = read_value<int32_t>(constraint);
                if (runtime_index < 0 || static_cast<uint32_t>(runtime_index) >= type_count_) {
                    return false;
                }
                constraints.push_back(type_name(static_cast<uint32_t>(runtime_index), false, 0,
                                                mode));
            }
            if (!value_type && (parameter.flags & kGenericDefaultConstructor) != 0) {
                constraints.emplace_back("new()");
            }
            if (constraints.empty()) {
                continue;
            }

            output << prefix << "where " << generic_parameter_display_name(parameter, mode) << " : "
                   << constraints.front();
            for (size_t index = 1; index < constraints.size(); ++index) {
                output << ", " << constraints[index];
            }
            written_generic_constraints_ += static_cast<uint32_t>(constraints.size());
        }
        return !failed_;
    }

    std::string type_name(uint32_t index, bool nested = false, uint32_t depth = 0,
                          OutputMode mode = OutputMode::Canonical) {
        if (index >= type_count_ || depth > 32) {
            failed_ = true;
            return "InvalidType";
        }
        std::vector<std::string> &cache = mode == OutputMode::Readable
                                          ? (nested ? readable_nested_type_names_
                                                    : readable_type_names_)
                                          : (nested ? nested_type_names_ : type_names_);
        std::vector<uint8_t> &states = mode == OutputMode::Readable
                                       ? (nested ? readable_nested_type_name_states_
                                                 : readable_type_name_states_)
                                       : (nested ? nested_type_name_states_ : type_name_states_);
        if (states[index] == 2) {
            return cache[index];
        }
        if (states[index] == 1) {
            return "RecursiveType";
        }
        states[index] = 1;
        const uintptr_t pointer = read_value<uint64_t>(
                reinterpret_cast<const void *>(type_pointers_ + index * sizeof(uint64_t)));
        cache[index] = format_type(pointer, nested, depth + 1, mode);
        states[index] = 2;
        return cache[index];
    }

    std::string type_name_at(uintptr_t pointer, bool nested, uint32_t depth, OutputMode mode) {
        const auto found = type_index_by_pointer_.find(pointer);
        if (found != type_index_by_pointer_.end()) {
            return type_name(found->second, nested, depth + 1, mode);
        }
        return format_type(pointer, nested, depth + 1, mode);
    }

    std::string format_type(uintptr_t pointer, bool nested, uint32_t depth, OutputMode mode) {
        if (depth > 32) {
            return "RecursiveType";
        }
        const RuntimeType type = runtime_type_at(pointer);
        switch (type.kind) {
            case 0x01: return "void";
            case 0x02: return "bool";
            case 0x03: return "char";
            case 0x04: return "sbyte";
            case 0x05: return "byte";
            case 0x06: return "short";
            case 0x07: return "ushort";
            case 0x08: return "int";
            case 0x09: return "uint";
            case 0x0A: return "long";
            case 0x0B: return "ulong";
            case 0x0C: return "float";
            case 0x0D: return "double";
            case 0x0E: return "string";
            case 0x16: return "TypedReference";
            case 0x18: return "IntPtr";
            case 0x19: return "UIntPtr";
            case 0x1C: return "object";
            case 0x11:
            case 0x12:
                return type_definition_name(type.data, nested, depth + 1, mode);
            case 0x13:
            case 0x1E:
                return generic_parameter_name(type.data, mode);
            case 0x0F:
                return type_name_at(type.data, false, depth + 1, mode) + "*";
            case 0x10:
                return type_name_at(type.data, false, depth + 1, mode) + "&";
            case 0x1D:
                return type_name_at(type.data, false, depth + 1, mode) + "[]";
            case 0x14:
                return array_type_name(type.data, depth + 1, mode);
            case 0x15:
                return generic_instance_name(type.data, depth + 1, mode);
            default: {
                char buffer[24];
                std::snprintf(buffer, sizeof(buffer), "Type_0x%02X", type.kind);
                return buffer;
            }
        }
    }

    std::string type_definition_name(uintptr_t handle, bool nested, uint32_t depth,
                                     OutputMode mode) {
        const uintptr_t start = base_ + profile_.metadata_offset + profile_.protected_type_definitions_offset;
        if (handle < start || (handle - start) % 82 != 0) {
            failed_ = true;
            return "InvalidTypeDefinition";
        }
        const uint64_t index = (handle - start) / 82;
        TypeDefinition definition{};
        if (index >= profile_.counts.type_definitions || !read_type_definition(index, definition)) {
            failed_ = true;
            return "InvalidTypeDefinition";
        }

        std::string result;
        if (definition.declaring_type_index >= 0) {
            result = type_name(static_cast<uint32_t>(definition.declaring_type_index), true,
                               depth + 1, mode);
            result += '.';
        }
        std::string name = mode == OutputMode::Readable &&
                           index < type_aliases_.size() && !type_aliases_[index].empty()
                           ? type_aliases_[index]
                           : std::string(metadata_.string(definition.name_index));
        if (definition.generic_container_index >= 0) {
            const size_t marker = name.find('`');
            if (marker != std::string::npos) {
                name.resize(marker);
            }
            if (!nested) {
                name += generic_parameters(definition.generic_container_index, mode);
            }
        }
        result += name;
        return result;
    }

    std::string generic_parameter_name(uintptr_t handle, OutputMode mode) {
        const uintptr_t start = base_ + profile_.metadata_offset + profile_.protected_generic_parameters_offset;
        if (handle < start || (handle - start) % 14 != 0) {
            failed_ = true;
            return "InvalidGenericParameter";
        }
        const uint64_t index = (handle - start) / 14;
        GenericParameterDefinition parameter{};
        if (!read_generic_parameter(static_cast<int64_t>(index), parameter)) {
            failed_ = true;
            return "InvalidGenericParameter";
        }
        return generic_parameter_display_name(parameter, mode);
    }

    std::string array_type_name(uintptr_t pointer, uint32_t depth, OutputMode mode) {
        if (!address_valid(pointer, 40)) {
            failed_ = true;
            return "InvalidArray";
        }
        const uintptr_t element = read_value<uint64_t>(reinterpret_cast<const void *>(pointer + 16));
        const uint8_t rank = static_cast<uint8_t>(
                read_value<uint64_t>(reinterpret_cast<const void *>(pointer + 32)) & 0xFF);
        std::string result = type_name_at(element, false, depth + 1, mode);
        result += '[';
        if (rank > 1) {
            result.append(rank - 1, ',');
        }
        result += ']';
        return result;
    }

    std::string generic_instance_name(uintptr_t pointer, uint32_t depth, OutputMode mode) {
        if (!address_valid(pointer, 32)) {
            failed_ = true;
            return "InvalidGenericInstance";
        }
        const uintptr_t class_instance = read_value<uint64_t>(
                reinterpret_cast<const void *>(pointer + 8));
        const uintptr_t type_pointer = read_value<uint64_t>(
                reinterpret_cast<const void *>(pointer + 16));
        std::string result = type_name_at(type_pointer, true, depth + 1, mode);
        const size_t marker = result.find('`');
        if (marker != std::string::npos) {
            result.resize(marker);
        }
        if (!address_valid(class_instance, 16)) {
            failed_ = true;
            return "InvalidGenericInstance";
        }
        const int64_t argument_count = read_value<int64_t>(
                reinterpret_cast<const void *>(class_instance));
        const uintptr_t arguments = read_value<uint64_t>(
                reinterpret_cast<const void *>(class_instance + 8));
        if (argument_count < 0 || argument_count > 64 ||
            (argument_count && !address_valid(arguments,
                                              static_cast<size_t>(argument_count) * sizeof(uint64_t)))) {
            failed_ = true;
            return "InvalidGenericInstance";
        }
        result += '<';
        for (int64_t index = 0; index < argument_count; ++index) {
            if (index) {
                result += ", ";
            }
            const uintptr_t argument = read_value<uint64_t>(
                    reinterpret_cast<const void *>(arguments + index * sizeof(uint64_t)));
            result += type_name_at(argument, false, depth + 1, mode);
        }
        result += '>';
        return result;
    }

    static std::string escape_string(const uint8_t *data, size_t size) {
        std::ostringstream output;
        output << '"';
        for (size_t index = 0; index < size; ++index) {
            const uint8_t value = data[index];
            switch (value) {
                case '\\': output << "\\\\"; break;
                case '"': output << "\\\""; break;
                case '\0': output << "\\0"; break;
                case '\a': output << "\\a"; break;
                case '\b': output << "\\b"; break;
                case '\t': output << "\\t"; break;
                case '\n': output << "\\n"; break;
                case '\v': output << "\\v"; break;
                case '\f': output << "\\f"; break;
                case '\r': output << "\\r"; break;
                default:
                    if (value < 0x20U || value == 0x7FU) {
                        output << "\\u00" << std::hex << std::uppercase
                               << std::setw(2) << std::setfill('0')
                               << static_cast<uint32_t>(value)
                               << std::dec << std::nouppercase << std::setfill(' ');
                    } else {
                        output << static_cast<char>(value);
                    }
                    break;
            }
        }
        output << '"';
        return output.str();
    }

    template<typename T>
    static std::string floating_point_value(T value, const char *type_name, const char *suffix) {
        if (std::isnan(value)) {
            return std::string(type_name) + ".NaN";
        }
        if (std::isinf(value)) {
            return std::string(type_name) +
                   (value < 0 ? ".NegativeInfinity" : ".PositiveInfinity");
        }
        std::ostringstream output;
        output << std::setprecision(std::numeric_limits<T>::max_digits10) << value << suffix;
        return output.str();
    }

    bool enum_underlying_type(const RuntimeType &type, RuntimeType &underlying) {
        const uintptr_t start = base_ + profile_.metadata_offset + profile_.protected_type_definitions_offset;
        if (type.data < start || (type.data - start) % 82 != 0) {
            return false;
        }
        TypeDefinition definition{};
        const uint64_t index = (type.data - start) / 82;
        if (index >= profile_.counts.type_definitions ||
            !read_type_definition(static_cast<int64_t>(index), definition) ||
            !definition.is_enum()) {
            return false;
        }
        for (uint32_t local = 0; local < definition.field_count; ++local) {
            FieldDefinition field{};
            if (!read_field(static_cast<int64_t>(definition.field_start) + local, field)) {
                return false;
            }
            if (metadata_.string(field.name_index) == "value__" && field.type_index >= 0 &&
                static_cast<uint32_t>(field.type_index) < type_count_) {
                underlying = runtime_type(static_cast<uint32_t>(field.type_index));
                return !failed_;
            }
        }
        return false;
    }

    bool format_default_value(const DefaultValueDefinition &definition, std::string &result) {
        if (definition.data_index == -1) {
            result = "null";
            return true;
        }
        if (definition.data_index < 0 || definition.type_index < 0 ||
            static_cast<uint32_t>(definition.type_index) >= type_count_) {
            return false;
        }
        const uint32_t data_index = static_cast<uint32_t>(definition.data_index);
        const uint32_t data_size = metadata_.size(kDefaultValueData);
        const uint8_t *data = metadata_.data(kDefaultValueData, data_index, 0);
        if (!data || data_index > data_size) {
            return false;
        }
        BlobReader reader(data, data_size - data_index);
        RuntimeType type = runtime_type(static_cast<uint32_t>(definition.type_index));
        if (type.kind == 0x11 || type.kind == 0x12) {
            RuntimeType underlying{};
            if (!enum_underlying_type(type, underlying)) {
                return false;
            }
            type = underlying;
        }

        switch (type.kind) {
            case 0x02: {
                uint8_t value = 0;
                if (!reader.read(value)) return false;
                result = value ? "true" : "false";
                return true;
            }
            case 0x03: {
                uint16_t value = 0;
                if (!reader.read(value)) return false;
                std::ostringstream output;
                output << "'\\u" << std::hex << std::uppercase << std::setw(4)
                       << std::setfill('0') << value << "'";
                result = output.str();
                return true;
            }
            case 0x04: {
                int8_t value = 0;
                if (!reader.read(value)) return false;
                result = std::to_string(static_cast<int32_t>(value));
                return true;
            }
            case 0x05: {
                uint8_t value = 0;
                if (!reader.read(value)) return false;
                result = std::to_string(static_cast<uint32_t>(value));
                return true;
            }
            case 0x06: {
                int16_t value = 0;
                if (!reader.read(value)) return false;
                result = std::to_string(value);
                return true;
            }
            case 0x07: {
                uint16_t value = 0;
                if (!reader.read(value)) return false;
                result = std::to_string(value);
                return true;
            }
            case 0x08: {
                int32_t value = 0;
                if (!reader.read_compressed_int32(value)) return false;
                result = std::to_string(value);
                return true;
            }
            case 0x09: {
                uint32_t value = 0;
                if (!reader.read_compressed_uint32(value)) return false;
                result = std::to_string(value) + "U";
                return true;
            }
            case 0x0A: {
                int64_t value = 0;
                if (!reader.read(value)) return false;
                result = std::to_string(value) + "L";
                return true;
            }
            case 0x0B: {
                uint64_t value = 0;
                if (!reader.read(value)) return false;
                result = std::to_string(value) + "UL";
                return true;
            }
            case 0x0C: {
                float value = 0;
                if (!reader.read(value)) return false;
                result = floating_point_value(value, "float", "f");
                return true;
            }
            case 0x0D: {
                double value = 0;
                if (!reader.read(value)) return false;
                result = floating_point_value(value, "double", "");
                return true;
            }
            case 0x0E: {
                int32_t length = 0;
                if (!reader.read_compressed_int32(length)) return false;
                if (length == -1) {
                    result = "null";
                    return true;
                }
                if (length < 0) return false;
                const uint8_t *value = nullptr;
                if (!reader.read_bytes(static_cast<size_t>(length), value)) return false;
                result = escape_string(value, static_cast<size_t>(length));
                return true;
            }
            default:
                return false;
        }
    }

    bool write_default_value(std::ostream &output,
                             const std::unordered_map<int32_t, DefaultValueDefinition> &values,
                             int32_t owner_index, bool field) {
        const auto found = values.find(owner_index);
        if (found == values.end()) {
            return true;
        }
        if (field) {
            ++written_field_defaults_;
        } else {
            ++written_parameter_defaults_;
        }
        std::string value;
        if (!format_default_value(found->second, value)) {
            output << " /* default metadata offset 0x" << std::hex << std::uppercase
                   << static_cast<uint32_t>(found->second.data_index)
                   << std::dec << std::nouppercase << " */";
            return !failed_;
        }
        output << " = " << value;
        return !failed_;
    }

    static bool is_obfuscated_name(std::string_view name) {
        if (name.size() < 15 ||
            !std::all_of(name.begin(), name.begin() + 15,
                         [](char value) { return value >= 'A' && value <= 'H'; })) {
            return false;
        }
        if (name.size() == 15) {
            return true;
        }
        return name[15] == '`' && name.size() > 16 &&
               std::all_of(name.begin() + 16, name.end(),
                           [](char value) { return value >= '0' && value <= '9'; });
    }

    static bool obfuscated_backing_field(std::string_view name, std::string_view &subject) {
        constexpr std::string_view kSuffix = ">k__BackingField";
        if (name.size() != 1 + 15 + kSuffix.size() || name.front() != '<' ||
            name.substr(16) != kSuffix) {
            return false;
        }
        subject = name.substr(1, 15);
        return is_obfuscated_name(subject);
    }

    static std::string accessor_alias_prefix(std::string_view name) {
        if (is_obfuscated_name(name)) {
            return "Method";
        }
        for (const auto &[prefix, alias] : {
                std::pair<std::string_view, std::string_view>{"get_", "Getter"},
                {"set_", "Setter"}, {"add_", "EventAdd"}, {"remove_", "EventRemove"},
                {"raise_", "EventRaise"},
        }) {
            if (name.size() > prefix.size() && name.substr(0, prefix.size()) == prefix &&
                is_obfuscated_name(name.substr(prefix.size()))) {
                return std::string(alias);
            }
        }
        return {};
    }

    static std::string csv_escape(std::string_view value) {
        std::string result;
        result.reserve(value.size() + 2);
        result += '"';
        for (const char character : value) {
            if (character == '"') {
                result += "\"\"";
            } else if (character == '\r' || character == '\n') {
                result += ' ';
            } else {
                result += character;
            }
        }
        result += '"';
        return result;
    }

    static std::string alias_index(uint32_t index) {
        std::ostringstream output;
        output << std::hex << std::uppercase << std::setw(6) << std::setfill('0') << index;
        return output.str();
    }

    static std::string alias_component(std::string_view value, std::string_view fallback) {
        const size_t generic = value.find('<');
        if (generic != std::string_view::npos) {
            value = value.substr(0, generic);
        }
        const size_t separator = value.find_last_of(".+/");
        if (separator != std::string_view::npos) {
            value.remove_prefix(separator + 1);
        }
        if (is_obfuscated_name(value) || value == "object" || value.empty()) {
            return std::string(fallback);
        }
        std::string result;
        for (const char character : value) {
            if ((character >= 'A' && character <= 'Z') ||
                (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9')) {
                result += character;
            } else if (!result.empty() && result.back() != '_') {
                result += '_';
            }
            if (result.size() == 32) {
                break;
            }
        }
        return result.empty() ? std::string(fallback) : result;
    }

    static std::string alias_key(std::string_view value) {
        const size_t generic = value.find('<');
        if (generic != std::string_view::npos) {
            value = value.substr(0, generic);
        }
        const size_t separator = value.find_last_of(".+/");
        if (separator != std::string_view::npos) {
            value.remove_prefix(separator + 1);
        }
        if (value.size() >= 15 && is_obfuscated_name(value.substr(0, 15))) {
            value = value.substr(0, 15);
        }
        return std::string(value);
    }

    static std::string hex_value(uint64_t value, bool available = true) {
        if (!available) {
            return "-1";
        }
        std::ostringstream output;
        output << "0x" << std::hex << std::uppercase << value;
        return output.str();
    }

    static const char *confidence_name(AliasConfidence confidence) {
        switch (confidence) {
            case AliasConfidence::Exact: return "exact";
            case AliasConfidence::Inherited: return "inherited";
            case AliasConfidence::Semantic: return "semantic";
            case AliasConfidence::Structural: return "structural";
            case AliasConfidence::Guess: return "guess";
            default: return "none";
        }
    }

    static const char *source_name(AliasSource source) {
        switch (source) {
            case AliasSource::MetadataIndex: return "metadata_index";
            case AliasSource::ParameterPosition: return "parameter_position";
            case AliasSource::GenericPosition: return "generic_position";
            case AliasSource::MetadataAccessor: return "metadata_accessor";
            case AliasSource::InterfaceVtable: return "interface_vtable";
            case AliasSource::StateMachineAttribute: return "state_machine_attribute";
            case AliasSource::CompilerGenerated: return "compiler_generated";
            case AliasSource::SerializationAttribute: return "serialization_attribute";
            case AliasSource::Arm64CallGraph: return "arm64_call_graph";
            case AliasSource::Arm64StringXref: return "arm64_string_xref";
            case AliasSource::Arm64FieldAccess: return "arm64_field_access";
            case AliasSource::Interprocedural: return "interprocedural";
            case AliasSource::EventDiGraph: return "event_di_graph";
            case AliasSource::AiOverride: return "ai_override";
            case AliasSource::PreviousVersion: return "previous_version";
            default: return "none";
        }
    }

    static uint32_t confidence_score(AliasConfidence confidence, AliasSource source) {
        uint32_t score = 0;
        switch (confidence) {
            case AliasConfidence::Exact: score = 100; break;
            case AliasConfidence::Inherited: score = 94; break;
            case AliasConfidence::Semantic: score = 74; break;
            case AliasConfidence::Structural: score = 52; break;
            case AliasConfidence::Guess: score = 28; break;
            default: break;
        }
        uint32_t source_score = 0;
        switch (source) {
            case AliasSource::ParameterPosition:
            case AliasSource::GenericPosition: source_score = 100; break;
            case AliasSource::SerializationAttribute: source_score = 98; break;
            case AliasSource::StateMachineAttribute: source_score = 96; break;
            case AliasSource::InterfaceVtable: source_score = 94; break;
            case AliasSource::AiOverride: source_score = 99; break;
            case AliasSource::EventDiGraph: source_score = 90; break;
            case AliasSource::Arm64StringXref: source_score = 84; break;
            case AliasSource::Arm64CallGraph: source_score = 80; break;
            case AliasSource::Arm64FieldAccess: source_score = 76; break;
            case AliasSource::PreviousVersion: source_score = 72; break;
            case AliasSource::CompilerGenerated: source_score = 70; break;
            case AliasSource::Interprocedural: source_score = 68; break;
            case AliasSource::MetadataIndex: source_score = 52; break;
            case AliasSource::MetadataAccessor: source_score = 32; break;
            default: break;
        }
        return std::max(score, source_score);
    }

    AliasAssessment assess_alias(std::string_view kind, uint32_t index,
                                 AliasConfidence confidence, AliasSource source) const {
        AliasAssessment assessment{confidence_score(confidence, source), 0, {}};
        const auto add = [&assessment](std::string_view evidence, uint32_t bonus = 0) {
            if (evidence.empty()) return;
            if (!assessment.evidence.empty()) assessment.evidence += ';';
            assessment.evidence += evidence;
            ++assessment.evidence_count;
            if (assessment.score < 100) {
                assessment.score = std::min<uint32_t>(99, assessment.score + bonus);
            }
        };
        add(source_name(source));
        if (kind == "method" && index < method_analysis_.size()) {
            const MethodAnalysis &analysis = method_analysis_[index];
            if (!analysis.calls.empty()) add("direct_call_graph", 2);
            if (!analysis.indirect_calls.empty()) add("resolved_blr", 5);
            if (!analysis.virtual_calls.empty()) add("virtual_dispatch", 6);
            if (!analysis.callback_targets.empty()) add("callback_reference", 4);
            if (!analysis.string_literals.empty() || !analysis.native_strings.empty()) {
                add("string_xref", 5);
            }
            if (!analysis.fields_read.empty() || !analysis.fields_written.empty()) {
                add("field_data_flow", 4);
            }
            if (analysis.interprocedural_depth != 0) add("interprocedural_summary", 3);
            if (index < method_graph_edge_counts_.size() && method_graph_edge_counts_[index]) {
                add("event_di_edge", 7);
            }
            if (index < compiler_generated_methods_.size() &&
                compiler_generated_methods_[index]) {
                add("compiler_generated", 3);
            }
            if (index < method_caller_counts_.size() && method_caller_counts_[index]) {
                add("caller_neighborhood", 2);
            }
        } else if (kind == "type" && index < profile_.counts.type_definitions) {
            if (state_machine_links_[index].kind != StateMachineKind::None) {
                add("state_machine_link", 5);
            }
            if (closure_source_methods_[index] >= 0) add("closure_link", 4);
            if (compiler_generated_types_[index]) add("compiler_generated", 3);
            if (!type_serialization_hints_[index].name.empty()) {
                add("serialization_name", 5);
            }
            add("type_shape", 1);
        } else if (kind == "field" && index < profile_.counts.fields) {
            if (!field_serialization_hints_[index].name.empty()) {
                add("serialization_name", 5);
            }
            if (index < field_read_reference_counts_.size() &&
                field_read_reference_counts_[index]) {
                add("field_read_xref", 3);
            }
            if (index < field_write_reference_counts_.size() &&
                field_write_reference_counts_[index]) {
                add("field_write_xref", 3);
            }
        } else if (kind == "property" && index < profile_.counts.properties &&
                   !property_serialization_hints_[index].name.empty()) {
            add("serialization_name", 5);
        } else if (kind == "event" && index < profile_.counts.events &&
                   !event_serialization_hints_[index].name.empty()) {
            add("serialization_name", 5);
        }
        return assessment;
    }

    void store_alias_assessment(std::string_view kind, uint32_t index,
                                const AliasAssessment &assessment) {
        if (kind == "method" && index < method_assessments_.size()) {
            method_assessments_[index] = assessment;
        } else if (kind == "field" && index < field_assessments_.size()) {
            field_assessments_[index] = assessment;
        } else if (kind == "type" && index < type_assessments_.size()) {
            type_assessments_[index] = assessment;
        } else if (kind == "property" && index < property_assessments_.size()) {
            property_assessments_[index] = assessment;
        } else if (kind == "event" && index < event_assessments_.size()) {
            event_assessments_[index] = assessment;
        }
    }

    void store_alias_fingerprint(std::string_view kind, uint32_t index,
                                 const std::string &structural,
                                 const std::string &matching,
                                 const std::string &neighborhood) {
        auto store = [index, &structural, &matching, &neighborhood](
                std::vector<std::string> &structural_values,
                std::vector<std::string> &matching_values,
                std::vector<std::string> &neighborhood_values) {
            if (index >= structural_values.size()) return;
            structural_values[index] = structural;
            matching_values[index] = matching;
            neighborhood_values[index] = neighborhood;
        };
        if (kind == "type") {
            store(type_fingerprints_, type_matching_fingerprints_,
                  type_neighborhood_fingerprints_);
        } else if (kind == "field") {
            store(field_fingerprints_, field_matching_fingerprints_,
                  field_neighborhood_fingerprints_);
        } else if (kind == "property") {
            store(property_fingerprints_, property_matching_fingerprints_,
                  property_neighborhood_fingerprints_);
        } else if (kind == "event") {
            store(event_fingerprints_, event_matching_fingerprints_,
                  event_neighborhood_fingerprints_);
        } else if (kind == "method") {
            store(method_fingerprints_, method_matching_fingerprints_,
                  method_neighborhood_fingerprints_);
        }
    }

    static std::string structural_fingerprint(std::string_view descriptor) {
        const std::string digest = sha256(
                reinterpret_cast<const uint8_t *>(descriptor.data()), descriptor.size());
        return "so2:" + digest.substr(0, 24);
    }

    static bool identifier_character(char value) {
        return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z') ||
               (value >= '0' && value <= '9') || value == '_';
    }

    static std::string normalized_structure_name(std::string_view value) {
        std::string result;
        for (size_t index = 0; index < value.size();) {
            const bool boundary_before = index == 0 || !identifier_character(value[index - 1]);
            if (boundary_before && index + 15 <= value.size() &&
                std::all_of(value.begin() + static_cast<std::ptrdiff_t>(index),
                            value.begin() + static_cast<std::ptrdiff_t>(index + 15),
                            [](char character) { return character >= 'A' && character <= 'H'; }) &&
                (index + 15 == value.size() || !identifier_character(value[index + 15]))) {
                result += "ObfuscatedIdentifier";
                index += 15;
                if (index < value.size() && value[index] == '`') {
                    result += "`N";
                    ++index;
                    while (index < value.size() && value[index] >= '0' && value[index] <= '9') {
                        ++index;
                    }
                }
                continue;
            }
            result += value[index++];
        }
        return result;
    }

    static std::string sanitize_identifier(std::string_view value, std::string_view fallback) {
        std::string result;
        for (const char character : value) {
            if (identifier_character(character)) {
                result += character;
            } else if (!result.empty() && result.back() != '_') {
                result += '_';
            }
        }
        while (!result.empty() && result.back() == '_') {
            result.pop_back();
        }
        if (result.empty()) {
            result = fallback;
        }
        if (result.empty()) {
            return result;
        }
        if (result[0] >= '0' && result[0] <= '9') {
            result.insert(result.begin(), '_');
        }
        return result;
    }

    static std::string pascal_identifier(std::string_view value,
                                         std::string_view fallback = "Value") {
        const std::string sanitized = sanitize_identifier(value, fallback);
        std::string result;
        result.reserve(sanitized.size());
        bool uppercase = true;
        for (const char character : sanitized) {
            if (character == '_') {
                uppercase = true;
                continue;
            }
            if (uppercase && character >= 'a' && character <= 'z') {
                result += static_cast<char>(character - 'a' + 'A');
            } else {
                result += character;
            }
            uppercase = false;
        }
        return result.empty() ? std::string(fallback) : result;
    }

    static bool safe_identifier(std::string_view value) {
        if (value.empty() || (value.front() >= '0' && value.front() <= '9') ||
            value.size() > 160) {
            return false;
        }
        return std::all_of(value.begin(), value.end(), identifier_character);
    }

    static bool csharp_keyword(std::string_view value) {
        constexpr std::string_view keywords[] = {
                "abstract", "as", "base", "bool", "break", "byte", "case",
                "catch", "char", "checked", "class", "const", "continue",
                "decimal", "default", "delegate", "do", "double", "else",
                "enum", "event", "explicit", "extern", "false", "finally",
                "fixed", "float", "for", "foreach", "goto", "if", "implicit",
                "in", "int", "interface", "internal", "is", "lock", "long",
                "namespace", "new", "null", "object", "operator", "out",
                "override", "params", "private", "protected", "public",
                "readonly", "ref", "return", "sbyte", "sealed", "short",
                "sizeof", "stackalloc", "static", "string", "struct", "switch",
                "this", "throw", "true", "try", "typeof", "uint", "ulong",
                "unchecked", "unsafe", "ushort", "using", "virtual", "void",
                "volatile", "while",
        };
        return std::find(std::begin(keywords), std::end(keywords), value) !=
               std::end(keywords);
    }

    static bool parse_uint32_text(std::string_view value, uint32_t &result) {
        if (value.empty()) {
            return false;
        }
        uint64_t parsed = 0;
        for (const char character : value) {
            if (character < '0' || character > '9') {
                return false;
            }
            parsed = parsed * 10 + static_cast<uint32_t>(character - '0');
            if (parsed > std::numeric_limits<uint32_t>::max()) {
                return false;
            }
        }
        result = static_cast<uint32_t>(parsed);
        return true;
    }

    static bool parse_csv_line(std::string_view line, std::vector<std::string> &columns) {
        columns.clear();
        size_t position = 0;
        while (position <= line.size()) {
            std::string value;
            if (position < line.size() && line[position] == '"') {
                ++position;
                bool closed = false;
                while (position < line.size()) {
                    const char character = line[position++];
                    if (character != '"') {
                        value += character;
                        continue;
                    }
                    if (position < line.size() && line[position] == '"') {
                        value += '"';
                        ++position;
                    } else {
                        closed = true;
                        break;
                    }
                }
                if (!closed || (position < line.size() && line[position] != ',')) {
                    return false;
                }
            } else {
                const size_t comma = line.find(',', position);
                const size_t end = comma == std::string_view::npos ? line.size() : comma;
                value.assign(line.substr(position, end - position));
                position = end;
            }
            columns.push_back(std::move(value));
            if (position >= line.size()) {
                break;
            }
            ++position;
        }
        return true;
    }

    void load_previous_aliases() {
        previous_alias_rows_.clear();
        previous_by_structural_.clear();
        previous_by_matching_.clear();
        if (previous_alias_map_.empty() || previous_alias_map_.size() > 64U * 1024U * 1024U) {
            return;
        }
        size_t line_start = 0;
        size_t line_number = 0;
        bool extended = false;
        std::vector<std::string> columns;
        while (line_start <= previous_alias_map_.size()) {
            const size_t newline = previous_alias_map_.find('\n', line_start);
            size_t line_end = newline == std::string_view::npos
                              ? previous_alias_map_.size() : newline;
            if (line_end > line_start && previous_alias_map_[line_end - 1] == '\r') {
                --line_end;
            }
            const std::string_view line = previous_alias_map_.substr(
                    line_start, line_end - line_start);
            if (line_number == 0) {
                constexpr std::string_view legacy_header =
                        "kind,index,image,owner,owner_alias,token,rva,original,alias,confidence,"
                        "source,structural_fingerprint,details";
                constexpr std::string_view extended_header =
                        "kind,index,image,owner,owner_alias,token,rva,original,alias,confidence,"
                        "source,structural_fingerprint,details,confidence_score,evidence_count,"
                        "evidence,matching_fingerprint,neighborhood_fingerprint";
                if (line == extended_header) {
                    extended = true;
                } else if (line != legacy_header) {
                    previous_alias_rows_.clear();
                    return;
                }
            } else if (!line.empty()) {
                if (!parse_csv_line(line, columns) ||
                    columns.size() != (extended ? 18U : 13U) ||
                    !safe_identifier(columns[8]) || columns[11].size() != 28 ||
                    columns[11].substr(0, 4) != "so2:") {
                    previous_alias_rows_.clear();
                    previous_by_structural_.clear();
                    previous_by_matching_.clear();
                    return;
                }
                uint32_t index = 0;
                if (!parse_uint32_text(columns[1], index)) {
                    previous_alias_rows_.clear();
                    previous_by_structural_.clear();
                    previous_by_matching_.clear();
                    return;
                }
                uint32_t score = 0;
                if (extended && (!parse_uint32_text(columns[13], score) || score > 100 ||
                                 (!columns[16].empty() &&
                                  (columns[16].size() != 28 ||
                                   columns[16].substr(0, 4) != "so2:")) ||
                                 (!columns[17].empty() &&
                                  (columns[17].size() != 28 ||
                                   columns[17].substr(0, 4) != "so2:")))) {
                    previous_alias_rows_.clear();
                    previous_by_structural_.clear();
                    previous_by_matching_.clear();
                    return;
                }
                PreviousAlias previous{
                        columns[0], index, columns[7], columns[8], columns[9], columns[10],
                        columns[11], extended ? columns[16] : std::string(),
                        extended ? columns[17] : std::string(), score,
                        extended ? columns[15] : std::string(), false};
                const size_t row = previous_alias_rows_.size();
                previous_alias_rows_.push_back(std::move(previous));
                if (!previous_by_structural_.emplace(columns[11], row).second ||
                    previous_alias_rows_.size() > 250000) {
                    previous_alias_rows_.clear();
                    previous_by_structural_.clear();
                    previous_by_matching_.clear();
                    return;
                }
                if (extended && !columns[16].empty()) {
                    previous_by_matching_[columns[0] + '|' + columns[16]].push_back(row);
                }
            }
            ++line_number;
            if (newline == std::string_view::npos) {
                break;
            }
            line_start = newline + 1;
        }
    }

    static bool supported_ai_override_kind(std::string_view kind) {
        return kind == "type" || kind == "field" || kind == "property" ||
               kind == "event" || kind == "method";
    }

    static bool valid_structural_fingerprint(std::string_view fingerprint) {
        if (fingerprint.size() != 28 || !fingerprint.starts_with("so2:")) return false;
        for (const char character : fingerprint.substr(4)) {
            if (!((character >= '0' && character <= '9') ||
                  (character >= 'a' && character <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    void load_ai_overrides() {
        ai_override_rows_.clear();
        ai_override_by_key_.clear();
        if (ai_overrides_input_.empty()) return;
        if (ai_overrides_input_.size() > 4U * 1024U * 1024U) {
            ai_override_rows_.push_back({0, "", "", "", "", "rejected",
                                         "input_too_large", false});
            return;
        }
        size_t line_start = 0;
        uint32_t line_number = 0;
        std::vector<std::string> columns;
        while (line_start <= ai_overrides_input_.size()) {
            const size_t newline = ai_overrides_input_.find('\n', line_start);
            size_t line_end = newline == std::string_view::npos
                              ? ai_overrides_input_.size() : newline;
            if (line_end > line_start && ai_overrides_input_[line_end - 1] == '\r') --line_end;
            const std::string_view line = ai_overrides_input_.substr(
                    line_start, line_end - line_start);
            if (line_number == 0) {
                if (!parse_csv_line(line, columns) || columns.size() != 4 ||
                    columns[0] != "kind" || columns[1] != "structural_fingerprint" ||
                    columns[2] != "alias" || columns[3] != "reason") {
                    ai_override_rows_.push_back({1, "", "", "", "", "rejected",
                                                 "invalid_header", false});
                    return;
                }
            } else if (!line.empty()) {
                AiOverrideRow row{};
                row.line = line_number + 1;
                if (!parse_csv_line(line, columns) || columns.size() != 4) {
                    row.status = "rejected";
                    row.details = "invalid_csv";
                } else {
                    row.kind = columns[0];
                    row.fingerprint = columns[1];
                    row.alias = columns[2];
                    row.reason = columns[3];
                    const std::string key = row.kind + '|' + row.fingerprint;
                    if (!supported_ai_override_kind(row.kind)) {
                        row.status = "rejected";
                        row.details = "unsupported_kind";
                    } else if (!valid_structural_fingerprint(row.fingerprint)) {
                        row.status = "rejected";
                        row.details = "invalid_fingerprint";
                    } else if (!safe_identifier(row.alias)) {
                        row.status = "rejected";
                        row.details = "invalid_alias";
                    } else if (csharp_keyword(row.alias)) {
                        row.status = "rejected";
                        row.details = "reserved_keyword";
                    } else if (row.reason.size() > 512) {
                        row.status = "rejected";
                        row.details = "reason_too_long";
                    } else if (ai_override_by_key_.contains(key)) {
                        row.status = "rejected";
                        row.details = "duplicate_fingerprint";
                    } else {
                        row.status = "pending";
                    }
                }
                const size_t row_index = ai_override_rows_.size();
                ai_override_rows_.push_back(std::move(row));
                if (ai_override_rows_.back().status == "pending") {
                    ai_override_by_key_.emplace(
                            ai_override_rows_.back().kind + '|' +
                            ai_override_rows_.back().fingerprint,
                            row_index);
                }
                if (ai_override_rows_.size() > 50000) {
                    ai_override_rows_.push_back({line_number + 2, "", "", "", "",
                                                 "rejected", "too_many_rows", false});
                    break;
                }
            }
            ++line_number;
            if (newline == std::string_view::npos) break;
            line_start = newline + 1;
        }
        LOGI("Loaded AI override input: %zu candidate rows", ai_override_rows_.size());
    }

    std::string apply_ai_override(std::string_view kind, uint32_t index,
                                  const std::string &fingerprint,
                                  std::string candidate,
                                  AliasConfidence &confidence,
                                  AliasSource &source) {
        const auto found = ai_override_by_key_.find(std::string(kind) + '|' + fingerprint);
        if (found == ai_override_by_key_.end() ||
            found->second >= ai_override_rows_.size()) {
            return candidate;
        }
        AiOverrideRow &row = ai_override_rows_[found->second];
        if (row.status != "pending" || row.applied) return candidate;
        row.applied = true;
        row.status = "applied";
        row.details = "matched_index=" + std::to_string(index);
        confidence = AliasConfidence::Semantic;
        source = AliasSource::AiOverride;
        return row.alias;
    }

    static bool semantic_confidence(AliasConfidence confidence) {
        return confidence == AliasConfidence::Exact ||
               confidence == AliasConfidence::Inherited ||
               confidence == AliasConfidence::Semantic;
    }

    AliasMatchResult previous_alias_match(std::string_view kind, std::string_view original,
                                          const std::string &fingerprint,
                                          const std::string &matching_fingerprint,
                                          const std::string &neighborhood_fingerprint) {
        AliasMatchResult result{};
        const auto exact = previous_by_structural_.find(fingerprint);
        if (exact != previous_by_structural_.end() &&
            exact->second < previous_alias_rows_.size() &&
            !previous_alias_rows_[exact->second].seen) {
            result.previous_index = static_cast<int32_t>(exact->second);
            result.mode = "exact";
            result.similarity_score = 100;
            return result;
        }
        const auto candidates = previous_by_matching_.find(
                std::string(kind) + '|' + matching_fingerprint);
        if (matching_fingerprint.empty() || candidates == previous_by_matching_.end()) {
            return result;
        }
        uint32_t best_score = 0;
        uint32_t second_score = 0;
        int32_t best = -1;
        uint32_t available = 0;
        for (const size_t candidate_index : candidates->second) {
            if (candidate_index >= previous_alias_rows_.size()) continue;
            const PreviousAlias &candidate = previous_alias_rows_[candidate_index];
            if (candidate.seen || candidate.kind != kind) continue;
            ++available;
            uint32_t score = 72;
            if (!neighborhood_fingerprint.empty() &&
                candidate.neighborhood_fingerprint == neighborhood_fingerprint) {
                score += 22;
            }
            if (candidate.original == original) score += 5;
            score = std::min<uint32_t>(99, score);
            if (score > best_score) {
                second_score = best_score;
                best_score = score;
                best = static_cast<int32_t>(candidate_index);
            } else if (score > second_score) {
                second_score = score;
            }
        }
        const bool unique = available == 1;
        if (best >= 0 && ((unique && best_score >= 72) ||
                          (best_score >= 85 && best_score >= second_score + 8))) {
            result.previous_index = best;
            result.mode = unique ? "fuzzy_unique" : "fuzzy_graph";
            result.similarity_score = best_score;
        }
        return result;
    }

    std::string apply_previous_alias(std::string_view kind, uint32_t index,
                                     std::string_view original, std::string candidate,
                                     AliasConfidence &confidence, AliasSource &source,
                                     const std::string &fingerprint,
                                     const std::string &matching_fingerprint,
                                     const std::string &neighborhood_fingerprint,
                                     AliasMatchResult &match) {
        match = previous_alias_match(kind, original, fingerprint, matching_fingerprint,
                                     neighborhood_fingerprint);
        match.computed_alias = candidate;
        if (match.previous_index < 0) {
            return candidate;
        }
        PreviousAlias &previous = previous_alias_rows_[
                static_cast<size_t>(match.previous_index)];
        previous.seen = true;
        match.symbol_moved = previous.index != index || previous.original != original ||
                             match.mode != "exact";
        if (match.symbol_moved && previous.kind == kind && previous.alias != candidate &&
            safe_identifier(previous.alias) && !semantic_confidence(confidence)) {
            candidate = previous.alias;
            confidence = AliasConfidence::Semantic;
            source = AliasSource::PreviousVersion;
            match.migrated = true;
            ++migrated_aliases_;
        }
        return candidate;
    }

    void record_version_diff(std::string_view kind, uint32_t index,
                             std::string_view original, std::string_view alias,
                             const std::string &fingerprint,
                             const std::string &matching_fingerprint,
                             const AliasAssessment &assessment,
                             const AliasMatchResult &match) {
        if (match.previous_index < 0) {
            if (!previous_alias_rows_.empty()) {
                version_diff_rows_.push_back({
                        "added", "none", "0", std::string(kind), fingerprint,
                        matching_fingerprint, "-1", std::to_string(index), "",
                        std::string(original), "", std::string(alias), "0",
                        std::to_string(assessment.score), "", assessment.evidence});
            }
            return;
        }
        const PreviousAlias &previous = previous_alias_rows_[
                static_cast<size_t>(match.previous_index)];
        std::string status;
        if (match.symbol_moved) {
            status = match.migrated
                     ? "moved_alias_migrated"
                     : (previous.alias == alias ? "moved" : "moved_alias_changed");
        } else if (previous.alias != alias) {
            status = "alias_changed";
        } else if (match.migrated) {
            status = "alias_migrated";
        } else if (previous.confidence_score != 0 &&
                   (previous.confidence_score != assessment.score ||
                    previous.evidence != assessment.evidence)) {
            status = "evidence_changed";
        }
        if (!status.empty()) {
            version_diff_rows_.push_back({
                    status, match.mode, std::to_string(match.similarity_score),
                    std::string(kind), fingerprint, matching_fingerprint,
                    std::to_string(previous.index), std::to_string(index), previous.original,
                    std::string(original), previous.alias, std::string(alias),
                    std::to_string(previous.confidence_score),
                    std::to_string(assessment.score), previous.evidence,
                    assessment.evidence});
        }
    }

    static std::string inherited_member_alias(std::string_view inherited_name, uint32_t index) {
        return sanitize_identifier(inherited_name, "InheritedMember") + "__" + alias_index(index);
    }

    static std::string accessor_subject(std::string_view inherited_name) {
        for (const std::string_view prefix : {"get_", "set_", "add_", "remove_", "raise_"}) {
            if (inherited_name.size() > prefix.size() &&
                inherited_name.substr(0, prefix.size()) == prefix) {
                return sanitize_identifier(inherited_name.substr(prefix.size()), "Member");
            }
        }
        return {};
    }

    static std::string stable_matching_descriptor(std::string_view descriptor) {
        std::string result;
        size_t start = 0;
        while (start <= descriptor.size()) {
            const size_t separator = descriptor.find('|', start);
            const size_t end = separator == std::string_view::npos
                               ? descriptor.size() : separator;
            const std::string_view component = descriptor.substr(start, end - start);
            const bool volatile_component =
                    component.starts_with("local=") || component.starts_with("ordinal=") ||
                    component.starts_with("shape_ordinal=") ||
                    component.starts_with("global_index=") ||
                    component.starts_with("rva=");
            if (!volatile_component && !component.empty()) {
                if (!result.empty()) result += '|';
                result += normalized_structure_name(component);
            }
            if (separator == std::string_view::npos) break;
            start = separator + 1;
        }
        return result;
    }

    std::string write_alias_row(std::ostream &output, std::string_view kind, uint32_t index,
                                std::string_view image, std::string_view owner,
                                std::string_view owner_alias, uint32_t token,
                                std::string_view rva, std::string_view original,
                                std::string alias, std::string_view details,
                                AliasConfidence confidence = AliasConfidence::Structural,
                                AliasSource source = AliasSource::MetadataIndex,
                                std::string_view descriptor = {},
                                std::string_view matching_descriptor = {},
                                std::string_view neighborhood_descriptor = {}) {
        std::string default_descriptor;
        if (descriptor.empty()) {
            default_descriptor = std::string(kind) + '|' + std::string(image) + '|' +
                                 std::string(owner) + '|' + std::to_string(index);
            descriptor = default_descriptor;
        }
        const std::string fingerprint = structural_fingerprint(descriptor);
        std::string default_matching_descriptor;
        if (matching_descriptor.empty()) {
            default_matching_descriptor = stable_matching_descriptor(descriptor);
            matching_descriptor = default_matching_descriptor;
        }
        const std::string matching_fingerprint = structural_fingerprint(matching_descriptor);
        if (neighborhood_descriptor.empty()) neighborhood_descriptor = matching_descriptor;
        const std::string neighborhood_fingerprint =
                structural_fingerprint(neighborhood_descriptor);
        AliasMatchResult match{};
        alias = apply_previous_alias(kind, index, original, std::move(alias), confidence, source,
                                     fingerprint, matching_fingerprint,
                                     neighborhood_fingerprint, match);
        alias = apply_ai_override(kind, index, fingerprint, std::move(alias), confidence, source);
        store_alias_fingerprint(kind, index, fingerprint, matching_fingerprint,
                                neighborhood_fingerprint);
        const AliasAssessment assessment = assess_alias(kind, index, confidence, source);
        store_alias_assessment(kind, index, assessment);
        record_version_diff(kind, index, original, alias, fingerprint, matching_fingerprint,
                            assessment, match);
        output << csv_escape(kind) << ',' << index << ',' << csv_escape(image) << ','
               << csv_escape(owner) << ',' << csv_escape(owner_alias) << ','
               << csv_escape(hex_value(token)) << ',' << csv_escape(rva) << ','
               << csv_escape(original) << ',' << csv_escape(alias) << ','
               << csv_escape(confidence_name(confidence)) << ','
               << csv_escape(source_name(source)) << ','
               << csv_escape(fingerprint) << ','
               << csv_escape(details) << ',' << assessment.score << ','
               << assessment.evidence_count << ',' << csv_escape(assessment.evidence) << ','
               << csv_escape(matching_fingerprint) << ','
               << csv_escape(neighborhood_fingerprint) << '\n';
        return alias;
    }

    std::string type_alias(const TypeDefinition &definition, uint32_t type_index) {
        std::string category;
        if ((definition.flags & kTypeInterface) != 0) {
            category = "Interface";
        } else if (definition.is_enum()) {
            category = "Enum";
        } else if (definition.is_value_type()) {
            category = "Struct";
        } else if (definition.parent_index >= 0 &&
                   static_cast<uint32_t>(definition.parent_index) < type_count_) {
            category = alias_component(type_name(static_cast<uint32_t>(definition.parent_index)),
                                       "Class");
        } else {
            category = "Class";
        }
        return category + '_' + alias_index(type_index);
    }

    std::string definition_full_name(uint32_t type_index) const {
        TypeDefinition definition{};
        if (type_index >= profile_.counts.type_definitions ||
            !read_type_definition(type_index, definition)) {
            return {};
        }
        const std::string_view name = metadata_.string(definition.name_index);
        const std::string_view name_space = metadata_.string(definition.namespace_index);
        return name_space.empty() ? std::string(name)
                                  : std::string(name_space) + '.' + std::string(name);
    }

    static uint64_t image_token_key(uint32_t image_index, uint32_t token) {
        return (static_cast<uint64_t>(image_index) << 32U) | token;
    }

    bool parse_attribute_primitive(BlobReader &reader, uint8_t kind,
                                   std::vector<std::string> &strings,
                                   std::vector<int32_t> &type_indices) {
        switch (kind) {
            case 0x02:
            case 0x04:
            case 0x05: {
                uint8_t value = 0;
                return reader.read(value);
            }
            case 0x03:
            case 0x06:
            case 0x07: {
                uint16_t value = 0;
                return reader.read(value);
            }
            case 0x08: {
                int32_t value = 0;
                return reader.read_compressed_int32(value);
            }
            case 0x09: {
                uint32_t value = 0;
                return reader.read_compressed_uint32(value);
            }
            case 0x0A:
            case 0x0B:
            case 0x0D: {
                uint64_t value = 0;
                return reader.read(value);
            }
            case 0x0C: {
                uint32_t value = 0;
                return reader.read(value);
            }
            case 0x0E: {
                int32_t length = 0;
                if (!reader.read_compressed_int32(length)) {
                    return false;
                }
                if (length <= 0) {
                    return length == -1 || length == 0;
                }
                if (length > 1024 * 1024) {
                    return false;
                }
                const uint8_t *value = nullptr;
                if (!reader.read_bytes(static_cast<size_t>(length), value)) {
                    return false;
                }
                strings.emplace_back(reinterpret_cast<const char *>(value),
                                     static_cast<size_t>(length));
                return true;
            }
            case 0xFF: {
                int32_t type_index = 0;
                if (!reader.read_compressed_int32(type_index)) {
                    return false;
                }
                type_indices.push_back(type_index);
                return true;
            }
            default:
                return false;
        }
    }

    bool parse_attribute_value(BlobReader &reader, std::vector<std::string> &strings,
                               std::vector<int32_t> &type_indices, uint32_t depth = 0) {
        if (depth > 4) {
            return false;
        }
        uint8_t kind = 0;
        if (!reader.read(kind)) {
            return false;
        }
        if (kind == 0x55) {
            int32_t enum_type = 0;
            int32_t enum_value = 0;
            return reader.read_compressed_int32(enum_type) &&
                   reader.read_compressed_int32(enum_value);
        }
        if (kind != 0x1D) {
            return parse_attribute_primitive(reader, kind, strings, type_indices);
        }
        int32_t count = 0;
        if (!reader.read_compressed_int32(count)) {
            return false;
        }
        if (count == -1) {
            return true;
        }
        if (count < 0 || count > 4096) {
            return false;
        }
        uint8_t element_kind = 0;
        if (!reader.read(element_kind)) {
            return false;
        }
        if (element_kind == 0x55) {
            int32_t enum_type = 0;
            if (!reader.read_compressed_int32(enum_type)) {
                return false;
            }
            element_kind = 0x08;
        }
        uint8_t prefixed = 0;
        if (!reader.read(prefixed)) {
            return false;
        }
        for (int32_t index = 0; index < count; ++index) {
            if (prefixed) {
                if (!parse_attribute_value(reader, strings, type_indices, depth + 1)) {
                    return false;
                }
            } else if (!parse_attribute_primitive(reader, element_kind, strings,
                                                   type_indices)) {
                return false;
            }
        }
        return true;
    }

    static uint32_t serialization_priority(std::string_view attribute) {
        if (attribute == "Newtonsoft.Json.JsonPropertyAttribute" ||
            attribute == "System.Text.Json.Serialization.JsonPropertyNameAttribute") {
            return 100;
        }
        if (attribute == "Google.Protobuf.Reflection.OriginalNameAttribute") {
            return 95;
        }
        if (attribute == "UnityEngine.Serialization.FormerlySerializedAsAttribute") {
            return 90;
        }
        if (attribute == "ProtoBuf.ProtoMemberAttribute" ||
            attribute == "MessagePack.KeyAttribute") {
            return 85;
        }
        if (attribute == "System.Xml.Serialization.XmlElementAttribute" ||
            attribute == "System.Xml.Serialization.XmlAttributeAttribute" ||
            attribute == "System.Xml.Serialization.XmlEnumAttribute") {
            return 80;
        }
        if (attribute == "System.Runtime.Serialization.DataMemberAttribute") {
            return 70;
        }
        return 0;
    }

    static void update_serialization_hint(SerializationHint &hint,
                                          const std::vector<std::string> &strings,
                                          std::string_view attribute, uint32_t priority) {
        if (priority < hint.priority) {
            return;
        }
        for (const std::string &value : strings) {
            const std::string sanitized = pascal_identifier(value, "");
            if (sanitized.empty() || sanitized.size() > 96) {
                continue;
            }
            hint = {sanitized, std::string(attribute), priority};
            return;
        }
    }

    bool prepare_custom_attributes() {
        std::unordered_map<uint64_t, uint32_t> types_by_token;
        std::unordered_map<uint64_t, uint32_t> methods_by_token;
        std::unordered_map<uint64_t, uint32_t> fields_by_token;
        std::unordered_map<uint64_t, uint32_t> properties_by_token;
        std::unordered_map<uint64_t, uint32_t> events_by_token;
        types_by_token.reserve(profile_.counts.type_definitions * 2);
        methods_by_token.reserve(profile_.counts.methods * 2);
        fields_by_token.reserve(profile_.counts.fields * 2);
        properties_by_token.reserve(profile_.counts.properties * 2);
        events_by_token.reserve(profile_.counts.events * 2);

        for (uint32_t image_index = 0; image_index < metadata_.count(kImages); ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) {
                return false;
            }
            for (uint32_t local_type = 0; local_type < image.type_count; ++local_type) {
                const uint32_t type_index = static_cast<uint32_t>(image.type_start) + local_type;
                TypeDefinition definition{};
                if (!read_type_definition(type_index, definition)) {
                    return false;
                }
                types_by_token.emplace(image_token_key(image_index, definition.token), type_index);
                for (uint32_t local = 0; local < definition.method_count; ++local) {
                    const uint32_t method_index =
                            static_cast<uint32_t>(definition.method_start) + local;
                    MethodDefinition method{};
                    if (!read_method(method_index, method)) return false;
                    methods_by_token.emplace(image_token_key(image_index, method.token),
                                             method_index);
                }
                for (uint32_t local = 0; local < definition.field_count; ++local) {
                    const uint32_t field_index =
                            static_cast<uint32_t>(definition.field_start) + local;
                    FieldDefinition field{};
                    if (!read_field(field_index, field)) return false;
                    fields_by_token.emplace(image_token_key(image_index, field.token), field_index);
                }
                for (uint32_t local = 0; local < definition.property_count; ++local) {
                    const uint32_t property_index =
                            static_cast<uint32_t>(definition.property_start) + local;
                    PropertyDefinition property{};
                    if (!read_property(property_index, property)) return false;
                    properties_by_token.emplace(image_token_key(image_index, property.token),
                                                property_index);
                }
                for (uint32_t local = 0; local < definition.event_count; ++local) {
                    const uint32_t event_index =
                            static_cast<uint32_t>(definition.event_start) + local;
                    EventDefinition event{};
                    if (!read_event(event_index, event)) return false;
                    events_by_token.emplace(image_token_key(image_index, event.token), event_index);
                }
            }
        }

        for (uint32_t image_index = 0; image_index < metadata_.count(kImages); ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image) || image.custom_attribute_start < 0 ||
                static_cast<uint64_t>(image.custom_attribute_start) +
                        image.custom_attribute_count >= metadata_.count(kAttributeDataRanges)) {
                return false;
            }
            for (uint32_t local = 0; local < image.custom_attribute_count; ++local) {
                const uint32_t range_index =
                        static_cast<uint32_t>(image.custom_attribute_start) + local;
                AttributeRange range{};
                AttributeRange next{};
                if (!read_attribute_range(range_index, range) ||
                    !read_attribute_range(range_index + 1, next) ||
                    next.start_offset < range.start_offset ||
                    next.start_offset > metadata_.size(kAttributeData)) {
                    return false;
                }
                const uint8_t *blob = metadata_.data(
                        kAttributeData, range.start_offset,
                        static_cast<size_t>(next.start_offset - range.start_offset));
                if (!blob) {
                    return false;
                }
                BlobReader reader(blob, next.start_offset - range.start_offset);
                uint32_t attribute_count = 0;
                if (!reader.read_compressed_uint32(attribute_count) || attribute_count > 128) {
                    continue;
                }
                std::vector<uint32_t> constructors(attribute_count);
                bool constructors_valid = true;
                for (uint32_t index = 0; index < attribute_count; ++index) {
                    constructors_valid &= reader.read(constructors[index]);
                }
                if (!constructors_valid) {
                    continue;
                }
                for (const uint32_t constructor_index : constructors) {
                    MethodDefinition constructor{};
                    if (constructor_index >= profile_.counts.methods ||
                        !read_method(constructor_index, constructor) ||
                        constructor.declaring_type >= profile_.counts.type_definitions) {
                        break;
                    }
                    const std::string attribute = definition_full_name(constructor.declaring_type);
                    uint32_t ctor_values = 0;
                    uint32_t field_values = 0;
                    uint32_t property_values = 0;
                    if (!reader.read_compressed_uint32(ctor_values) ||
                        !reader.read_compressed_uint32(field_values) ||
                        !reader.read_compressed_uint32(property_values) ||
                        ctor_values > 1024 || field_values > 1024 || property_values > 1024) {
                        break;
                    }
                    std::vector<std::string> strings;
                    std::vector<int32_t> type_indices;
                    bool parsed = true;
                    for (uint32_t index = 0; parsed && index < ctor_values; ++index) {
                        parsed = parse_attribute_value(reader, strings, type_indices);
                    }
                    for (uint32_t index = 0;
                         parsed && index < field_values + property_values;
                         ++index) {
                        parsed = parse_attribute_value(reader, strings, type_indices);
                        int32_t member_index = 0;
                        if (parsed) parsed = reader.read_compressed_int32(member_index);
                        if (parsed && member_index < 0) {
                            uint32_t declaring_type = 0;
                            parsed = reader.read_compressed_uint32(declaring_type);
                        }
                    }
                    if (!parsed) {
                        break;
                    }

                    const uint64_t key = image_token_key(image_index, range.token);
                    if (attribute ==
                        "System.Runtime.CompilerServices.CompilerGeneratedAttribute") {
                        const auto type = types_by_token.find(key);
                        if (type != types_by_token.end()) compiler_generated_types_[type->second] = 1;
                        const auto method = methods_by_token.find(key);
                        if (method != methods_by_token.end()) compiler_generated_methods_[method->second] = 1;
                    }
                    StateMachineKind state_kind = StateMachineKind::None;
                    if (attribute ==
                        "System.Runtime.CompilerServices.AsyncStateMachineAttribute") {
                        state_kind = StateMachineKind::Async;
                    } else if (attribute ==
                               "System.Runtime.CompilerServices.IteratorStateMachineAttribute") {
                        state_kind = StateMachineKind::Iterator;
                    }
                    if (state_kind != StateMachineKind::None && !type_indices.empty()) {
                        const auto method = methods_by_token.find(key);
                        const int32_t runtime_type = type_indices.front();
                        if (method != methods_by_token.end() && runtime_type >= 0 &&
                            static_cast<uint32_t>(runtime_type) < definition_by_runtime_type_.size()) {
                            const int32_t state_type =
                                    definition_by_runtime_type_[static_cast<uint32_t>(runtime_type)];
                            if (state_type >= 0) {
                                state_machine_links_[static_cast<uint32_t>(state_type)] =
                                        {state_kind, method->second};
                            }
                        }
                    }

                    const uint32_t priority = serialization_priority(attribute);
                    if (!priority || strings.empty()) {
                        continue;
                    }
                    const auto type = types_by_token.find(key);
                    if (type != types_by_token.end()) {
                        update_serialization_hint(type_serialization_hints_[type->second], strings,
                                                  attribute, priority);
                    }
                    const auto field = fields_by_token.find(key);
                    if (field != fields_by_token.end()) {
                        update_serialization_hint(field_serialization_hints_[field->second], strings,
                                                  attribute, priority);
                    }
                    const auto property = properties_by_token.find(key);
                    if (property != properties_by_token.end()) {
                        update_serialization_hint(property_serialization_hints_[property->second],
                                                  strings, attribute, priority);
                    }
                    const auto event = events_by_token.find(key);
                    if (event != events_by_token.end()) {
                        update_serialization_hint(event_serialization_hints_[event->second], strings,
                                                  attribute, priority);
                    }
                }
            }
        }

        for (uint32_t type_index = 0; type_index < profile_.counts.type_definitions; ++type_index) {
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition)) return false;
            for (uint32_t local = 0; local < definition.property_count; ++local) {
                const uint32_t property_index =
                        static_cast<uint32_t>(definition.property_start) + local;
                const SerializationHint &hint = property_serialization_hints_[property_index];
                if (hint.name.empty()) continue;
                PropertyDefinition property{};
                if (!read_property(property_index, property)) return false;
                for (const int32_t relative : {property.get, property.set}) {
                    if (relative >= 0 && static_cast<uint32_t>(relative) < definition.method_count) {
                        method_member_subjects_[static_cast<uint32_t>(definition.method_start +
                                                                      relative)] = hint.name;
                    }
                }
            }
        }
        return true;
    }

    static int64_t sign_extend(uint64_t value, uint32_t bits) {
        const uint64_t marker = uint64_t{1} << (bits - 1U);
        return static_cast<int64_t>((value ^ marker) - marker);
    }

    bool managed_string_literal_at_rva(uintptr_t rva, uint32_t &literal_index) const {
        const uint8_t *initial = mapped_file_.data_at_rva(rva, sizeof(uint64_t));
        if (!initial) {
            return false;
        }
        const uint64_t encoded = read_value<uint64_t>(initial);
        constexpr uint32_t kStringLiteralUsage = 5;
        if ((encoded >> 29U) != kStringLiteralUsage || (encoded & 1U) == 0) {
            return false;
        }
        const uint32_t index = static_cast<uint32_t>(encoded & 0x1FFFFFFFU) >> 1U;
        if (index >= metadata_.count(kStringLiterals) || metadata_.string_literal(index).empty()) {
            return false;
        }
        literal_index = index;
        return true;
    }

    std::string native_string_at_rva(uintptr_t rva) const {
        if (rva < profile_.rodata_start_rva || rva >= profile_.rodata_end_rva ||
            !address_valid(base_ + rva, 1)) {
            return {};
        }
        const char *start = reinterpret_cast<const char *>(base_ + rva);
        const size_t length = strnlen(start, 257);
        if (length < 3 || length > 256 || !address_valid(base_ + rva, length + 1)) {
            return {};
        }
        size_t alphanumeric = 0;
        for (size_t index = 0; index < length; ++index) {
            const unsigned char character = static_cast<unsigned char>(start[index]);
            if (character < 0x20U || character >= 0x7FU) {
                return {};
            }
            alphanumeric += std::isalnum(character) != 0;
        }
        return alphanumeric >= 2 ? std::string(start, length) : std::string();
    }

    int32_t resolve_instance_field(uint32_t type_index, int32_t offset) const {
        std::unordered_set<uint32_t> visited;
        while (type_index < profile_.counts.type_definitions && visited.insert(type_index).second) {
            for (const InstanceField &field : own_instance_fields_[type_index]) {
                if (field.offset == offset) {
                    return static_cast<int32_t>(field.index);
                }
            }
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition) || definition.parent_index < 0 ||
                static_cast<uint32_t>(definition.parent_index) >=
                        definition_by_runtime_type_.size()) {
                break;
            }
            const int32_t parent =
                    definition_by_runtime_type_[static_cast<uint32_t>(definition.parent_index)];
            if (parent < 0) {
                break;
            }
            type_index = static_cast<uint32_t>(parent);
        }
        return -1;
    }

    static bool register_state_equal(const RegisterState &left,
                                     const RegisterState &right) {
        return left.kind == right.kind && left.value == right.value &&
               left.type_index == right.type_index;
    }

    static bool merge_arm64_state(Arm64State &destination,
                                  const Arm64State &source) {
        bool changed = false;
        for (size_t index = 0; index < destination.registers.size(); ++index) {
            RegisterState &current = destination.registers[index];
            if (!register_state_equal(current, source.registers[index]) &&
                current.kind != RegisterKind::Unknown) {
                current = {};
                changed = true;
            }
        }
        for (auto iterator = destination.stack_slots.begin();
             iterator != destination.stack_slots.end();) {
            const auto incoming = source.stack_slots.find(iterator->first);
            if (incoming == source.stack_slots.end() ||
                !register_state_equal(iterator->second, incoming->second)) {
                iterator = destination.stack_slots.erase(iterator);
                changed = true;
            } else {
                ++iterator;
            }
        }
        return changed;
    }

    RegisterState object_state_for_runtime_type(int32_t runtime_type) const {
        if (runtime_type < 0 ||
            static_cast<uint32_t>(runtime_type) >= definition_by_runtime_type_.size()) {
            return {};
        }
        const int32_t definition_index =
                definition_by_runtime_type_[static_cast<uint32_t>(runtime_type)];
        if (definition_index < 0 ||
            static_cast<uint32_t>(definition_index) >= profile_.counts.type_definitions) {
            return {};
        }
        TypeDefinition definition{};
        if (!read_type_definition(static_cast<uint32_t>(definition_index), definition) ||
            definition.is_value_type()) {
            return {};
        }
        return {RegisterKind::ObjectInstance, 0,
                static_cast<uint32_t>(definition_index)};
    }

    RegisterState return_state_for_methods(const std::vector<uint32_t> &methods) const {
        RegisterState result{};
        bool found = false;
        for (const uint32_t method_index : methods) {
            MethodDefinition method{};
            if (method_index >= profile_.counts.methods ||
                !read_method(method_index, method)) {
                return {};
            }
            const RegisterState candidate = object_state_for_runtime_type(method.return_type);
            if (candidate.kind == RegisterKind::Unknown) return {};
            if (!found) {
                result = candidate;
                found = true;
            } else if (!register_state_equal(result, candidate)) {
                return {};
            }
        }
        return found ? result : RegisterState{};
    }

    void initialize_argument_registers(const MethodDefinition &method,
                                       Arm64State &state) const {
        state.registers[31] = {RegisterKind::StackPointer, 0};
        uint32_t argument_register = 0;
        if ((method.flags & kStatic) == 0) {
            state.registers[0] = {
                    RegisterKind::ThisOffset,
                    0,
                    method.declaring_type,
            };
            argument_register = 1;
        }
        for (uint32_t local = 0;
             local < method.parameter_count && argument_register < 8;
             ++local, ++argument_register) {
            ParameterDefinition parameter{};
            if (!read_parameter(static_cast<int64_t>(method.parameter_start) + local,
                                parameter)) {
                continue;
            }
            const RegisterState object = object_state_for_runtime_type(parameter.type_index);
            if (object.kind != RegisterKind::Unknown) {
                state.registers[argument_register] = object;
            }
        }
    }

    void append_register_methods(const RegisterState &state,
                                 std::vector<uint32_t> &methods) const {
        if (state.kind != RegisterKind::RuntimeAddress || state.value < 0 ||
            static_cast<uint64_t>(state.value) >= profile_.runtime_image_span) {
            return;
        }
        const auto found = methods_by_pointer_.find(
                base_ + static_cast<uintptr_t>(state.value));
        if (found != methods_by_pointer_.end()) {
            methods.insert(methods.end(), found->second.begin(), found->second.end());
        }
    }

    void capture_callback_arguments(const std::array<RegisterState, 32> &registers,
                                    std::vector<uint32_t> &callbacks,
                                    uint32_t excluded_register = 31) const {
        for (uint32_t reg = 0; reg < 8; ++reg) {
            if (reg != excluded_register) {
                append_register_methods(registers[reg], callbacks);
            }
        }
    }

    void handle_memory_access(uint32_t owner_type, const RegisterState &base_register,
                              int64_t offset, bool load, uint32_t destination,
                              size_t size, bool simd, std::array<RegisterState, 32> &registers,
                              std::map<int64_t, RegisterState> &stack_slots,
                              MethodAnalysis &analysis) {
        if (!load && !simd && size == sizeof(uint64_t) && destination < 31) {
            append_register_methods(registers[destination], analysis.callback_targets);
        }
        if (base_register.kind == RegisterKind::StackPointer) {
            const int64_t stack_offset = base_register.value + offset;
            if (load && !simd && size == sizeof(uint64_t) && destination < 31) {
                const auto saved = stack_slots.find(stack_offset);
                registers[destination] = saved != stack_slots.end()
                                         ? saved->second : RegisterState{};
            } else if (!load && !simd && size == sizeof(uint64_t)) {
                if (destination < 31 &&
                    registers[destination].kind != RegisterKind::Unknown) {
                    stack_slots[stack_offset] = registers[destination];
                } else {
                    stack_slots.erase(stack_offset);
                }
            }
            return;
        }
        if ((base_register.kind == RegisterKind::ThisOffset ||
             base_register.kind == RegisterKind::ObjectInstance) &&
            load && !simd && size == sizeof(uint64_t) && offset == 0 &&
            base_register.value == 0 && destination < 31) {
            const uint32_t object_type =
                    base_register.type_index < profile_.counts.type_definitions
                    ? base_register.type_index : owner_type;
            registers[destination] = {RegisterKind::ObjectClass, 0, object_type};
            return;
        }
        if (base_register.kind == RegisterKind::ObjectClass && load && !simd &&
            size == sizeof(uint64_t) && offset >= 0 && destination < 31) {
            registers[destination] = {
                    RegisterKind::VirtualMethod,
                    base_register.value + offset,
                    base_register.type_index,
            };
            return;
        }
        if (base_register.kind == RegisterKind::ThisOffset ||
            base_register.kind == RegisterKind::ObjectInstance) {
            const int64_t field_offset_value = base_register.value + offset;
            const uint32_t object_type =
                    base_register.type_index < profile_.counts.type_definitions
                    ? base_register.type_index : owner_type;
            if (field_offset_value >= std::numeric_limits<int32_t>::min() &&
                field_offset_value <= std::numeric_limits<int32_t>::max()) {
                const int32_t field = resolve_instance_field(
                        object_type, static_cast<int32_t>(field_offset_value));
                if (field >= 0) {
                    (load ? analysis.fields_read : analysis.fields_written)
                            .push_back(static_cast<uint32_t>(field));
                    if (load && !simd && size == sizeof(uint64_t) &&
                        destination < 31) {
                        FieldDefinition definition{};
                        if (read_field(field, definition) && definition.type_index >= 0 &&
                            static_cast<uint32_t>(definition.type_index) <
                                    definition_by_runtime_type_.size()) {
                            const int32_t field_type = definition_by_runtime_type_[
                                    static_cast<uint32_t>(definition.type_index)];
                            if (field_type >= 0) {
                                registers[destination] = {
                                        RegisterKind::ObjectInstance,
                                        0,
                                        static_cast<uint32_t>(field_type),
                                };
                                return;
                            }
                        }
                    }
                }
            }
            if (load && !simd && destination < 31) {
                registers[destination] = {};
            }
            return;
        }
        if (base_register.kind != RegisterKind::RuntimeAddress) {
            if (load && !simd && destination < 31) {
                registers[destination] = {};
            }
            return;
        }
        const int64_t address_value = base_register.value + offset;
        if (address_value < 0 ||
            static_cast<uint64_t>(address_value) >= profile_.runtime_image_span) {
            if (load && !simd && destination < 31) registers[destination] = {};
            return;
        }
        const uintptr_t rva = static_cast<uintptr_t>(address_value);
        if (load && size == sizeof(uint64_t) && !simd) {
            uint32_t literal_index = 0;
            if (managed_string_literal_at_rva(rva, literal_index)) {
                analysis.string_literals.push_back(literal_index);
            }
            if (address_valid(base_ + rva, sizeof(uint64_t))) {
                const uintptr_t loaded = read_value<uint64_t>(
                        reinterpret_cast<const void *>(base_ + rva));
                if (loaded >= base_ && loaded - base_ < profile_.runtime_image_span) {
                    registers[destination] = {
                            RegisterKind::RuntimeAddress,
                            static_cast<int64_t>(loaded - base_),
                    };
                    append_register_methods(registers[destination],
                                            analysis.callback_targets);
                    return;
                }
            }
        }
        if (load && !simd && destination < 31) {
            registers[destination] = {};
        }
    }

    void analyze_method_arm64(uint32_t method_index, uintptr_t pointer, uintptr_t end,
                              const MethodDefinition &method, MethodAnalysis &analysis) {
        if (!pointer || pointer < base_ + profile_.text_start_rva ||
            pointer >= base_ + profile_.text_end_rva || end <= pointer) {
            return;
        }
        const uint32_t byte_count = static_cast<uint32_t>(end - pointer);
        const uint32_t owner_type = method.declaring_type;
        std::unordered_map<uint32_t, Arm64State> incoming;
        std::deque<uint32_t> worklist;
        std::unordered_set<uint32_t> queued;
        std::set<uint32_t> visited_instructions;
        std::set<uint32_t> branch_sites;
        std::set<uint32_t> conditional_branch_sites;
        std::set<uint32_t> unresolved_sites;
        std::set<uint32_t> resolved_indirect_sites;
        std::set<uint32_t> resolved_virtual_sites;

        Arm64State initial{};
        initialize_argument_registers(method, initial);
        incoming.emplace(0, initial);
        worklist.push_back(0);
        queued.insert(0);

        const auto valid_offset = [byte_count](int64_t offset) {
            return offset >= 0 && static_cast<uint64_t>(offset) + sizeof(uint32_t) <= byte_count &&
                   (offset & 3) == 0;
        };
        const auto enqueue = [&](uint32_t offset, const Arm64State &state) {
            if (!valid_offset(offset)) return;
            const auto [iterator, inserted] = incoming.emplace(offset, state);
            const bool changed = !inserted && merge_arm64_state(iterator->second, state);
            if ((inserted || changed) && queued.insert(offset).second) {
                worklist.push_back(offset);
            }
        };
        const auto clear_call_clobbered = [](Arm64State &state) {
            for (uint32_t reg = 0; reg <= 18; ++reg) state.registers[reg] = {};
        };

        const size_t maximum_block_passes =
                std::max<size_t>(64, static_cast<size_t>(byte_count / 4U) * 8U);
        size_t block_passes = 0;
        while (!worklist.empty() && block_passes++ < maximum_block_passes) {
            const uint32_t block_start = worklist.front();
            worklist.pop_front();
            queued.erase(block_start);
            Arm64State state = incoming[block_start];

            for (uint32_t offset = block_start; valid_offset(offset); offset += 4U) {
                if (offset != block_start && incoming.find(offset) != incoming.end()) {
                    enqueue(offset, state);
                    break;
                }
                const uintptr_t pc = pointer + offset;
                if (!address_valid(pc, sizeof(uint32_t))) break;
                const uint32_t instruction = read_value<uint32_t>(
                        reinterpret_cast<const void *>(pc));
                const uintptr_t pc_rva = pc - base_;
                visited_instructions.insert(offset);

                if ((instruction & 0xFC000000U) == 0x94000000U) {
                    const int64_t displacement =
                            sign_extend(instruction & 0x03FFFFFFU, 26) << 2U;
                    const uintptr_t target = static_cast<uintptr_t>(
                            static_cast<int64_t>(pc) + displacement);
                    const auto found = methods_by_pointer_.find(target);
                    RegisterState returned{};
                    if (found != methods_by_pointer_.end()) {
                        analysis.calls.insert(analysis.calls.end(), found->second.begin(),
                                              found->second.end());
                        returned = return_state_for_methods(found->second);
                    }
                    capture_callback_arguments(state.registers, analysis.callback_targets);
                    clear_call_clobbered(state);
                    if (returned.kind != RegisterKind::Unknown) state.registers[0] = returned;
                    continue;
                }

                const uint32_t branch_register_kind = instruction & 0xFFFFFC1FU;
                if (branch_register_kind == 0xD63F0000U ||
                    branch_register_kind == 0xD61F0000U) {
                    const bool linked = branch_register_kind == 0xD63F0000U;
                    const uint32_t source = (instruction >> 5U) & 31U;
                    const RegisterState target = source < 31 ? state.registers[source]
                                                             : RegisterState{};
                    std::vector<uint32_t> resolved;
                    append_register_methods(target, resolved);
                    RegisterState returned{};
                    if (!resolved.empty()) {
                        analysis.calls.insert(analysis.calls.end(), resolved.begin(),
                                              resolved.end());
                        analysis.indirect_calls.insert(analysis.indirect_calls.end(),
                                                       resolved.begin(), resolved.end());
                        resolved_indirect_sites.insert(offset);
                        returned = return_state_for_methods(resolved);
                    } else if (target.kind == RegisterKind::VirtualMethod &&
                               target.type_index < profile_.counts.type_definitions &&
                               target.value >= 0 &&
                               static_cast<uint64_t>(target.value) <=
                                       std::numeric_limits<uint32_t>::max()) {
                        analysis.virtual_dispatches.push_back({
                                target.type_index,
                                static_cast<uint32_t>(target.value),
                        });
                        if (target.value >= profile_.vtable_offset &&
                            profile_.virtual_invoke_stride != 0 &&
                            (target.value - profile_.vtable_offset) %
                                    profile_.virtual_invoke_stride == 0) {
                            const uint32_t slot = static_cast<uint32_t>(
                                    (target.value - profile_.vtable_offset) /
                                    profile_.virtual_invoke_stride);
                            const int32_t virtual_target = vtable_method(target.type_index, slot);
                            if (virtual_target >= 0) {
                                resolved_virtual_sites.insert(offset);
                                returned = return_state_for_methods(
                                        {static_cast<uint32_t>(virtual_target)});
                            }
                        }
                    } else if (linked) {
                        unresolved_sites.insert(offset);
                    }
                    capture_callback_arguments(state.registers, analysis.callback_targets,
                                               source);
                    if (!linked) break;
                    clear_call_clobbered(state);
                    if (returned.kind != RegisterKind::Unknown) state.registers[0] = returned;
                    continue;
                }

                if ((instruction & 0x9F000000U) == 0x90000000U) {
                    const uint64_t encoded =
                            (((instruction >> 5U) & 0x7FFFFU) << 2U) |
                            ((instruction >> 29U) & 3U);
                    const int64_t target =
                            static_cast<int64_t>(pc_rva & ~uintptr_t{0xFFF}) +
                            (sign_extend(encoded, 21) << 12U);
                    const uint32_t destination = instruction & 31U;
                    if (destination < 31) {
                        state.registers[destination] = {RegisterKind::RuntimeAddress, target};
                    }
                    continue;
                }
                if ((instruction & 0x3B000000U) == 0x18000000U &&
                    (instruction & (1U << 26U)) == 0 &&
                    ((instruction >> 30U) & 3U) == 1U) {
                    const int64_t target = static_cast<int64_t>(pc_rva) +
                            (sign_extend((instruction >> 5U) & 0x7FFFFU, 19) << 2U);
                    const uint32_t destination = instruction & 31U;
                    const RegisterState literal{RegisterKind::RuntimeAddress, target};
                    handle_memory_access(owner_type, literal, 0, true, destination,
                                         sizeof(uint64_t), false, state.registers,
                                         state.stack_slots, analysis);
                    continue;
                }
                if ((instruction & 0x9F000000U) == 0x10000000U) {
                    const uint64_t encoded =
                            (((instruction >> 5U) & 0x7FFFFU) << 2U) |
                            ((instruction >> 29U) & 3U);
                    const int64_t target = static_cast<int64_t>(pc_rva) +
                                           sign_extend(encoded, 21);
                    const uint32_t destination = instruction & 31U;
                    if (destination < 31) {
                        state.registers[destination] = {RegisterKind::RuntimeAddress, target};
                        const std::string native = target >= 0
                                                   ? native_string_at_rva(
                                                           static_cast<uintptr_t>(target))
                                                   : std::string();
                        if (!native.empty()) analysis.native_strings.push_back(native);
                        append_register_methods(state.registers[destination],
                                                analysis.callback_targets);
                    }
                    continue;
                }
                if ((instruction & 0x1F000000U) == 0x11000000U) {
                    const uint32_t destination = instruction & 31U;
                    const uint32_t source = (instruction >> 5U) & 31U;
                    int64_t immediate = (instruction >> 10U) & 0xFFFU;
                    if ((instruction & (1U << 22U)) != 0) immediate <<= 12U;
                    if ((instruction & (1U << 30U)) != 0) immediate = -immediate;
                    state.registers[destination] = state.registers[source];
                    if (state.registers[destination].kind != RegisterKind::Unknown) {
                        state.registers[destination].value += immediate;
                        if (state.registers[destination].kind == RegisterKind::RuntimeAddress &&
                            state.registers[destination].value >= 0) {
                            const std::string native = native_string_at_rva(
                                    static_cast<uintptr_t>(state.registers[destination].value));
                            if (!native.empty()) analysis.native_strings.push_back(native);
                            append_register_methods(state.registers[destination],
                                                    analysis.callback_targets);
                        }
                    }
                    continue;
                }
                if ((instruction & 0x7F800000U) == 0x12800000U ||
                    (instruction & 0x7F800000U) == 0x52800000U ||
                    (instruction & 0x7F800000U) == 0x72800000U) {
                    const uint32_t destination = instruction & 31U;
                    if (destination >= 31) continue;
                    const uint32_t shift = ((instruction >> 21U) & 3U) * 16U;
                    const uint64_t immediate =
                            static_cast<uint64_t>((instruction >> 5U) & 0xFFFFU) << shift;
                    const uint32_t opcode = instruction & 0x7F800000U;
                    if (opcode == 0x52800000U) {
                        state.registers[destination] = {
                                RegisterKind::IntegerConstant,
                                static_cast<int64_t>(immediate),
                        };
                    } else if (opcode == 0x12800000U) {
                        uint64_t value = ~immediate;
                        if ((instruction & (1U << 31U)) == 0) value &= 0xFFFFFFFFU;
                        state.registers[destination] = {
                                RegisterKind::IntegerConstant,
                                static_cast<int64_t>(value),
                        };
                    } else if (state.registers[destination].kind ==
                               RegisterKind::IntegerConstant) {
                        const uint64_t mask = ~(uint64_t{0xFFFF} << shift);
                        const uint64_t value =
                                (static_cast<uint64_t>(state.registers[destination].value) & mask) |
                                immediate;
                        state.registers[destination].value = static_cast<int64_t>(value);
                    } else {
                        state.registers[destination] = {};
                    }
                    continue;
                }
                if ((instruction & 0x7FE0FFE0U) == 0x2A0003E0U) {
                    const uint32_t destination = instruction & 31U;
                    const uint32_t source = (instruction >> 16U) & 31U;
                    if (destination < 31) {
                        state.registers[destination] = source < 31
                                                       ? state.registers[source]
                                                       : RegisterState{};
                    }
                    continue;
                }

                if ((instruction & 0x3B000000U) == 0x39000000U) {
                    const uint32_t size_shift = instruction >> 30U;
                    const size_t size = size_t{1} << size_shift;
                    const bool load = ((instruction >> 22U) & 3U) != 0;
                    const bool simd = (instruction & (1U << 26U)) != 0;
                    const uint32_t target = instruction & 31U;
                    const uint32_t base_register = (instruction >> 5U) & 31U;
                    const int64_t memory_offset =
                            static_cast<int64_t>((instruction >> 10U) & 0xFFFU) *
                            static_cast<int64_t>(size);
                    handle_memory_access(owner_type, state.registers[base_register],
                                         memory_offset, load, target, size, simd,
                                         state.registers, state.stack_slots, analysis);
                    continue;
                }
                if ((instruction & 0x3B200C00U) == 0x38200800U) {
                    const uint32_t size_shift = instruction >> 30U;
                    const size_t size = size_t{1} << size_shift;
                    const bool load = ((instruction >> 22U) & 3U) != 0;
                    const bool simd = (instruction & (1U << 26U)) != 0;
                    const uint32_t target = instruction & 31U;
                    const uint32_t base_register = (instruction >> 5U) & 31U;
                    const uint32_t offset_register = (instruction >> 16U) & 31U;
                    int64_t memory_offset = 0;
                    if (offset_register >= 31 ||
                        state.registers[offset_register].kind !=
                                RegisterKind::IntegerConstant) {
                        if (load && target < 31) state.registers[target] = {};
                        continue;
                    }
                    memory_offset = state.registers[offset_register].value;
                    if ((instruction & (1U << 12U)) != 0) {
                        memory_offset *= static_cast<int64_t>(size);
                    }
                    handle_memory_access(owner_type, state.registers[base_register],
                                         memory_offset, load, target, size, simd,
                                         state.registers, state.stack_slots, analysis);
                    continue;
                }
                if ((instruction & 0x3B200000U) == 0x38000000U) {
                    const uint32_t size_shift = instruction >> 30U;
                    const size_t size = size_t{1} << size_shift;
                    const bool load = ((instruction >> 22U) & 3U) != 0;
                    const bool simd = (instruction & (1U << 26U)) != 0;
                    const uint32_t target = instruction & 31U;
                    const uint32_t base_register = (instruction >> 5U) & 31U;
                    const uint32_t mode = (instruction >> 10U) & 3U;
                    const int64_t immediate = sign_extend((instruction >> 12U) & 0x1FFU, 9);
                    RegisterState effective = state.registers[base_register];
                    if (mode == 3 && effective.kind != RegisterKind::Unknown) {
                        effective.value += immediate;
                        state.registers[base_register] = effective;
                    }
                    const int64_t memory_offset = mode == 3 || mode == 1 ? 0 : immediate;
                    handle_memory_access(owner_type, effective, memory_offset, load, target,
                                         size, simd, state.registers, state.stack_slots,
                                         analysis);
                    if (mode == 1 &&
                        state.registers[base_register].kind != RegisterKind::Unknown) {
                        state.registers[base_register].value += immediate;
                    }
                    continue;
                }
                if ((instruction & 0x3A000000U) == 0x28000000U) {
                    const bool load = (instruction & (1U << 22U)) != 0;
                    const bool simd = (instruction & (1U << 26U)) != 0;
                    const uint32_t first = instruction & 31U;
                    const uint32_t second = (instruction >> 10U) & 31U;
                    const uint32_t base_register = (instruction >> 5U) & 31U;
                    const size_t size = ((instruction >> 30U) & 3U) == 2U ? 8U : 4U;
                    const int64_t immediate =
                            sign_extend((instruction >> 15U) & 0x7FU, 7) *
                            static_cast<int64_t>(size);
                    const uint32_t mode = (instruction >> 23U) & 3U;
                    RegisterState effective = state.registers[base_register];
                    if (mode == 3 && effective.kind != RegisterKind::Unknown) {
                        effective.value += immediate;
                        state.registers[base_register] = effective;
                    }
                    const int64_t memory_offset = mode == 3 || mode == 1 ? 0 : immediate;
                    handle_memory_access(owner_type, effective, memory_offset, load, first,
                                         size, simd, state.registers, state.stack_slots,
                                         analysis);
                    handle_memory_access(owner_type, effective,
                                         memory_offset + static_cast<int64_t>(size), load,
                                         second, size, simd, state.registers,
                                         state.stack_slots, analysis);
                    if (mode == 1 &&
                        state.registers[base_register].kind != RegisterKind::Unknown) {
                        state.registers[base_register].value += immediate;
                    }
                    continue;
                }

                int64_t conditional_displacement = 0;
                bool conditional = false;
                if ((instruction & 0xFF000010U) == 0x54000000U ||
                    (instruction & 0x7E000000U) == 0x34000000U) {
                    conditional = true;
                    conditional_displacement =
                            sign_extend((instruction >> 5U) & 0x7FFFFU, 19) << 2U;
                } else if ((instruction & 0x7E000000U) == 0x36000000U) {
                    conditional = true;
                    conditional_displacement =
                            sign_extend((instruction >> 5U) & 0x3FFFU, 14) << 2U;
                }
                if (conditional) {
                    branch_sites.insert(offset);
                    conditional_branch_sites.insert(offset);
                    const int64_t target_offset =
                            static_cast<int64_t>(offset) + conditional_displacement;
                    if (valid_offset(target_offset)) {
                        enqueue(static_cast<uint32_t>(target_offset), state);
                    }
                    if (valid_offset(static_cast<int64_t>(offset) + 4)) {
                        enqueue(offset + 4U, state);
                    }
                    break;
                }
                if ((instruction & 0x7C000000U) == 0x14000000U) {
                    branch_sites.insert(offset);
                    const int64_t displacement =
                            sign_extend(instruction & 0x03FFFFFFU, 26) << 2U;
                    const uintptr_t target = static_cast<uintptr_t>(
                            static_cast<int64_t>(pc) + displacement);
                    const auto found = methods_by_pointer_.find(target);
                    if (found != methods_by_pointer_.end() && target != pointer) {
                        analysis.calls.insert(analysis.calls.end(), found->second.begin(),
                                              found->second.end());
                    } else {
                        const int64_t target_offset =
                                static_cast<int64_t>(offset) + displacement;
                        if (valid_offset(target_offset)) {
                            enqueue(static_cast<uint32_t>(target_offset), state);
                        }
                    }
                    break;
                }
                if ((instruction & 0xFFFFFC1FU) == 0xD65F0000U) break;

                const uint32_t destination = instruction & 31U;
                if (destination != 31U &&
                    (instruction & 0x1F000000U) != 0x14000000U &&
                    (instruction & 0x1F000000U) != 0x1A000000U) {
                    state.registers[destination] = {};
                }
            }
        }

        const auto deduplicate = [](auto &values) {
            std::sort(values.begin(), values.end());
            values.erase(std::unique(values.begin(), values.end()), values.end());
        };
        deduplicate(analysis.calls);
        deduplicate(analysis.indirect_calls);
        deduplicate(analysis.callback_targets);
        deduplicate(analysis.string_literals);
        deduplicate(analysis.native_strings);
        deduplicate(analysis.fields_read);
        deduplicate(analysis.fields_written);
        deduplicate(analysis.virtual_dispatches);
        for (const uint32_t site : resolved_indirect_sites) unresolved_sites.erase(site);
        for (const uint32_t site : resolved_virtual_sites) unresolved_sites.erase(site);
        analysis.unresolved_indirect_calls = static_cast<uint32_t>(unresolved_sites.size());
        analysis.instruction_offsets.assign(visited_instructions.begin(),
                                            visited_instructions.end());
        analysis.instruction_count = static_cast<uint32_t>(analysis.instruction_offsets.size());
        analysis.basic_block_count = static_cast<uint32_t>(incoming.size());
        analysis.branch_count = static_cast<uint32_t>(branch_sites.size());
        analysis.conditional_branch_count =
                static_cast<uint32_t>(conditional_branch_sites.size());
        analysis.calls.erase(
                std::remove(analysis.calls.begin(), analysis.calls.end(), method_index),
                analysis.calls.end());
    }

    int32_t vtable_method(uint32_t type_index, uint32_t slot) const {
        TypeDefinition definition{};
        if (type_index >= profile_.counts.type_definitions ||
            !read_type_definition(type_index, definition) || definition.vtable_start < 0 ||
            slot >= definition.vtable_count) {
            return -1;
        }
        const uint8_t *record = metadata_.record(
                kVtableMethods, static_cast<int64_t>(definition.vtable_start) + slot, 4);
        if (!record) {
            return -1;
        }
        constexpr uint32_t kMethodDefinitionUsage = 3;
        constexpr uint32_t kEncodedIndexMask = 0x1FFFFFFF;
        const uint32_t encoded = read_value<uint32_t>(record);
        if ((encoded >> 29U) != kMethodDefinitionUsage) {
            return -1;
        }
        const uint32_t method = (encoded & kEncodedIndexMask) >> 1U;
        return method < profile_.counts.methods ? static_cast<int32_t>(method) : -1;
    }

    bool resolve_virtual_dispatches() {
        std::unordered_map<uint32_t, uint32_t> support;
        uint32_t sites = 0;
        for (const MethodAnalysis &analysis : method_analysis_) {
            for (const VirtualDispatchSite &site : analysis.virtual_dispatches) {
                TypeDefinition definition{};
                if (!read_type_definition(site.type_index, definition) ||
                    definition.vtable_count == 0) {
                    continue;
                }
                ++sites;
                for (uint32_t slot = 0; slot < definition.vtable_count; ++slot) {
                    const int64_t candidate = static_cast<int64_t>(site.class_offset) -
                                              static_cast<int64_t>(slot) *
                                                      profile_.virtual_invoke_stride;
                    if (candidate < profile_.vtable_search_min_offset ||
                        candidate > profile_.vtable_search_max_offset ||
                        (candidate & 7) != 0) {
                        continue;
                    }
                    ++support[static_cast<uint32_t>(candidate)];
                }
            }
        }
        std::vector<std::pair<uint32_t, uint32_t>> ranked(support.begin(), support.end());
        std::sort(ranked.begin(), ranked.end(), [](const auto &left, const auto &right) {
            return left.second != right.second ? left.second > right.second
                                               : left.first > right.first;
        });
        if (!ranked.empty()) {
            const uint32_t second = ranked.size() > 1 ? ranked[1].second : 0;
            const uint32_t profile_support = support[profile_.vtable_offset];
            LOGI("ARM64 virtual dispatch inference: sites=%u profile=0x%X/%u "
                 "best=0x%X/%u second=%u",
                 sites, profile_.vtable_offset, profile_support, ranked[0].first,
                 ranked[0].second, second);
            if (profile_.vtable_offset != 0 && profile_support >= 8) {
                inferred_vtable_offset_ = profile_.vtable_offset;
            } else if (ranked[0].second >= 8 && ranked[0].second > second) {
                inferred_vtable_offset_ = ranked[0].first;
            }
        }
        if (inferred_vtable_offset_ == 0) {
            return true;
        }

        for (MethodAnalysis &analysis : method_analysis_) {
            for (const VirtualDispatchSite &site : analysis.virtual_dispatches) {
                if (site.class_offset < inferred_vtable_offset_) {
                    continue;
                }
                const uint32_t delta = site.class_offset - inferred_vtable_offset_;
                if (delta % profile_.virtual_invoke_stride != 0) {
                    continue;
                }
                const uint32_t slot = delta / profile_.virtual_invoke_stride;
                const int32_t target = vtable_method(site.type_index, slot);
                if (target >= 0) {
                    analysis.virtual_calls.push_back(static_cast<uint32_t>(target));
                    analysis.calls.push_back(static_cast<uint32_t>(target));
                    ++resolved_virtual_dispatches_;
                }
            }
            const auto deduplicate = [](auto &values) {
                std::sort(values.begin(), values.end());
                values.erase(std::unique(values.begin(), values.end()), values.end());
            };
            deduplicate(analysis.virtual_calls);
            deduplicate(analysis.calls);
        }
        return true;
    }

    bool prepare_interprocedural_analysis() {
        const auto append_limited = [](auto &destination, const auto &source, size_t limit) {
            const size_t before = destination.size();
            for (const auto &value : source) {
                if (destination.size() >= limit) break;
                if (std::find(destination.begin(), destination.end(), value) ==
                    destination.end()) {
                    destination.push_back(value);
                }
            }
            return destination.size() != before;
        };

        uint32_t enriched = 0;
        for (uint8_t depth = 1; depth <= 2; ++depth) {
            for (uint32_t caller = 0; caller < method_analysis_.size(); ++caller) {
                MethodAnalysis &analysis = method_analysis_[caller];
                if (analysis.calls.empty() || analysis.calls.size() > 4) {
                    continue;
                }
                bool changed = false;
                for (const uint32_t callee : analysis.calls) {
                    if (callee >= method_analysis_.size() || callee == caller) continue;
                    const MethodAnalysis &target = method_analysis_[callee];
                    if (depth == 1) {
                        changed |= append_limited(
                                analysis.propagated_calls, target.calls, 12);
                        changed |= append_limited(
                                analysis.propagated_string_literals,
                                target.string_literals, 8);
                        changed |= append_limited(
                                analysis.propagated_native_strings,
                                target.native_strings, 8);
                        changed |= append_limited(
                                analysis.propagated_fields_read,
                                target.fields_read, 8);
                        changed |= append_limited(
                                analysis.propagated_fields_written,
                                target.fields_written, 8);
                    } else if (target.interprocedural_depth == depth - 1) {
                        changed |= append_limited(
                                analysis.propagated_calls,
                                target.propagated_calls, 12);
                        changed |= append_limited(
                                analysis.propagated_string_literals,
                                target.propagated_string_literals, 8);
                        changed |= append_limited(
                                analysis.propagated_native_strings,
                                target.propagated_native_strings, 8);
                        changed |= append_limited(
                                analysis.propagated_fields_read,
                                target.propagated_fields_read, 8);
                        changed |= append_limited(
                                analysis.propagated_fields_written,
                                target.propagated_fields_written, 8);
                    }
                }
                if (changed) {
                    if (analysis.interprocedural_depth == 0) ++enriched;
                    analysis.interprocedural_depth = depth;
                }
            }
        }
        LOGI("Interprocedural summaries: %u wrapper methods enriched", enriched);
        return true;
    }

    bool prepare_binary_analysis() {
        if (libunity_path_.empty()) {
            return false;
        }
        methods_by_pointer_.clear();
        sorted_method_pointers_.clear();
        methods_by_pointer_.reserve(profile_.counts.methods * 2);

        for (uint32_t image_index = 0; image_index < metadata_.count(kImages); ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) return false;
            const std::string image_name(metadata_.string(image.name_index));
            const auto module = modules_.find(image_name);
            if (module == modules_.end()) return false;
            for (uint32_t local_type = 0; local_type < image.type_count; ++local_type) {
                const uint32_t type_index = static_cast<uint32_t>(image.type_start) + local_type;
                TypeDefinition definition{};
                if (!read_type_definition(type_index, definition)) return false;
                for (uint32_t local = 0; local < definition.method_count; ++local) {
                    const uint32_t method_index =
                            static_cast<uint32_t>(definition.method_start) + local;
                    MethodDefinition method{};
                    if (!read_method(method_index, method)) return false;
                    const uintptr_t pointer = method_pointer(module->second, method);
                    method_pointers_[method_index] = pointer;
                    method_image_indices_[method_index] = image_index;
                    if (pointer) methods_by_pointer_[pointer].push_back(method_index);
                }
            }
        }
        sorted_method_pointers_.reserve(methods_by_pointer_.size());
        for (const auto &[pointer, methods] : methods_by_pointer_) {
            if (!methods.empty()) sorted_method_pointers_.push_back(pointer);
        }
        std::sort(sorted_method_pointers_.begin(), sorted_method_pointers_.end());

        for (uint32_t method_index = 0; method_index < profile_.counts.methods; ++method_index) {
            const uintptr_t pointer = method_pointers_[method_index];
            if (!pointer) continue;
            const auto next = std::upper_bound(sorted_method_pointers_.begin(),
                                               sorted_method_pointers_.end(), pointer);
            uintptr_t end = pointer + sizeof(uint32_t);
            if (next != sorted_method_pointers_.end()) end = *next;
            end = std::min(end, pointer + kMaxMethodScan);
            end = std::min(end, base_ + profile_.text_end_rva);
            MethodDefinition method{};
            if (!read_method(method_index, method)) return false;
            analyze_method_arm64(method_index, pointer, end, method,
                                 method_analysis_[method_index]);
        }
        if (failed_ || !resolve_virtual_dispatches() || !prepare_interprocedural_analysis()) {
            return false;
        }
        uint64_t indirect_edges = 0;
        uint64_t virtual_edges = 0;
        uint64_t callback_targets = 0;
        uint64_t unresolved_indirect = 0;
        for (const MethodAnalysis &analysis : method_analysis_) {
            indirect_edges += analysis.indirect_calls.size();
            virtual_edges += analysis.virtual_calls.size();
            callback_targets += analysis.callback_targets.size();
            unresolved_indirect += analysis.unresolved_indirect_calls;
        }
        LOGI("ARM64 indirect analysis: resolved=%llu virtual=%llu callbacks=%llu "
             "unresolved=%llu",
             static_cast<unsigned long long>(indirect_edges),
             static_cast<unsigned long long>(virtual_edges),
             static_cast<unsigned long long>(callback_targets),
             static_cast<unsigned long long>(unresolved_indirect));
        return true;
    }

    bool prepare_compiler_generated_links() {
        std::unordered_map<uint32_t, std::set<uint32_t>> callers_by_type;
        for (uint32_t caller = 0; caller < profile_.counts.methods; ++caller) {
            MethodDefinition caller_method{};
            if (!read_method(caller, caller_method)) return false;
            for (const uint32_t callee : method_analysis_[caller].calls) {
                MethodDefinition callee_method{};
                if (callee >= profile_.counts.methods || !read_method(callee, callee_method)) {
                    return false;
                }
                const uint32_t owner = callee_method.declaring_type;
                if (owner < compiler_generated_types_.size() &&
                    compiler_generated_types_[owner] && owner != caller_method.declaring_type) {
                    uint32_t semantic_caller = caller;
                    if (caller_method.declaring_type < state_machine_links_.size()) {
                        const StateMachineLink &state =
                                state_machine_links_[caller_method.declaring_type];
                        if (state.kind != StateMachineKind::None) {
                            semantic_caller = state.method_index;
                        }
                    }
                    callers_by_type[owner].insert(semantic_caller);
                }
            }
        }

        for (const auto &[type_index, callers] : callers_by_type) {
            if (state_machine_links_[type_index].kind != StateMachineKind::None ||
                callers.empty()) {
                continue;
            }
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition)) return false;
            int32_t declaring_definition = -1;
            if (definition.declaring_type_index >= 0 &&
                static_cast<uint32_t>(definition.declaring_type_index) <
                        definition_by_runtime_type_.size()) {
                declaring_definition = definition_by_runtime_type_[
                        static_cast<uint32_t>(definition.declaring_type_index)];
            }
            int32_t selected = -1;
            for (const uint32_t caller : callers) {
                MethodDefinition caller_method{};
                if (!read_method(caller, caller_method)) return false;
                if (declaring_definition >= 0 &&
                    caller_method.declaring_type == declaring_definition) {
                    selected = static_cast<int32_t>(caller);
                    break;
                }
            }
            if (selected < 0 && callers.size() == 1) {
                selected = static_cast<int32_t>(*callers.begin());
            }
            closure_source_methods_[type_index] = selected;
            if (selected >= 0) {
                generated_types_by_method_[static_cast<uint32_t>(selected)].push_back(type_index);
            }
        }
        for (uint32_t type_index = 0; type_index < state_machine_links_.size(); ++type_index) {
            const StateMachineLink &link = state_machine_links_[type_index];
            if (link.kind != StateMachineKind::None &&
                link.method_index < generated_types_by_method_.size()) {
                generated_types_by_method_[link.method_index].push_back(type_index);
            }
        }
        for (auto &types : generated_types_by_method_) {
            std::sort(types.begin(), types.end());
            types.erase(std::unique(types.begin(), types.end()), types.end());
        }
        return true;
    }

    static std::string ascii_lower(std::string_view value) {
        std::string result(value);
        std::transform(result.begin(), result.end(), result.begin(), [](unsigned char character) {
            return static_cast<char>(std::tolower(character));
        });
        return result;
    }

    std::string graph_subject(const MethodDefinition &method, std::string_view name,
                              std::string_view verb) {
        std::string_view suffix = name;
        if (suffix.size() > verb.size() &&
            ascii_lower(suffix.substr(0, verb.size())) == ascii_lower(verb)) {
            suffix.remove_prefix(verb.size());
            while (!suffix.empty() && (suffix.front() == '_' || suffix.front() == '.')) {
                suffix.remove_prefix(1);
            }
        }
        std::string subject = pascal_identifier(suffix, "");
        if (!subject.empty() && ascii_lower(subject) != ascii_lower(verb)) {
            if (subject.size() > 56) subject.resize(56);
            return subject;
        }
        if (method.parameter_count != 0) {
            ParameterDefinition parameter{};
            if (read_parameter(method.parameter_start, parameter) && parameter.type_index >= 0 &&
                static_cast<uint32_t>(parameter.type_index) < type_count_) {
                subject = alias_component(
                        type_name(static_cast<uint32_t>(parameter.type_index)), "Service");
                if (!subject.empty() && subject != "Object" && subject != "Value") {
                    return subject;
                }
            }
        }
        return pascal_identifier(definition_full_name(method.declaring_type), "Service");
    }

    bool method_has_callback_parameter(const MethodDefinition &method) {
        for (uint32_t local = 0; local < method.parameter_count; ++local) {
            ParameterDefinition parameter{};
            if (!read_parameter(static_cast<int64_t>(method.parameter_start) + local, parameter) ||
                parameter.type_index < 0 ||
                static_cast<uint32_t>(parameter.type_index) >= type_count_) {
                continue;
            }
            const std::string type = ascii_lower(type_name(
                    static_cast<uint32_t>(parameter.type_index)));
            for (const std::string_view marker : {
                    "action", "func", "delegate", "callback", "listener", "observer",
                    "unityevent", "predicate",
            }) {
                if (type.find(marker) != std::string::npos) return true;
            }
        }
        return false;
    }

    std::vector<uint32_t> callback_candidates(uint32_t caller, uint32_t subscription_callee) {
        std::vector<uint32_t> result = method_analysis_[caller].callback_targets;
        for (const uint32_t candidate : method_analysis_[caller].calls) {
            if (candidate == subscription_callee || candidate >= profile_.counts.methods) continue;
            MethodDefinition method{};
            if (!read_method(candidate, method)) continue;
            const bool generated_owner = method.declaring_type < compiler_generated_types_.size() &&
                                         compiler_generated_types_[method.declaring_type];
            if (method_roles_[candidate] == MethodRole::None &&
                (compiler_generated_methods_[candidate] || generated_owner)) {
                result.push_back(candidate);
            }
        }
        for (const uint32_t type_index : generated_types_by_method_[caller]) {
            TypeDefinition type{};
            if (!read_type_definition(type_index, type)) continue;
            for (uint32_t local = 0; local < type.method_count; ++local) {
                const uint32_t candidate = static_cast<uint32_t>(type.method_start) + local;
                MethodDefinition method{};
                if (!read_method(candidate, method)) continue;
                const std::string_view name = metadata_.string(method.name_index);
                if (name != ".ctor" && name != ".cctor" &&
                    method_roles_[candidate] == MethodRole::None) {
                    result.push_back(candidate);
                }
            }
        }
        std::sort(result.begin(), result.end());
        result.erase(std::unique(result.begin(), result.end()), result.end());
        if (result.size() > 8) result.resize(8);
        return result;
    }

    bool prepare_event_di_graph() {
        event_di_edges_.clear();
        std::unordered_set<std::string> seen;
        const auto add_candidate = [this](uint32_t method_index, std::string prefix,
                                          const std::string &subject, uint32_t score) {
            if (method_index >= method_graph_candidates_.size() || subject.empty() ||
                score <= method_graph_scores_[method_index]) {
                return;
            }
            method_graph_candidates_[method_index] = {
                    subject, std::move(prefix), AliasSource::EventDiGraph};
            method_graph_scores_[method_index] = score;
        };
        const auto add_edge = [this, &seen](EventDiEdge edge) {
            const std::string key = edge.relation + '|' + std::to_string(edge.source_method) +
                                    '|' + std::to_string(edge.callee_method) + '|' +
                                    std::to_string(edge.target_method) + '|' + edge.subject;
            if (seen.insert(key).second) {
                event_di_edges_.push_back(std::move(edge));
            }
        };

        for (uint32_t caller = 0; caller < profile_.counts.methods; ++caller) {
            const MethodAnalysis &analysis = method_analysis_[caller];
            for (const uint32_t callee_index : analysis.calls) {
                MethodDefinition callee{};
                if (callee_index >= profile_.counts.methods ||
                    !read_method(callee_index, callee)) {
                    return false;
                }
                const std::string_view raw_name = metadata_.string(callee.name_index);
                const std::string name = ascii_lower(raw_name);
                const std::string owner_name = ascii_lower(
                        definition_full_name(callee.declaring_type));
                const bool callback_parameter = method_has_callback_parameter(callee);
                const bool signal_context =
                        owner_name.find("event") != std::string::npos ||
                        owner_name.find("signal") != std::string::npos ||
                        owner_name.find("observable") != std::string::npos ||
                        owner_name.find("listener") != std::string::npos ||
                        owner_name.find("callback") != std::string::npos;
                const bool di_context =
                        owner_name.find("container") != std::string::npos ||
                        owner_name.find("resolver") != std::string::npos ||
                        owner_name.find("installer") != std::string::npos ||
                        owner_name.find("inject") != std::string::npos ||
                        owner_name.find("dependency") != std::string::npos ||
                        owner_name.find("serviceprovider") != std::string::npos ||
                        owner_name.find("servicecollection") != std::string::npos ||
                        owner_name.find("vcontainer") != std::string::npos;
                std::string relation;
                std::string caller_prefix;
                std::string verb;
                uint32_t score = 0;
                if (name.starts_with("add_")) {
                    relation = "event_subscribe";
                    caller_prefix = "Subscribes";
                    verb = "add_";
                    score = 98;
                } else if (name.starts_with("remove_")) {
                    relation = "event_unsubscribe";
                    caller_prefix = "Unsubscribes";
                    verb = "remove_";
                    score = 98;
                } else if ((name.starts_with("unsubscribe") ||
                            name.starts_with("removelistener") ||
                            name.starts_with("removecallback") ||
                            name.starts_with("disconnect")) &&
                           (callback_parameter || signal_context)) {
                    relation = "signal_unsubscribe";
                    caller_prefix = "Unsubscribes";
                    verb = name.starts_with("removelistener")
                           ? "removelistener"
                           : (name.starts_with("removecallback")
                              ? "removecallback"
                              : (name.starts_with("disconnect") ? "disconnect"
                                                                 : "unsubscribe"));
                    score = 90;
                } else if ((name.starts_with("subscribe") ||
                            name.starts_with("addlistener") ||
                            (name.starts_with("addcallback") && callback_parameter) ||
                            name.starts_with("connect")) &&
                           (callback_parameter || signal_context)) {
                    relation = "signal_subscribe";
                    caller_prefix = "Subscribes";
                    verb = name.starts_with("addlistener")
                           ? "addlistener"
                           : (name.starts_with("addcallback")
                              ? "addcallback"
                              : (name.starts_with("connect") ? "connect" : "subscribe"));
                    score = 90;
                } else if (di_context &&
                           (name.starts_with("register") || name.starts_with("bind") ||
                            name.starts_with("addsingleton") ||
                            name.starts_with("addtransient") ||
                            name.starts_with("addscoped") || name.starts_with("install"))) {
                    relation = "di_register";
                    caller_prefix = "Registers";
                    verb = name.find("bind") != std::string::npos ? "bind" : "register";
                    score = 86;
                } else if (di_context &&
                           (name.starts_with("resolve") || name.starts_with("getservice"))) {
                    relation = "di_resolve";
                    caller_prefix = "Resolves";
                    verb = name.find("resolve") != std::string::npos ? "resolve" : "getservice";
                    score = 84;
                } else if (di_context && name.starts_with("inject")) {
                    relation = "di_inject";
                    caller_prefix = "Injects";
                    verb = "inject";
                    score = 84;
                }
                if (relation.empty()) {
                    continue;
                }
                const std::string subject = graph_subject(callee, raw_name, verb);
                add_candidate(caller, caller_prefix, subject, score);

                const bool subscription = relation.find("subscribe") != std::string::npos;
                const std::vector<uint32_t> callbacks = subscription
                                                        ? callback_candidates(caller, callee_index)
                                                        : std::vector<uint32_t>();
                if (subscription && !callbacks.empty()) {
                    for (const uint32_t target : callbacks) {
                        add_edge({relation, caller, callee_index, static_cast<int32_t>(target),
                                  subject, "arm64_method_reference", score});
                        add_candidate(target, "Handles", subject, score - 4);
                    }
                } else {
                    add_edge({relation, caller, callee_index, -1, subject,
                              "managed_call", score});
                }
            }
            for (const uint32_t target : analysis.indirect_calls) {
                MethodDefinition callee{};
                if (!read_method(target, callee)) return false;
                const std::string subject = graph_subject(
                        callee, metadata_.string(callee.name_index), "invoke");
                add_edge({"callback_invoke", caller, target, static_cast<int32_t>(target),
                          subject, "arm64_blr", 88});
            }
        }
        std::sort(event_di_edges_.begin(), event_di_edges_.end(),
                  [](const EventDiEdge &left, const EventDiEdge &right) {
                      if (left.source_method != right.source_method) {
                          return left.source_method < right.source_method;
                      }
                      if (left.relation != right.relation) return left.relation < right.relation;
                      if (left.callee_method != right.callee_method) {
                          return left.callee_method < right.callee_method;
                      }
                      return left.target_method < right.target_method;
                  });
        LOGI("Event/DI graph: %zu semantic edges", event_di_edges_.size());
        return true;
    }

    bool prepare_evidence_catalog() {
        method_caller_counts_.assign(profile_.counts.methods, 0);
        method_callers_.assign(profile_.counts.methods, {});
        method_graph_edge_counts_.assign(profile_.counts.methods, 0);
        method_event_di_edges_.assign(profile_.counts.methods, {});
        field_read_reference_counts_.assign(profile_.counts.fields, 0);
        field_write_reference_counts_.assign(profile_.counts.fields, 0);
        field_readers_.assign(profile_.counts.fields, {});
        field_writers_.assign(profile_.counts.fields, {});
        for (uint32_t source_method = 0; source_method < method_analysis_.size(); ++source_method) {
            const MethodAnalysis &analysis = method_analysis_[source_method];
            for (const uint32_t target : analysis.calls) {
                if (target < method_caller_counts_.size()) {
                    ++method_caller_counts_[target];
                    if (method_callers_[target].size() < 32) {
                        method_callers_[target].push_back(source_method);
                    }
                }
            }
            for (const uint32_t field : analysis.fields_read) {
                if (field < field_read_reference_counts_.size()) {
                    ++field_read_reference_counts_[field];
                    if (field_readers_[field].size() < 32) {
                        field_readers_[field].push_back(source_method);
                    }
                }
            }
            for (const uint32_t field : analysis.fields_written) {
                if (field < field_write_reference_counts_.size()) {
                    ++field_write_reference_counts_[field];
                    if (field_writers_[field].size() < 32) {
                        field_writers_[field].push_back(source_method);
                    }
                }
            }
        }
        for (const EventDiEdge &edge : event_di_edges_) {
            if (edge.source_method < method_graph_edge_counts_.size()) {
                ++method_graph_edge_counts_[edge.source_method];
                if (method_event_di_edges_[edge.source_method].size() < 16) {
                    method_event_di_edges_[edge.source_method].push_back(
                            static_cast<uint32_t>(&edge - event_di_edges_.data()));
                }
            }
            if (edge.target_method >= 0 &&
                static_cast<uint32_t>(edge.target_method) < method_graph_edge_counts_.size()) {
                ++method_graph_edge_counts_[static_cast<uint32_t>(edge.target_method)];
                const uint32_t target = static_cast<uint32_t>(edge.target_method);
                if (method_event_di_edges_[target].size() < 16) {
                    method_event_di_edges_[target].push_back(
                            static_cast<uint32_t>(&edge - event_di_edges_.data()));
                }
            }
        }
        return true;
    }

    static bool ignored_semantic_word(std::string_view value) {
        for (const std::string_view ignored : {
                "value", "null", "true", "false", "none", "main", "type", "item",
                "result", "object", "string", "default", "unknown", "empty",
        }) {
            if (value == ignored) return true;
        }
        return false;
    }

    static int string_semantic_score(std::string_view value, std::string &component) {
        if (value.size() < 3 || value.size() > 160 || value.find('\n') != std::string_view::npos ||
            value.find('\r') != std::string_view::npos || value.find('{') != std::string_view::npos ||
            value.find('%') != std::string_view::npos) {
            return -1;
        }
        size_t letters = 0;
        size_t spaces = 0;
        for (const unsigned char character : value) {
            letters += std::isalpha(character) != 0;
            spaces += std::isspace(character) != 0;
        }
        if (letters < 2 || spaces > 3) {
            return -1;
        }
        component = pascal_identifier(value, "");
        if (component.size() < 3 || ignored_semantic_word(component)) {
            component.clear();
            return -1;
        }
        if (component.size() > 48) component.resize(48);
        while (!component.empty() && component.back() == '_') component.pop_back();
        int score = 20 + static_cast<int>(std::min<size_t>(letters, 30));
        if (spaces == 0) score += 20;
        if (value.find('/') != std::string_view::npos ||
            value.find('_') != std::string_view::npos) score += 15;
        if (value.find("http") == 0) score += 10;
        return component.empty() ? -1 : score;
    }

    SemanticCandidate best_string_candidate(uint32_t method_index,
                                            bool propagated = false) const {
        SemanticCandidate best{};
        int best_score = -1;
        const MethodAnalysis &analysis = method_analysis_[method_index];
        const std::vector<uint32_t> &literals = propagated
                                                ? analysis.propagated_string_literals
                                                : analysis.string_literals;
        const std::vector<std::string> &native_strings = propagated
                                                        ? analysis.propagated_native_strings
                                                        : analysis.native_strings;
        const AliasSource source = propagated ? AliasSource::Interprocedural
                                              : AliasSource::Arm64StringXref;
        for (const uint32_t literal : literals) {
            const std::string_view value = metadata_.string_literal(literal);
            std::string component;
            const int score = string_semantic_score(value, component);
            if (score > best_score ||
                (score == best_score && !component.empty() && component < best.subject)) {
                best_score = score;
                best = {std::move(component), "Uses", source};
            }
        }
        for (const std::string &value : native_strings) {
            std::string component;
            const int score = string_semantic_score(value, component) - 5;
            if (score > best_score ||
                (score == best_score && !component.empty() && component < best.subject)) {
                best_score = score;
                best = {std::move(component), "Uses", source};
            }
        }
        return best;
    }

    static bool ignored_call_name(std::string_view name) {
        for (const std::string_view ignored : {
                ".ctor", ".cctor", "Create", "get_Task", "get_Shared", "op_Equality",
                "op_Inequality", "op_Implicit", "op_Explicit", "Concat", "Format",
                "IsNullOrEmpty", "GetTypeFromHandle", "GetEnumerator", "MoveNext",
                "Dispose", "ToString", "GetHashCode", "Equals", "Add", "Remove",
                "Invoke", "Run", "Execute", "Handle",
        }) {
            if (name == ignored) return true;
        }
        return false;
    }

    static int call_semantic_score(std::string_view name) {
        if (name.empty() || ignored_call_name(name) || is_obfuscated_name(name)) {
            return -1;
        }
        int score = 20;
        for (const std::string_view prefix : {"get_", "set_", "add_", "remove_"}) {
            if (name.size() > prefix.size() && name.substr(0, prefix.size()) == prefix) {
                return 80;
            }
        }
        for (const std::string_view verb : {
                "Load", "Save", "Send", "Receive", "Update", "Initialize", "Validate",
                "Serialize", "Deserialize", "Parse", "Connect", "Disconnect", "Login",
                "Purchase", "Spawn", "Destroy", "Find", "Set", "Get", "Read", "Write",
                "Open", "Close", "Start", "Stop", "Play", "Show", "Hide", "Register",
        }) {
            if (name.find(verb) != std::string_view::npos) {
                score += 45;
                break;
            }
        }
        return score + static_cast<int>(std::min<size_t>(name.size(), 20));
    }

    SemanticCandidate best_call_candidate(uint32_t method_index,
                                          bool propagated = false) const {
        SemanticCandidate best{};
        int best_score = -1;
        const MethodAnalysis &analysis = method_analysis_[method_index];
        const std::vector<uint32_t> &calls = propagated
                                             ? analysis.propagated_calls : analysis.calls;
        for (const uint32_t target : calls) {
            MethodDefinition method{};
            if (target >= profile_.counts.methods || !read_method(target, method)) continue;
            const std::string_view name = metadata_.string(method.name_index);
            const int score = call_semantic_score(name);
            std::string component;
            for (const auto &[prefix, replacement] : {
                    std::pair<std::string_view, std::string_view>{"get_", "Get"},
                    {"set_", "Set"}, {"add_", "Add"}, {"remove_", "Remove"},
            }) {
                if (name.size() > prefix.size() && name.substr(0, prefix.size()) == prefix) {
                    component = std::string(replacement) +
                                pascal_identifier(name.substr(prefix.size()), "Value");
                    break;
                }
            }
            if (component.empty()) component = pascal_identifier(name, "");
            if (component.size() > 48) component.resize(48);
            if (score > best_score ||
                (score == best_score && !component.empty() && component < best.subject)) {
                best_score = score;
                best = {std::move(component), "Calls",
                        propagated ? AliasSource::Interprocedural
                                   : AliasSource::Arm64CallGraph};
            }
        }
        return best;
    }

    std::string field_semantic_subject(uint32_t field_index) const {
        if (field_index >= profile_.counts.fields) return {};
        const SerializationHint &hint = field_serialization_hints_[field_index];
        if (!hint.name.empty()) return hint.name;
        FieldDefinition field{};
        if (!read_field(field_index, field)) return {};
        const std::string_view name = metadata_.string(field.name_index);
        std::string_view backing;
        if (obfuscated_backing_field(name, backing) || is_obfuscated_name(name)) return {};
        return pascal_identifier(name, "");
    }

    SemanticCandidate best_field_candidate(uint32_t method_index,
                                           bool propagated = false) const {
        const MethodAnalysis &analysis = method_analysis_[method_index];
        const std::vector<uint32_t> &written = propagated
                                               ? analysis.propagated_fields_written
                                               : analysis.fields_written;
        const std::vector<uint32_t> &read = propagated
                                            ? analysis.propagated_fields_read
                                            : analysis.fields_read;
        const AliasSource source = propagated ? AliasSource::Interprocedural
                                              : AliasSource::Arm64FieldAccess;
        if (written.size() == 1) {
            const std::string subject = field_semantic_subject(written.front());
            if (!subject.empty()) {
                return {subject, "Writes", source};
            }
        }
        if (read.size() == 1) {
            const std::string subject = field_semantic_subject(read.front());
            if (!subject.empty()) {
                return {subject, "Reads", source};
            }
        }
        return {};
    }

    SemanticCandidate semantic_method_candidate(uint32_t method_index) const {
        if (method_index >= profile_.counts.methods) return {};
        if (!method_member_subjects_[method_index].empty()) {
            std::string prefix = "Uses";
            switch (method_roles_[method_index]) {
                case MethodRole::Getter: prefix = "Get"; break;
                case MethodRole::Setter: prefix = "Set"; break;
                case MethodRole::EventAdd: prefix = "Add"; break;
                case MethodRole::EventRemove: prefix = "Remove"; break;
                case MethodRole::EventRaise: prefix = "Raise"; break;
                default: break;
            }
            return {method_member_subjects_[method_index], prefix,
                    AliasSource::SerializationAttribute};
        }
        if (method_index < method_graph_candidates_.size() &&
            !method_graph_candidates_[method_index].subject.empty()) {
            return method_graph_candidates_[method_index];
        }
        SemanticCandidate candidate = best_string_candidate(method_index);
        if (!candidate.subject.empty()) return candidate;
        candidate = best_call_candidate(method_index);
        if (!candidate.subject.empty()) return candidate;
        candidate = best_field_candidate(method_index);
        if (!candidate.subject.empty()) return candidate;
        candidate = best_call_candidate(method_index, true);
        if (!candidate.subject.empty()) return candidate;
        candidate = best_field_candidate(method_index, true);
        if (!candidate.subject.empty()) return candidate;
        return best_string_candidate(method_index, true);
    }

    std::string method_semantic_stem(uint32_t method_index) const {
        const SemanticCandidate candidate = semantic_method_candidate(method_index);
        if (!candidate.subject.empty()) {
            return candidate.prefix + candidate.subject;
        }
        MethodDefinition method{};
        if (!read_method(method_index, method) || method.return_type < 0 ||
            static_cast<uint32_t>(method.return_type) >= type_count_) {
            return "Method";
        }
        return "Method_" + alias_component(
                const_cast<DumpGenerator *>(this)->type_name(
                        static_cast<uint32_t>(method.return_type)), "Value");
    }

    std::string method_neighborhood_descriptor(uint32_t method_index,
                                               std::string_view matching) const {
        std::ostringstream descriptor;
        descriptor << matching;
        if (method_index >= method_analysis_.size()) return descriptor.str();
        const MethodAnalysis &analysis = method_analysis_[method_index];
        descriptor << "|indirect=" << !analysis.indirect_calls.empty()
                   << "|virtual=" << !analysis.virtual_calls.empty()
                   << "|callback=" << !analysis.callback_targets.empty()
                   << "|interprocedural=" << static_cast<uint32_t>(
                           analysis.interprocedural_depth);
        size_t emitted = 0;
        for (const uint32_t target : analysis.calls) {
            if (emitted++ == 8) break;
            MethodDefinition method{};
            if (!read_method(target, method)) continue;
            descriptor << "|call=" << normalized_structure_name(
                    metadata_.string(method.name_index));
        }
        emitted = 0;
        for (const uint32_t field_index : analysis.fields_read) {
            if (emitted++ == 6) break;
            FieldDefinition field{};
            if (!read_field(field_index, field) || field.type_index < 0) continue;
            descriptor << "|read=" << normalized_structure_name(
                    const_cast<DumpGenerator *>(this)->type_name(
                            static_cast<uint32_t>(field.type_index)));
        }
        emitted = 0;
        for (const uint32_t field_index : analysis.fields_written) {
            if (emitted++ == 6) break;
            FieldDefinition field{};
            if (!read_field(field_index, field) || field.type_index < 0) continue;
            descriptor << "|write=" << normalized_structure_name(
                    const_cast<DumpGenerator *>(this)->type_name(
                            static_cast<uint32_t>(field.type_index)));
        }
        emitted = 0;
        for (const uint32_t literal : analysis.string_literals) {
            if (emitted++ == 4) break;
            std::string component;
            if (string_semantic_score(metadata_.string_literal(literal), component) >= 0) {
                descriptor << "|string=" << component;
            }
        }
        return descriptor.str();
    }

    bool prepare_alias_catalog() {
        type_aliases_.assign(profile_.counts.type_definitions, {});
        field_aliases_.assign(profile_.counts.fields, {});
        method_aliases_.assign(profile_.counts.methods, {});
        property_aliases_.assign(profile_.counts.properties, {});
        event_aliases_.assign(profile_.counts.events, {});
        inherited_method_names_.assign(profile_.counts.methods, {});
        method_roles_.assign(profile_.counts.methods, MethodRole::None);
        method_confidences_.assign(profile_.counts.methods, AliasConfidence::None);
        method_sources_.assign(profile_.counts.methods, AliasSource::None);
        method_assessments_.assign(profile_.counts.methods, {});
        property_confidences_.assign(profile_.counts.properties, AliasConfidence::None);
        property_sources_.assign(profile_.counts.properties, AliasSource::None);
        property_assessments_.assign(profile_.counts.properties, {});
        event_confidences_.assign(profile_.counts.events, AliasConfidence::None);
        event_sources_.assign(profile_.counts.events, AliasSource::None);
        event_assessments_.assign(profile_.counts.events, {});
        type_fingerprints_.assign(profile_.counts.type_definitions, {});
        type_matching_fingerprints_.assign(profile_.counts.type_definitions, {});
        type_neighborhood_fingerprints_.assign(profile_.counts.type_definitions, {});
        field_fingerprints_.assign(profile_.counts.fields, {});
        field_matching_fingerprints_.assign(profile_.counts.fields, {});
        field_neighborhood_fingerprints_.assign(profile_.counts.fields, {});
        property_fingerprints_.assign(profile_.counts.properties, {});
        property_matching_fingerprints_.assign(profile_.counts.properties, {});
        property_neighborhood_fingerprints_.assign(profile_.counts.properties, {});
        event_fingerprints_.assign(profile_.counts.events, {});
        event_matching_fingerprints_.assign(profile_.counts.events, {});
        event_neighborhood_fingerprints_.assign(profile_.counts.events, {});
        method_fingerprints_.assign(profile_.counts.methods, {});
        method_matching_fingerprints_.assign(profile_.counts.methods, {});
        method_neighborhood_fingerprints_.assign(profile_.counts.methods, {});
        type_confidences_.assign(profile_.counts.type_definitions, AliasConfidence::None);
        type_sources_.assign(profile_.counts.type_definitions, AliasSource::None);
        type_assessments_.assign(profile_.counts.type_definitions, {});
        field_confidences_.assign(profile_.counts.fields, AliasConfidence::None);
        field_sources_.assign(profile_.counts.fields, AliasSource::None);
        field_assessments_.assign(profile_.counts.fields, {});
        field_serialization_hints_.assign(profile_.counts.fields, {});
        property_serialization_hints_.assign(profile_.counts.properties, {});
        event_serialization_hints_.assign(profile_.counts.events, {});
        type_serialization_hints_.assign(profile_.counts.type_definitions, {});
        state_machine_links_.assign(profile_.counts.type_definitions, {});
        compiler_generated_types_.assign(profile_.counts.type_definitions, 0);
        compiler_generated_methods_.assign(profile_.counts.methods, 0);
        closure_source_methods_.assign(profile_.counts.type_definitions, -1);
        method_member_subjects_.assign(profile_.counts.methods, {});
        method_graph_candidates_.assign(profile_.counts.methods, {});
        method_graph_scores_.assign(profile_.counts.methods, 0);
        method_analysis_.assign(profile_.counts.methods, {});
        generated_types_by_method_.assign(profile_.counts.methods, {});
        method_pointers_.assign(profile_.counts.methods, 0);
        method_image_indices_.assign(profile_.counts.methods, 0);
        own_instance_fields_.assign(profile_.counts.type_definitions, {});
        previous_alias_count_ = static_cast<uint32_t>(previous_alias_rows_.size());
        migrated_aliases_ = 0;
        version_diff_rows_.clear();

        definition_by_runtime_type_.assign(type_count_, -1);
        for (uint32_t type_index = 0; type_index < profile_.counts.type_definitions; ++type_index) {
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition) ||
                definition.byval_type_index < 0 ||
                static_cast<uint32_t>(definition.byval_type_index) >= type_count_) {
                return false;
            }
            definition_by_runtime_type_[static_cast<uint32_t>(definition.byval_type_index)] =
                    static_cast<int32_t>(type_index);
            if (is_obfuscated_name(metadata_.string(definition.name_index))) {
                type_aliases_[type_index] = type_alias(definition, type_index);
                type_confidences_[type_index] = AliasConfidence::Structural;
                type_sources_[type_index] = AliasSource::MetadataIndex;
            }

            for (uint32_t local = 0; local < definition.field_count; ++local) {
                const uint32_t field_index = static_cast<uint32_t>(definition.field_start) + local;
                FieldDefinition field{};
                if (!read_field(field_index, field) || field.type_index < 0 ||
                    static_cast<uint32_t>(field.type_index) >= type_count_) {
                    return false;
                }
                const RuntimeType runtime = runtime_type(static_cast<uint32_t>(field.type_index));
                if ((runtime.attrs & (kStatic | kFieldLiteral)) == 0) {
                    const int32_t offset = field_offset(type_index, local,
                                                        definition.is_value_type(), false);
                    if (offset >= 0) {
                        own_instance_fields_[type_index].push_back({offset, field_index});
                    }
                }
            }

            for (uint32_t local = 0; local < definition.property_count; ++local) {
                PropertyDefinition property{};
                if (!read_property(static_cast<int64_t>(definition.property_start) + local,
                                   property)) {
                    return false;
                }
                if (property.get >= 0 &&
                    static_cast<uint32_t>(property.get) < definition.method_count) {
                    method_roles_[static_cast<uint32_t>(definition.method_start + property.get)] =
                            MethodRole::Getter;
                }
                if (property.set >= 0 &&
                    static_cast<uint32_t>(property.set) < definition.method_count) {
                    method_roles_[static_cast<uint32_t>(definition.method_start + property.set)] =
                            MethodRole::Setter;
                }
            }
            for (uint32_t local = 0; local < definition.event_count; ++local) {
                EventDefinition event{};
                if (!read_event(static_cast<int64_t>(definition.event_start) + local, event)) {
                    return false;
                }
                for (const auto &[relative, role] : {
                        std::pair<int32_t, MethodRole>{event.add, MethodRole::EventAdd},
                        {event.remove, MethodRole::EventRemove},
                        {event.raise, MethodRole::EventRaise},
                }) {
                    if (relative >= 0 && static_cast<uint32_t>(relative) < definition.method_count) {
                        method_roles_[static_cast<uint32_t>(definition.method_start + relative)] = role;
                    }
                }
            }
        }

        std::vector<uint8_t> ambiguous(profile_.counts.methods, 0);
        constexpr uint32_t kMethodDefinitionUsage = 3;
        constexpr uint32_t kEncodedIndexMask = 0x1FFFFFFF;
        for (uint32_t type_index = 0; type_index < profile_.counts.type_definitions; ++type_index) {
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition)) {
                return false;
            }
            for (uint32_t local_pair = 0;
                 local_pair < definition.interface_offsets_count;
                 ++local_pair) {
                const uint8_t *pair = metadata_.record(
                        kInterfaceOffsets,
                        static_cast<int64_t>(definition.interface_offsets_start) + local_pair, 8);
                if (!pair) {
                    return false;
                }
                const int32_t interface_runtime_index = read_value<int32_t>(pair);
                const int32_t vtable_offset = read_value<int32_t>(pair + 4);
                if (interface_runtime_index < 0 ||
                    static_cast<uint32_t>(interface_runtime_index) >=
                            definition_by_runtime_type_.size() ||
                    vtable_offset < 0) {
                    continue;
                }
                const int32_t interface_type_index =
                        definition_by_runtime_type_[static_cast<uint32_t>(interface_runtime_index)];
                TypeDefinition interface_definition{};
                if (interface_type_index < 0 ||
                    !read_type_definition(interface_type_index, interface_definition)) {
                    continue;
                }
                for (uint32_t local_method = 0;
                     local_method < interface_definition.method_count;
                     ++local_method) {
                    MethodDefinition contract{};
                    const uint32_t contract_index =
                            static_cast<uint32_t>(interface_definition.method_start) + local_method;
                    if (!read_method(contract_index, contract) ||
                        contract.slot == std::numeric_limits<uint16_t>::max()) {
                        continue;
                    }
                    const int64_t local_vtable =
                            static_cast<int64_t>(vtable_offset) + contract.slot;
                    if (local_vtable < 0 ||
                        static_cast<uint64_t>(local_vtable) >= definition.vtable_count) {
                        continue;
                    }
                    const uint8_t *encoded_record = metadata_.record(
                            kVtableMethods,
                            static_cast<int64_t>(definition.vtable_start) + local_vtable, 4);
                    if (!encoded_record) {
                        return false;
                    }
                    const uint32_t encoded = read_value<uint32_t>(encoded_record);
                    if ((encoded >> 29U) != kMethodDefinitionUsage) {
                        continue;
                    }
                    const uint32_t implementation_index =
                            (encoded & kEncodedIndexMask) >> 1U;
                    if (implementation_index >= profile_.counts.methods) {
                        continue;
                    }
                    MethodDefinition implementation{};
                    if (!read_method(implementation_index, implementation)) {
                        return false;
                    }
                    const std::string_view implementation_name =
                            metadata_.string(implementation.name_index);
                    const std::string_view contract_name = metadata_.string(contract.name_index);
                    if (!is_obfuscated_name(implementation_name) ||
                        !accessor_alias_prefix(contract_name).empty()) {
                        continue;
                    }
                    std::string &inherited = inherited_method_names_[implementation_index];
                    if (inherited.empty()) {
                        inherited = contract_name;
                    } else if (inherited != contract_name) {
                        ambiguous[implementation_index] = 1;
                    }
                }
            }
        }
        for (uint32_t index = 0; index < profile_.counts.methods; ++index) {
            if (ambiguous[index]) {
                inherited_method_names_[index].clear();
            }
        }

        if (!prepare_custom_attributes() || !prepare_binary_analysis() ||
            !prepare_compiler_generated_links() || !prepare_event_di_graph() ||
            !prepare_evidence_catalog()) {
            return false;
        }

        std::fill(readable_type_names_.begin(), readable_type_names_.end(), std::string());
        std::fill(readable_nested_type_names_.begin(), readable_nested_type_names_.end(),
                  std::string());
        std::fill(readable_type_name_states_.begin(), readable_type_name_states_.end(), 0);
        std::fill(readable_nested_type_name_states_.begin(),
                  readable_nested_type_name_states_.end(), 0);
        return true;
    }

    bool write_alias_map(const std::string &temporary_path, DumpResult &result) {
        if (!prepare_alias_catalog()) {
            LOGE("Failed preparing readable alias catalog");
            return false;
        }
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);
        output << "kind,index,image,owner,owner_alias,token,rva,original,alias,confidence,source,"
                  "structural_fingerprint,details,confidence_score,evidence_count,evidence,"
                  "matching_fingerprint,neighborhood_fingerprint\n";
        uint32_t aliases = 0;
        std::unordered_map<std::string, uint32_t> type_shape_occurrences;
        const auto type_component = [this](uint32_t runtime_type_index,
                                           std::string_view fallback) {
            return alias_component(type_name(runtime_type_index, false, 0, OutputMode::Readable),
                                   fallback);
        };

        for (uint32_t image_index = 0;
             !failed_ && image_index < metadata_.count(kImages);
             ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) {
                failed_ = true;
                break;
            }
            const std::string image_name(metadata_.string(image.name_index));
            const auto module = modules_.find(image_name);
            if (module == modules_.end()) {
                failed_ = true;
                break;
            }

            for (uint32_t local_type = 0; local_type < image.type_count && !failed_; ++local_type) {
                const uint32_t type_index = static_cast<uint32_t>(image.type_start) + local_type;
                TypeDefinition definition{};
                if (!read_type_definition(type_index, definition) || definition.byval_type_index < 0 ||
                    static_cast<uint32_t>(definition.byval_type_index) >= type_count_) {
                    failed_ = true;
                    break;
                }
                const std::string owner = type_name(static_cast<uint32_t>(definition.byval_type_index));
                const std::string_view raw_type_name = metadata_.string(definition.name_index);
                const std::string parent = definition.parent_index >= 0
                                           ? type_name(static_cast<uint32_t>(definition.parent_index))
                                           : std::string();
                std::ostringstream type_shape;
                type_shape << "type|image=" << image_name
                           << "|flags=" << (definition.flags & 0x0000FFFFU)
                           << "|bitfield=" << definition.bitfield
                           << "|parent=" << normalized_structure_name(parent)
                           << "|generic=" << (definition.generic_container_index >= 0)
                           << "|fields=" << definition.field_count
                           << "|methods=" << definition.method_count
                           << "|properties=" << definition.property_count
                           << "|events=" << definition.event_count
                           << "|interfaces=" << definition.interfaces_count;
                const uint32_t shape_ordinal = type_shape_occurrences[type_shape.str()]++;
                const std::string type_matching_descriptor = type_shape.str();
                const std::string type_descriptor =
                        type_shape.str() + "|ordinal=" + std::to_string(shape_ordinal);
                type_fingerprints_[type_index] = structural_fingerprint(type_descriptor);
                type_matching_fingerprints_[type_index] =
                        structural_fingerprint(type_matching_descriptor);
                std::string type_neighborhood_descriptor = type_matching_descriptor +
                        "|state_machine=" +
                        std::to_string(state_machine_links_[type_index].kind !=
                                       StateMachineKind::None) +
                        "|compiler_generated=" +
                        std::to_string(compiler_generated_types_[type_index] != 0) +
                        "|serialization=" +
                        std::to_string(!type_serialization_hints_[type_index].name.empty());
                if (is_obfuscated_name(raw_type_name)) {
                    std::string details = "base=" + parent + ";namespace=" +
                                          std::string(metadata_.string(definition.namespace_index)) +
                                          ";shape_ordinal=" + std::to_string(shape_ordinal);
                    AliasConfidence confidence = type_confidences_[type_index];
                    AliasSource source = type_sources_[type_index];
                    std::string alias = type_aliases_[type_index];
                    const StateMachineLink &state = state_machine_links_[type_index];
                    if (state.kind != StateMachineKind::None) {
                        const std::string kind = state.kind == StateMachineKind::Async
                                                 ? "AsyncStateMachine_"
                                                 : "IteratorStateMachine_";
                        alias = kind + method_semantic_stem(state.method_index) + "__" +
                                alias_index(type_index);
                        confidence = AliasConfidence::Semantic;
                        source = AliasSource::StateMachineAttribute;
                        details += ";source_method_index=" +
                                   std::to_string(state.method_index);
                    } else if (closure_source_methods_[type_index] >= 0) {
                        alias = "Closure_" + method_semantic_stem(
                                static_cast<uint32_t>(closure_source_methods_[type_index])) +
                                "__" + alias_index(type_index);
                        confidence = AliasConfidence::Semantic;
                        source = AliasSource::CompilerGenerated;
                        details += ";source_method_index=" +
                                   std::to_string(closure_source_methods_[type_index]);
                    } else if (!type_serialization_hints_[type_index].name.empty()) {
                        alias = "SerializedType_" + type_serialization_hints_[type_index].name +
                                "__" + alias_index(type_index);
                        confidence = AliasConfidence::Semantic;
                        source = AliasSource::SerializationAttribute;
                        details += ";serialization_attribute=" +
                                   type_serialization_hints_[type_index].attribute;
                    } else if (compiler_generated_types_[type_index]) {
                        alias = "CompilerGenerated_" + alias_index(type_index);
                        confidence = AliasConfidence::Semantic;
                        source = AliasSource::CompilerGenerated;
                    }
                    type_aliases_[type_index] = write_alias_row(
                            output, "type", type_index, image_name, "", "", definition.token,
                            "-1", raw_type_name, std::move(alias), details, confidence, source,
                            type_descriptor, type_matching_descriptor,
                            type_neighborhood_descriptor);
                    type_confidences_[type_index] = confidence;
                    type_sources_[type_index] = source;
                    ++aliases;
                }
                const std::string owner_alias = type_name(
                        static_cast<uint32_t>(definition.byval_type_index), false, 0,
                        OutputMode::Readable);

                for (uint32_t local = 0; local < definition.field_count; ++local) {
                    const uint32_t field_index = static_cast<uint32_t>(definition.field_start) + local;
                    FieldDefinition field{};
                    if (!read_field(field_index, field) || field.type_index < 0 ||
                        static_cast<uint32_t>(field.type_index) >= type_count_) {
                        failed_ = true;
                        break;
                    }
                    const std::string_view name = metadata_.string(field.name_index);
                    std::string_view backing_subject;
                    const bool backing_field = obfuscated_backing_field(name, backing_subject);
                    if (!is_obfuscated_name(name) && !backing_field) {
                        continue;
                    }
                    const RuntimeType runtime = runtime_type(static_cast<uint32_t>(field.type_index));
                    const std::string field_type = type_name(static_cast<uint32_t>(field.type_index));
                    const bool literal = (runtime.attrs & kFieldLiteral) != 0;
                    const bool is_static = (runtime.attrs & kStatic) != 0;
                    const int32_t offset = literal
                                           ? -1
                                           : field_offset(type_index, local,
                                                          definition.is_value_type(), is_static);
                    std::string alias;
                    AliasConfidence field_confidence = AliasConfidence::Structural;
                    AliasSource field_source = AliasSource::MetadataIndex;
                    int32_t backing_property_index = -1;
                    if (backing_field) {
                        for (uint32_t property_local = 0;
                             property_local < definition.property_count;
                             ++property_local) {
                            PropertyDefinition property{};
                            const uint32_t property_index =
                                    static_cast<uint32_t>(definition.property_start) +
                                    property_local;
                            if (!read_property(property_index, property)) {
                                failed_ = true;
                                break;
                            }
                            if (metadata_.string(property.name_index) != backing_subject) {
                                continue;
                            }
                            std::string inherited_subject;
                            for (const int32_t relative : {property.get, property.set}) {
                                if (relative < 0 ||
                                    static_cast<uint32_t>(relative) >=
                                            definition.method_count) {
                                    continue;
                                }
                                const uint32_t accessor_index = static_cast<uint32_t>(
                                        definition.method_start + relative);
                                inherited_subject = accessor_subject(
                                        inherited_method_names_[accessor_index]);
                                if (!inherited_subject.empty()) {
                                    break;
                                }
                            }
                            const bool inherited = !inherited_subject.empty();
                            const SerializationHint &property_serialization =
                                    property_serialization_hints_[property_index];
                            const std::string property_alias =
                                    !property_serialization.name.empty()
                                    ? "Serialized_" + property_serialization.name + "__" +
                                      alias_index(property_index)
                                    : (inherited
                                       ? inherited_subject + "__" + alias_index(property_index)
                                       : "Property_" +
                                         type_component(static_cast<uint32_t>(field.type_index),
                                                        "Value") +
                                         "__" + alias_index(property_index));
                            alias = property_alias + "__BackingField";
                            field_confidence = !property_serialization.name.empty()
                                               ? AliasConfidence::Semantic
                                               : (inherited ? AliasConfidence::Inherited
                                                            : AliasConfidence::Guess);
                            field_source = !property_serialization.name.empty()
                                           ? AliasSource::SerializationAttribute
                                           : (inherited ? AliasSource::InterfaceVtable
                                                        : AliasSource::MetadataAccessor);
                            backing_property_index = static_cast<int32_t>(property_index);
                            break;
                        }
                        if (failed_) {
                            break;
                        }
                    }
                    if (alias.empty()) {
                        alias = "Field_" +
                                type_component(static_cast<uint32_t>(field.type_index), "Value") +
                                "__" + alias_index(field_index);
                    }
                    std::string details = "type=" + field_type + ";static=" +
                                          (is_static ? "true" : "false") + ";offset=" +
                                          (offset < 0 ? "-1" : hex_value(offset));
                    if (backing_property_index >= 0) {
                        details += ";backing_property_index=" +
                                   std::to_string(backing_property_index);
                    }
                    const SerializationHint &serialization =
                            field_serialization_hints_[field_index];
                    if (!serialization.name.empty()) {
                        alias = "Serialized_" + serialization.name + "__" +
                                alias_index(field_index);
                        if (backing_field) alias += "__BackingField";
                        field_confidence = AliasConfidence::Semantic;
                        field_source = AliasSource::SerializationAttribute;
                        details += ";serialization_attribute=" + serialization.attribute +
                                   ";serialization_name=" + serialization.name;
                    }
                    const std::string descriptor = type_fingerprints_[type_index] +
                                                   "|field|local=" + std::to_string(local) +
                                                   "|type=" +
                                                   normalized_structure_name(field_type) +
                                                   "|attrs=" +
                                                   std::to_string(runtime.attrs) + "|offset=" +
                                                   std::to_string(offset);
                    const std::string matching_descriptor =
                            type_matching_fingerprints_[type_index] + "|field|type=" +
                            normalized_structure_name(field_type) + "|attrs=" +
                            std::to_string(runtime.attrs);
                    const std::string neighborhood_descriptor = matching_descriptor +
                            "|offset=" + std::to_string(offset) + "|reads=" +
                            std::to_string(field_read_reference_counts_[field_index]) +
                            "|writes=" +
                            std::to_string(field_write_reference_counts_[field_index]) +
                            "|serialization=" +
                            std::to_string(!serialization.name.empty());
                    field_aliases_[field_index] = write_alias_row(
                            output, "field", field_index, image_name, owner, owner_alias,
                            field.token, "-1", name, std::move(alias), details,
                            field_confidence, field_source, descriptor, matching_descriptor,
                            neighborhood_descriptor);
                    field_confidences_[field_index] = field_confidence;
                    field_sources_[field_index] = field_source;
                    ++aliases;
                }

                for (uint32_t local = 0; local < definition.property_count && !failed_; ++local) {
                    const uint32_t property_index =
                            static_cast<uint32_t>(definition.property_start) + local;
                    PropertyDefinition property{};
                    if (!read_property(property_index, property)) {
                        failed_ = true;
                        break;
                    }
                    const std::string_view name = metadata_.string(property.name_index);
                    if (!is_obfuscated_name(name)) {
                        continue;
                    }
                    MethodDefinition accessor{};
                    int32_t property_type = -1;
                    if (property.get >= 0) {
                        if (!read_method(static_cast<int64_t>(definition.method_start) + property.get,
                                         accessor)) {
                            failed_ = true;
                            break;
                        }
                        property_type = accessor.return_type;
                    } else if (property.set >= 0) {
                        if (!read_method(static_cast<int64_t>(definition.method_start) + property.set,
                                         accessor)) {
                            failed_ = true;
                            break;
                        }
                        ParameterDefinition parameter{};
                        if (!read_parameter(accessor.parameter_start, parameter)) {
                            failed_ = true;
                            break;
                        }
                        property_type = parameter.type_index;
                    }
                    if (property_type < 0 || static_cast<uint32_t>(property_type) >= type_count_) {
                        failed_ = true;
                        break;
                    }
                    const std::string value_type = type_name(static_cast<uint32_t>(property_type));
                    std::string inherited_subject;
                    for (const int32_t relative : {property.get, property.set}) {
                        if (relative < 0 ||
                            static_cast<uint32_t>(relative) >= definition.method_count) {
                            continue;
                        }
                        const uint32_t accessor_index =
                                static_cast<uint32_t>(definition.method_start + relative);
                        if (accessor_index < inherited_method_names_.size()) {
                            inherited_subject = accessor_subject(
                                    inherited_method_names_[accessor_index]);
                            if (!inherited_subject.empty()) {
                                break;
                            }
                        }
                    }
                    const bool inherited = !inherited_subject.empty();
                    std::string alias = inherited
                                        ? inherited_subject + "__" +
                                          alias_index(property_index)
                                        : "Property_" +
                                          type_component(
                                                  static_cast<uint32_t>(property_type),
                                                  "Value") +
                                          "__" + alias_index(property_index);
                    property_confidences_[property_index] = inherited
                                                              ? AliasConfidence::Inherited
                                                              : AliasConfidence::Guess;
                    property_sources_[property_index] = inherited
                                                        ? AliasSource::InterfaceVtable
                                                        : AliasSource::MetadataAccessor;
                    std::string details = "type=" + value_type + ";get=" +
                                          std::to_string(property.get) + ";set=" +
                                          std::to_string(property.set);
                    const SerializationHint &serialization =
                            property_serialization_hints_[property_index];
                    if (!serialization.name.empty()) {
                        alias = "Serialized_" + serialization.name + "__" +
                                alias_index(property_index);
                        property_confidences_[property_index] = AliasConfidence::Semantic;
                        property_sources_[property_index] = AliasSource::SerializationAttribute;
                        details += ";serialization_attribute=" + serialization.attribute +
                                   ";serialization_name=" + serialization.name;
                    }
                    const std::string descriptor = type_fingerprints_[type_index] +
                                                   "|property|local=" + std::to_string(local) +
                                                   "|type=" +
                                                   normalized_structure_name(value_type) +
                                                   "|get=" +
                                                   std::to_string(property.get >= 0) + "|set=" +
                                                   std::to_string(property.set >= 0);
                    const std::string matching_descriptor =
                            type_matching_fingerprints_[type_index] + "|property|type=" +
                            normalized_structure_name(value_type) + "|get=" +
                            std::to_string(property.get >= 0) + "|set=" +
                            std::to_string(property.set >= 0);
                    const std::string neighborhood_descriptor = matching_descriptor +
                            "|serialization=" +
                            std::to_string(!serialization.name.empty());
                    property_aliases_[property_index] = write_alias_row(
                            output, "property", property_index, image_name, owner,
                            owner_alias, property.token, "-1", name, std::move(alias), details,
                            property_confidences_[property_index],
                            property_sources_[property_index], descriptor, matching_descriptor,
                            neighborhood_descriptor);
                    ++aliases;
                }

                for (uint32_t local = 0; local < definition.event_count && !failed_; ++local) {
                    const uint32_t event_index = static_cast<uint32_t>(definition.event_start) + local;
                    EventDefinition event{};
                    if (!read_event(event_index, event) || event.type_index < 0 ||
                        static_cast<uint32_t>(event.type_index) >= type_count_) {
                        failed_ = true;
                        break;
                    }
                    const std::string_view name = metadata_.string(event.name_index);
                    if (!is_obfuscated_name(name)) {
                        continue;
                    }
                    const std::string event_type = type_name(static_cast<uint32_t>(event.type_index));
                    std::string inherited_subject;
                    for (const int32_t relative : {event.add, event.remove, event.raise}) {
                        if (relative < 0 ||
                            static_cast<uint32_t>(relative) >= definition.method_count) {
                            continue;
                        }
                        const uint32_t accessor_index =
                                static_cast<uint32_t>(definition.method_start + relative);
                        if (accessor_index < inherited_method_names_.size()) {
                            inherited_subject = accessor_subject(
                                    inherited_method_names_[accessor_index]);
                            if (!inherited_subject.empty()) {
                                break;
                            }
                        }
                    }
                    const bool inherited = !inherited_subject.empty();
                    std::string alias = inherited
                                        ? inherited_subject + "__" + alias_index(event_index)
                                        : "Event_" +
                                          type_component(
                                                  static_cast<uint32_t>(event.type_index),
                                                  "Handler") +
                                          "__" + alias_index(event_index);
                    event_confidences_[event_index] = inherited
                                                      ? AliasConfidence::Inherited
                                                      : AliasConfidence::Guess;
                    event_sources_[event_index] = inherited
                                                  ? AliasSource::InterfaceVtable
                                                  : AliasSource::MetadataAccessor;
                    std::string details = "type=" + event_type + ";add=" +
                                          std::to_string(event.add) + ";remove=" +
                                          std::to_string(event.remove);
                    const SerializationHint &serialization =
                            event_serialization_hints_[event_index];
                    if (!serialization.name.empty()) {
                        alias = "Serialized_" + serialization.name + "__" +
                                alias_index(event_index);
                        event_confidences_[event_index] = AliasConfidence::Semantic;
                        event_sources_[event_index] = AliasSource::SerializationAttribute;
                        details += ";serialization_attribute=" + serialization.attribute +
                                   ";serialization_name=" + serialization.name;
                    }
                    const std::string descriptor = type_fingerprints_[type_index] +
                                                   "|event|local=" + std::to_string(local) +
                                                   "|type=" +
                                                   normalized_structure_name(event_type);
                    const std::string matching_descriptor =
                            type_matching_fingerprints_[type_index] + "|event|type=" +
                            normalized_structure_name(event_type);
                    const std::string neighborhood_descriptor = matching_descriptor +
                            "|add=" + std::to_string(event.add >= 0) + "|remove=" +
                            std::to_string(event.remove >= 0) + "|serialization=" +
                            std::to_string(!serialization.name.empty());
                    event_aliases_[event_index] = write_alias_row(
                            output, "event", event_index, image_name, owner, owner_alias,
                            event.token, "-1", name, std::move(alias), details,
                            event_confidences_[event_index],
                            event_sources_[event_index], descriptor, matching_descriptor,
                            neighborhood_descriptor);
                    ++aliases;
                }

                for (uint32_t local = 0; local < definition.method_count && !failed_; ++local) {
                    const uint32_t method_index = static_cast<uint32_t>(definition.method_start) + local;
                    MethodDefinition method{};
                    if (!read_method(method_index, method) || method.return_type < 0 ||
                        static_cast<uint32_t>(method.return_type) >= type_count_) {
                        failed_ = true;
                        break;
                    }
                    const std::string_view name = metadata_.string(method.name_index);
                    const std::string return_type = type_name(static_cast<uint32_t>(method.return_type));
                    std::string signature = return_type + " " + std::string(name) + '(';
                    std::string signature_shape = normalized_structure_name(return_type) + '(';
                    std::vector<ParameterDefinition> parameters;
                    parameters.reserve(method.parameter_count);
                    for (uint32_t parameter_index = 0;
                         parameter_index < method.parameter_count;
                         ++parameter_index) {
                        ParameterDefinition parameter{};
                        if (!read_parameter(static_cast<int64_t>(method.parameter_start) +
                                            parameter_index, parameter) ||
                            parameter.type_index < 0 ||
                            static_cast<uint32_t>(parameter.type_index) >= type_count_) {
                            failed_ = true;
                            break;
                        }
                        parameters.push_back(parameter);
                        if (parameter_index) {
                            signature += ", ";
                            signature_shape += ',';
                        }
                        const std::string parameter_type =
                                type_name(static_cast<uint32_t>(parameter.type_index));
                        signature += parameter_type;
                        signature_shape += normalized_structure_name(parameter_type);
                    }
                    signature += ')';
                    signature_shape += ')';
                    if (failed_) {
                        break;
                    }
                    const uintptr_t pointer = method_pointer(module->second, method);
                    const std::string rva = pointer ? hex_value(pointer - base_) : "-1";

                    MethodRole role = method_roles_[method_index];
                    if (role == MethodRole::None) {
                        const std::string prefix = accessor_alias_prefix(name);
                        if (prefix == "Getter") role = MethodRole::Getter;
                        if (prefix == "Setter") role = MethodRole::Setter;
                        if (prefix == "EventAdd") role = MethodRole::EventAdd;
                        if (prefix == "EventRemove") role = MethodRole::EventRemove;
                        if (prefix == "EventRaise") role = MethodRole::EventRaise;
                    }
                    method_roles_[method_index] = role;
                    const char *role_name = "method";
                    switch (role) {
                        case MethodRole::Getter: role_name = "getter"; break;
                        case MethodRole::Setter: role_name = "setter"; break;
                        case MethodRole::EventAdd: role_name = "event_add"; break;
                        case MethodRole::EventRemove: role_name = "event_remove"; break;
                        case MethodRole::EventRaise: role_name = "event_raise"; break;
                        default: break;
                    }
                    const std::string method_descriptor = type_fingerprints_[type_index] +
                                                          "|method|local=" +
                                                          std::to_string(local) + "|signature=" +
                                                          signature_shape + "|flags=" +
                                                          std::to_string(method.flags) + "|slot=" +
                                                          std::to_string(method.slot) + "|role=" +
                                                          role_name;
                    const std::string method_matching_descriptor =
                            type_matching_fingerprints_[type_index] +
                            "|method|signature=" + signature_shape + "|flags=" +
                            std::to_string(method.flags) + "|slot=" +
                            std::to_string(method.slot) + "|role=" + role_name;
                    const std::string method_neighborhood = method_neighborhood_descriptor(
                            method_index, method_matching_descriptor);

                    if (!accessor_alias_prefix(name).empty()) {
                        std::string alias;
                        if (!inherited_method_names_[method_index].empty()) {
                            alias = inherited_member_alias(
                                    inherited_method_names_[method_index], method_index);
                            method_confidences_[method_index] = AliasConfidence::Inherited;
                            method_sources_[method_index] = AliasSource::InterfaceVtable;
                        } else {
                            const SemanticCandidate semantic =
                                    semantic_method_candidate(method_index);
                            const bool lambda_method =
                                    compiler_generated_methods_[method_index] &&
                                    role == MethodRole::None;
                            if (!semantic.subject.empty()) {
                                alias = (lambda_method
                                         ? "Lambda_" : "") +
                                        semantic.prefix + semantic.subject + "__" +
                                        alias_index(method_index);
                                method_confidences_[method_index] = AliasConfidence::Semantic;
                                method_sources_[method_index] = semantic.source;
                            } else {
                                uint32_t subject_type = static_cast<uint32_t>(method.return_type);
                                if (role != MethodRole::Getter && !parameters.empty()) {
                                    subject_type =
                                            static_cast<uint32_t>(parameters.front().type_index);
                                }
                                const std::string subject =
                                        type_component(subject_type, "Value");
                                if (lambda_method) {
                                    alias = "Lambda_" + subject;
                                } else {
                                    switch (role) {
                                        case MethodRole::Getter: alias = "Get" + subject; break;
                                        case MethodRole::Setter: alias = "Set" + subject; break;
                                        case MethodRole::EventAdd: alias = "Add" + subject; break;
                                        case MethodRole::EventRemove: alias = "Remove" + subject; break;
                                        case MethodRole::EventRaise: alias = "Raise" + subject; break;
                                        default: alias = "Method_" + subject; break;
                                    }
                                }
                                alias += "__" + alias_index(method_index);
                                method_confidences_[method_index] =
                                        lambda_method
                                        ? AliasConfidence::Semantic
                                        : (role == MethodRole::None
                                           ? AliasConfidence::Structural
                                           : AliasConfidence::Guess);
                                method_sources_[method_index] =
                                        lambda_method
                                        ? AliasSource::CompilerGenerated
                                        : (role == MethodRole::None
                                           ? AliasSource::MetadataIndex
                                           : AliasSource::MetadataAccessor);
                            }
                        }
                        std::string details = "parameters=" +
                                              std::to_string(method.parameter_count) +
                                              ";role=" + role_name + ";signature=" + signature;
                        if (!inherited_method_names_[method_index].empty()) {
                            details += ";contract=" + inherited_method_names_[method_index];
                        }
                        const MethodAnalysis &analysis = method_analysis_[method_index];
                        details += ";calls=" + std::to_string(analysis.calls.size()) +
                                   ";strings=" +
                                   std::to_string(analysis.string_literals.size() +
                                                  analysis.native_strings.size()) +
                                   ";fields_read=" +
                                   std::to_string(analysis.fields_read.size()) +
                                   ";fields_written=" +
                                   std::to_string(analysis.fields_written.size());
                        method_aliases_[method_index] = write_alias_row(
                                output, "method", method_index, image_name, owner,
                                owner_alias, method.token, rva, name, std::move(alias), details,
                                method_confidences_[method_index],
                                method_sources_[method_index], method_descriptor,
                                method_matching_descriptor, method_neighborhood);
                        ++aliases;
                    }

                    for (uint32_t parameter_index = 0;
                         parameter_index < parameters.size();
                         ++parameter_index) {
                        const ParameterDefinition &parameter = parameters[parameter_index];
                        const std::string_view parameter_name =
                                metadata_.string(parameter.name_index);
                        if (!is_obfuscated_name(parameter_name)) {
                            continue;
                        }
                        const uint32_t global_parameter_index =
                                static_cast<uint32_t>(method.parameter_start) + parameter_index;
                        const std::string parameter_alias =
                                "arg" + std::to_string(parameter_index);
                        const std::string parameter_type =
                                type_name(static_cast<uint32_t>(parameter.type_index));
                        const std::string details = "method_index=" +
                                                    std::to_string(method_index) +
                                                    ";method=" + std::string(name) +
                                                    ";position=" +
                                                    std::to_string(parameter_index) +
                                                    ";type=" + parameter_type;
                        const std::string descriptor = method_descriptor + "|parameter|position=" +
                                                       std::to_string(parameter_index) + "|type=" +
                                                       normalized_structure_name(parameter_type);
                        const std::string matching_descriptor =
                                method_matching_descriptor + "|parameter|position=" +
                                std::to_string(parameter_index) + "|type=" +
                                normalized_structure_name(parameter_type);
                        write_alias_row(output, "parameter", global_parameter_index, image_name,
                                        owner, owner_alias, parameter.token, rva, parameter_name,
                                        parameter_alias, details, AliasConfidence::Exact,
                                        AliasSource::ParameterPosition, descriptor,
                                        matching_descriptor, matching_descriptor);
                        ++aliases;
                    }
                }
            }
        }

        for (uint32_t index = 0;
             !failed_ && index < metadata_.count(kGenericParameters);
             ++index) {
            GenericParameterDefinition parameter{};
            if (!read_generic_parameter(index, parameter)) {
                failed_ = true;
                break;
            }
            const std::string_view original = metadata_.string(parameter.name_index);
            if (!is_obfuscated_name(original)) {
                continue;
            }
            const std::string alias = "T" + std::to_string(parameter.index_in_owner);
            const std::string details = "owner_index=" + std::to_string(parameter.owner_index) +
                                        ";position=" +
                                        std::to_string(parameter.index_in_owner) +
                                        ";constraints=" +
                                        std::to_string(parameter.constraints_count);
            const std::string descriptor = "generic_parameter|owner=" +
                                           std::to_string(parameter.owner_index) +
                                           "|position=" +
                                           std::to_string(parameter.index_in_owner) +
                                           "|flags=" + std::to_string(parameter.flags);
            write_alias_row(output, "generic_parameter", index, "", "", "", 0, "-1",
                            original, alias, details, AliasConfidence::Exact,
                            AliasSource::GenericPosition, descriptor);
            ++aliases;
        }

        for (const PreviousAlias &previous : previous_alias_rows_) {
            if (!previous.seen) {
                version_diff_rows_.push_back({
                        "removed", "none", "0", previous.kind,
                        previous.structural_fingerprint, previous.matching_fingerprint,
                        std::to_string(previous.index), "-1", previous.original, "",
                        previous.alias, "", std::to_string(previous.confidence_score), "0",
                        previous.evidence, ""});
            }
        }
        std::sort(version_diff_rows_.begin(), version_diff_rows_.end(),
                  [](const VersionDiffRow &left, const VersionDiffRow &right) {
                      if (left.fingerprint != right.fingerprint) {
                          return left.fingerprint < right.fingerprint;
                      }
                      return left.status < right.status;
                  });

        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (failed_ || !stream_ok || !closed || aliases == 0) {
            LOGE("Failed generating structural alias map");
            return false;
        }
        result.aliases = aliases;
        result.aliases_size = size;
        result.aliases_sha256 = std::move(digest);
        result.previous_aliases = previous_alias_count_;
        result.migrated_aliases = migrated_aliases_;
        std::fill(readable_type_names_.begin(), readable_type_names_.end(), std::string());
        std::fill(readable_nested_type_names_.begin(), readable_nested_type_names_.end(),
                  std::string());
        std::fill(readable_type_name_states_.begin(), readable_type_name_states_.end(), 0);
        std::fill(readable_nested_type_name_states_.begin(),
                  readable_nested_type_name_states_.end(), 0);
        LOGI("Generated deobfuscation map: %u aliases, %u migrated", aliases,
             migrated_aliases_);
        return true;
    }

    static std::string xref_text(std::string_view value, size_t limit = 120) {
        std::string result;
        result.reserve(std::min(value.size(), limit));
        for (const unsigned char character : value) {
            if (result.size() >= limit) break;
            if (character == '\r' || character == '\n' || character == '\t') {
                if (result.empty() || result.back() != ' ') result += ' ';
            } else if (character >= 0x20U) {
                result += static_cast<char>(character);
            }
        }
        if (value.size() > limit) result += "...";
        return result;
    }

    std::string method_xref_name(uint32_t method_index) const {
        MethodDefinition method{};
        if (method_index >= profile_.counts.methods || !read_method(method_index, method)) {
            return "invalid";
        }
        const std::string_view original = metadata_.string(method.name_index);
        return method_index < method_aliases_.size() && !method_aliases_[method_index].empty()
               ? method_aliases_[method_index] : std::string(original);
    }

    std::string field_xref_name(uint32_t field_index) const {
        FieldDefinition field{};
        if (field_index >= profile_.counts.fields || !read_field(field_index, field)) {
            return "invalid";
        }
        const std::string_view original = metadata_.string(field.name_index);
        return field_index < field_aliases_.size() && !field_aliases_[field_index].empty()
               ? field_aliases_[field_index] : std::string(original);
    }

    std::string method_owner_name(uint32_t method_index) const {
        MethodDefinition method{};
        TypeDefinition owner{};
        if (method_index >= profile_.counts.methods || !read_method(method_index, method) ||
            method.declaring_type >= profile_.counts.type_definitions ||
            !read_type_definition(method.declaring_type, owner) || owner.byval_type_index < 0) {
            return "invalid";
        }
        return const_cast<DumpGenerator *>(this)->type_name(
                static_cast<uint32_t>(owner.byval_type_index), false, 0,
                OutputMode::Readable);
    }

    static std::string json_escape(std::string_view value) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string result;
        result.reserve(value.size() + 8);
        for (const unsigned char character : value) {
            switch (character) {
                case '"': result += "\\\""; break;
                case '\\': result += "\\\\"; break;
                case '\b': result += "\\b"; break;
                case '\f': result += "\\f"; break;
                case '\n': result += "\\n"; break;
                case '\r': result += "\\r"; break;
                case '\t': result += "\\t"; break;
                default:
                    if (character < 0x20U) {
                        result += "\\u00";
                        result += kHex[character >> 4U];
                        result += kHex[character & 0xFU];
                    } else {
                        result += static_cast<char>(character);
                    }
                    break;
            }
        }
        return result;
    }

    static void write_json_string(std::ostream &output, std::string_view value) {
        output << '"' << json_escape(value) << '"';
    }

    bool write_generic_parameters_json(std::ostream &output, int16_t container_index) {
        output << '[';
        if (container_index < 0) {
            output << ']';
            return true;
        }
        const uint8_t *container = metadata_.record(kGenericContainers, container_index, 16);
        if (!container) return false;
        const int32_t count = read_value<int32_t>(container + 4);
        const int32_t start = read_value<int32_t>(container + 12);
        if (count < 0 || count > 64) return false;
        for (int32_t local = 0; local < count; ++local) {
            GenericParameterDefinition parameter{};
            if (!read_generic_parameter(start + local, parameter)) return false;
            if (local) output << ',';
            output << "{\"position\":" << parameter.index_in_owner
                   << ",\"original\":";
            write_json_string(output, metadata_.string(parameter.name_index));
            output << ",\"alias\":";
            write_json_string(output, generic_parameter_display_name(
                    parameter, OutputMode::Readable));
            output << ",\"flags\":" << parameter.flags << ",\"constraints\":[";
            bool first = true;
            if ((parameter.flags & kGenericReferenceType) != 0) {
                write_json_string(output, "class");
                first = false;
            } else if ((parameter.flags & kGenericValueType) != 0) {
                write_json_string(output, "struct");
                first = false;
            }
            for (uint32_t index = 0; index < parameter.constraints_count; ++index) {
                const uint8_t *constraint = metadata_.record(
                        kGenericParameterConstraints,
                        static_cast<int64_t>(parameter.constraints_start) + index, 4);
                if (!constraint) return false;
                const int32_t runtime_index = read_value<int32_t>(constraint);
                if (runtime_index < 0 || static_cast<uint32_t>(runtime_index) >= type_count_) {
                    return false;
                }
                if (!first) output << ',';
                first = false;
                write_json_string(output, type_name(static_cast<uint32_t>(runtime_index),
                                                    false, 0, OutputMode::Readable));
            }
            if ((parameter.flags & kGenericValueType) == 0 &&
                (parameter.flags & kGenericDefaultConstructor) != 0) {
                if (!first) output << ',';
                write_json_string(output, "new()");
            }
            output << "]}";
        }
        output << ']';
        return true;
    }

    void write_method_references_json(std::ostream &output,
                                      const std::vector<uint32_t> &methods,
                                      size_t limit = 32) const {
        output << '[';
        bool first = true;
        size_t emitted = 0;
        for (const uint32_t method_index : methods) {
            if (emitted++ >= limit || method_index >= profile_.counts.methods) break;
            if (!first) output << ',';
            first = false;
            output << "{\"index\":" << method_index << ",\"owner\":";
            write_json_string(output, method_owner_name(method_index));
            output << ",\"name\":";
            write_json_string(output, method_xref_name(method_index));
            output << '}';
        }
        output << ']';
    }

    void write_field_references_json(std::ostream &output,
                                     const std::vector<uint32_t> &fields,
                                     size_t limit = 32) const {
        output << '[';
        bool first = true;
        size_t emitted = 0;
        for (const uint32_t field_index : fields) {
            if (emitted++ >= limit || field_index >= profile_.counts.fields) break;
            if (!first) output << ',';
            first = false;
            output << "{\"index\":" << field_index << ",\"name\":";
            write_json_string(output, field_xref_name(field_index));
            output << '}';
        }
        output << ']';
    }

    std::string arm64_code_fingerprint(uint32_t method_index) const {
        if (method_index >= method_pointers_.size() ||
            method_index >= method_analysis_.size()) return {};
        const uintptr_t pointer = method_pointers_[method_index];
        if (!pointer) return {};
        const std::vector<uint32_t> &offsets = method_analysis_[method_index].instruction_offsets;
        if (offsets.empty()) return {};
        std::vector<uint32_t> normalized;
        normalized.reserve(offsets.size());
        for (const uint32_t offset : offsets) {
            const uintptr_t pc = pointer + offset;
            if (!address_valid(pc, sizeof(uint32_t))) return {};
            uint32_t instruction = read_value<uint32_t>(reinterpret_cast<const void *>(pc));
            if ((instruction & 0x7C000000U) == 0x14000000U) {
                instruction &= 0xFC000000U;
            } else if ((instruction & 0x9F000000U) == 0x90000000U ||
                       (instruction & 0x9F000000U) == 0x10000000U) {
                instruction &= 0x9F00001FU;
            } else if ((instruction & 0x3B000000U) == 0x18000000U) {
                instruction &= 0xFF00001FU;
            } else if ((instruction & 0xFF000010U) == 0x54000000U) {
                instruction &= 0xFF00001FU;
            } else if ((instruction & 0x7E000000U) == 0x34000000U) {
                instruction &= 0xFF00001FU;
            } else if ((instruction & 0x7E000000U) == 0x36000000U) {
                instruction &= 0xFFF8001FU;
            }
            normalized.push_back(instruction);
        }
        if (normalized.empty()) return {};
        const std::string digest = sha256(
                reinterpret_cast<const uint8_t *>(normalized.data()),
                normalized.size() * sizeof(uint32_t));
        return "so2code:" + digest.substr(0, 24);
    }

    bool write_ai_override_status(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) return false;
        std::ostream output(&buffer);
        output << "line,kind,structural_fingerprint,alias,status,reason,details\n";
        uint32_t applied = 0;
        uint32_t rejected = 0;
        uint32_t unmatched = 0;
        for (AiOverrideRow &row : ai_override_rows_) {
            if (row.status == "pending") {
                row.status = "unmatched";
                row.details = "fingerprint_not_found";
            }
            applied += row.status == "applied";
            rejected += row.status == "rejected";
            unmatched += row.status == "unmatched";
            output << row.line << ',' << csv_escape(row.kind) << ','
                   << csv_escape(row.fingerprint) << ',' << csv_escape(row.alias) << ','
                   << csv_escape(row.status) << ',' << csv_escape(row.reason) << ','
                   << csv_escape(row.details) << '\n';
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || size == 0) return false;
        result.ai_overrides_total = static_cast<uint32_t>(ai_override_rows_.size());
        result.ai_overrides_applied = applied;
        result.ai_overrides_rejected = rejected;
        result.ai_overrides_unmatched = unmatched;
        result.ai_overrides_status_size = size;
        result.ai_overrides_status_sha256 = std::move(digest);
        return true;
    }

    bool write_ai_context(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) return false;
        std::ostream output(&buffer);
        uint32_t records = 0;
        const auto assessment_fields = [&output](const AliasAssessment &assessment) {
            output << ",\"confidence_score\":" << assessment.score
                   << ",\"evidence\":";
            write_json_string(output, assessment.evidence);
        };

        for (uint32_t image_index = 0; image_index < metadata_.count(kImages); ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) return false;
            const std::string image_name(metadata_.string(image.name_index));
            for (uint32_t local_type = 0; local_type < image.type_count; ++local_type) {
                const uint32_t type_index = static_cast<uint32_t>(image.type_start) + local_type;
                TypeDefinition definition{};
                if (!read_type_definition(type_index, definition) ||
                    definition.byval_type_index < 0) return false;
                const uint32_t owner_runtime_type =
                        static_cast<uint32_t>(definition.byval_type_index);
                const std::string owner_original = type_name(owner_runtime_type);
                const std::string owner_alias = type_name(owner_runtime_type, false, 0,
                                                          OutputMode::Readable);
                if (!type_aliases_[type_index].empty()) {
                    output << "{\"schema\":\"so2.ai-context.v1\",\"kind\":\"type\","
                              "\"index\":" << type_index << ",\"structural_fingerprint\":";
                    write_json_string(output, type_fingerprints_[type_index]);
                    output << ",\"matching_fingerprint\":";
                    write_json_string(output, type_matching_fingerprints_[type_index]);
                    output << ",\"neighborhood_fingerprint\":";
                    write_json_string(output, type_neighborhood_fingerprints_[type_index]);
                    output << ",\"image\":";
                    write_json_string(output, image_name);
                    output << ",\"namespace\":";
                    write_json_string(output, metadata_.string(definition.namespace_index));
                    output << ",\"original\":";
                    write_json_string(output, metadata_.string(definition.name_index));
                    output << ",\"alias\":";
                    write_json_string(output, type_aliases_[type_index]);
                    assessment_fields(type_assessments_[type_index]);
                    output << ",\"flags\":" << definition.flags
                           << ",\"generic_container_index\":"
                           << definition.generic_container_index
                           << ",\"generic_parameters\":";
                    if (!write_generic_parameters_json(output,
                                                       definition.generic_container_index)) {
                        return false;
                    }
                    output
                           << ",\"compiler_generated\":"
                           << (compiler_generated_types_[type_index] ? "true" : "false")
                           << ",\"state_machine_source_method_index\":"
                           << (state_machine_links_[type_index].kind != StateMachineKind::None
                               ? static_cast<int64_t>(state_machine_links_[type_index].method_index)
                               : -1)
                           << ",\"closure_source_method_index\":"
                           << closure_source_methods_[type_index]
                           << ",\"shape\":{\"fields\":" << definition.field_count
                           << ",\"methods\":" << definition.method_count
                           << ",\"properties\":" << definition.property_count
                           << ",\"events\":" << definition.event_count
                           << ",\"interfaces\":" << definition.interfaces_count << '}';
                    output << ",\"parent_original\":";
                    write_json_string(output, definition.parent_index >= 0
                                              ? type_name(static_cast<uint32_t>(definition.parent_index))
                                              : std::string());
                    output << ",\"parent_alias\":";
                    write_json_string(output, definition.parent_index >= 0
                                              ? type_name(static_cast<uint32_t>(definition.parent_index),
                                                          false, 0, OutputMode::Readable)
                                              : std::string());
                    output << ",\"interfaces\":[";
                    bool first_interface = true;
                    for (uint32_t local = 0; local < definition.interfaces_count; ++local) {
                        const uint8_t *record = metadata_.record(
                                kInterfaces,
                                static_cast<int64_t>(definition.interfaces_start) + local, 4);
                        if (!record) return false;
                        const int32_t interface_runtime = read_value<int32_t>(record);
                        if (interface_runtime < 0 ||
                            static_cast<uint32_t>(interface_runtime) >= type_count_) continue;
                        if (!first_interface) output << ',';
                        first_interface = false;
                        output << "{\"runtime_type_index\":" << interface_runtime
                               << ",\"original\":";
                        write_json_string(output, type_name(
                                static_cast<uint32_t>(interface_runtime)));
                        output << ",\"alias\":";
                        write_json_string(output, type_name(
                                static_cast<uint32_t>(interface_runtime), false, 0,
                                OutputMode::Readable));
                        output << '}';
                    }
                    output << "]}\n";
                    ++records;
                }

                for (uint32_t local = 0; local < definition.field_count; ++local) {
                    const uint32_t field_index = static_cast<uint32_t>(definition.field_start) + local;
                    if (field_index >= field_aliases_.size() || field_aliases_[field_index].empty()) {
                        continue;
                    }
                    FieldDefinition field{};
                    if (!read_field(field_index, field) || field.type_index < 0) return false;
                    const RuntimeType field_runtime = runtime_type(
                            static_cast<uint32_t>(field.type_index));
                    const bool is_static = (field_runtime.attrs & kStatic) != 0;
                    const bool literal = (field_runtime.attrs & kFieldLiteral) != 0;
                    const int32_t offset = literal
                                           ? -1
                                           : field_offset(type_index, local,
                                                          definition.is_value_type(), is_static);
                    int32_t backing_property_index = -1;
                    std::string_view backing_subject;
                    if (obfuscated_backing_field(metadata_.string(field.name_index),
                                                 backing_subject)) {
                        for (uint32_t property_local = 0;
                             property_local < definition.property_count; ++property_local) {
                            PropertyDefinition property{};
                            const uint32_t candidate =
                                    static_cast<uint32_t>(definition.property_start) +
                                    property_local;
                            if (!read_property(candidate, property)) return false;
                            if (metadata_.string(property.name_index) == backing_subject) {
                                backing_property_index = static_cast<int32_t>(candidate);
                                break;
                            }
                        }
                    }
                    output << "{\"schema\":\"so2.ai-context.v1\",\"kind\":\"field\","
                              "\"index\":" << field_index << ",\"structural_fingerprint\":";
                    write_json_string(output, field_fingerprints_[field_index]);
                    output << ",\"image\":";
                    write_json_string(output, image_name);
                    output << ",\"owner_original\":";
                    write_json_string(output, owner_original);
                    output << ",\"owner_alias\":";
                    write_json_string(output, owner_alias);
                    output << ",\"original\":";
                    write_json_string(output, metadata_.string(field.name_index));
                    output << ",\"alias\":";
                    write_json_string(output, field_aliases_[field_index]);
                    assessment_fields(field_assessments_[field_index]);
                    output << ",\"type_original\":";
                    write_json_string(output, type_name(static_cast<uint32_t>(field.type_index)));
                    output << ",\"type_alias\":";
                    write_json_string(output, type_name(static_cast<uint32_t>(field.type_index),
                                                        false, 0, OutputMode::Readable));
                    output << ",\"attributes\":" << field_runtime.attrs
                           << ",\"static\":" << (is_static ? "true" : "false")
                           << ",\"offset\":" << offset
                           << ",\"backing_property_index\":" << backing_property_index
                           << ",\"readers\":";
                    write_method_references_json(output, field_readers_[field_index]);
                    output << ",\"writers\":";
                    write_method_references_json(output, field_writers_[field_index]);
                    output << "}\n";
                    ++records;
                }

                for (uint32_t local = 0; local < definition.property_count; ++local) {
                    const uint32_t property_index =
                            static_cast<uint32_t>(definition.property_start) + local;
                    if (property_index >= property_aliases_.size() ||
                        property_aliases_[property_index].empty()) continue;
                    PropertyDefinition property{};
                    if (!read_property(property_index, property)) return false;
                    output << "{\"schema\":\"so2.ai-context.v1\",\"kind\":\"property\","
                              "\"index\":" << property_index << ",\"structural_fingerprint\":";
                    write_json_string(output, property_fingerprints_[property_index]);
                    output << ",\"image\":";
                    write_json_string(output, image_name);
                    output << ",\"owner_original\":";
                    write_json_string(output, owner_original);
                    output << ",\"owner_alias\":";
                    write_json_string(output, owner_alias);
                    output << ",\"original\":";
                    write_json_string(output, metadata_.string(property.name_index));
                    output << ",\"alias\":";
                    write_json_string(output, property_aliases_[property_index]);
                    assessment_fields(property_assessments_[property_index]);
                    output << ",\"getter_method_index\":"
                           << (property.get >= 0
                               ? static_cast<int64_t>(definition.method_start) + property.get : -1)
                           << ",\"setter_method_index\":"
                           << (property.set >= 0
                               ? static_cast<int64_t>(definition.method_start) + property.set : -1)
                           << "}\n";
                    ++records;
                }

                for (uint32_t local = 0; local < definition.event_count; ++local) {
                    const uint32_t event_index = static_cast<uint32_t>(definition.event_start) + local;
                    if (event_index >= event_aliases_.size() || event_aliases_[event_index].empty()) {
                        continue;
                    }
                    EventDefinition event{};
                    if (!read_event(event_index, event) || event.type_index < 0) return false;
                    output << "{\"schema\":\"so2.ai-context.v1\",\"kind\":\"event\","
                              "\"index\":" << event_index << ",\"structural_fingerprint\":";
                    write_json_string(output, event_fingerprints_[event_index]);
                    output << ",\"image\":";
                    write_json_string(output, image_name);
                    output << ",\"owner_original\":";
                    write_json_string(output, owner_original);
                    output << ",\"owner_alias\":";
                    write_json_string(output, owner_alias);
                    output << ",\"original\":";
                    write_json_string(output, metadata_.string(event.name_index));
                    output << ",\"alias\":";
                    write_json_string(output, event_aliases_[event_index]);
                    assessment_fields(event_assessments_[event_index]);
                    output << ",\"type_original\":";
                    write_json_string(output, type_name(static_cast<uint32_t>(event.type_index)));
                    output << ",\"type_alias\":";
                    write_json_string(output, type_name(static_cast<uint32_t>(event.type_index),
                                                        false, 0, OutputMode::Readable));
                    output << ",\"add_method_index\":"
                           << (event.add >= 0
                               ? static_cast<int64_t>(definition.method_start) + event.add : -1)
                           << ",\"remove_method_index\":"
                           << (event.remove >= 0
                               ? static_cast<int64_t>(definition.method_start) + event.remove : -1)
                           << ",\"raise_method_index\":"
                           << (event.raise >= 0
                               ? static_cast<int64_t>(definition.method_start) + event.raise : -1)
                           << "}\n";
                    ++records;
                }

                for (uint32_t local = 0; local < definition.method_count; ++local) {
                    const uint32_t method_index = static_cast<uint32_t>(definition.method_start) + local;
                    if (method_index >= method_aliases_.size() ||
                        method_aliases_[method_index].empty()) continue;
                    MethodDefinition method{};
                    if (!read_method(method_index, method) || method.return_type < 0) return false;
                    const MethodAnalysis &analysis = method_analysis_[method_index];
                    const uintptr_t pointer = method_pointers_[method_index];
                    output << "{\"schema\":\"so2.ai-context.v1\",\"kind\":\"method\","
                              "\"index\":" << method_index << ",\"structural_fingerprint\":";
                    write_json_string(output, method_fingerprints_[method_index]);
                    output << ",\"matching_fingerprint\":";
                    write_json_string(output, method_matching_fingerprints_[method_index]);
                    output << ",\"neighborhood_fingerprint\":";
                    write_json_string(output, method_neighborhood_fingerprints_[method_index]);
                    output << ",\"code_fingerprint\":";
                    write_json_string(output, arm64_code_fingerprint(method_index));
                    output << ",\"image\":";
                    write_json_string(output, image_name);
                    output << ",\"owner_original\":";
                    write_json_string(output, owner_original);
                    output << ",\"owner_alias\":";
                    write_json_string(output, owner_alias);
                    output << ",\"original\":";
                    write_json_string(output, metadata_.string(method.name_index));
                    output << ",\"alias\":";
                    write_json_string(output, method_aliases_[method_index]);
                    assessment_fields(method_assessments_[method_index]);
                    output << ",\"rva\":";
                    write_json_string(output, pointer ? hex_value(pointer - base_) : "-1");
                    output << ",\"return_type_original\":";
                    write_json_string(output, type_name(static_cast<uint32_t>(method.return_type)));
                    output << ",\"return_type_alias\":";
                    write_json_string(output, type_name(static_cast<uint32_t>(method.return_type),
                                                        false, 0, OutputMode::Readable));
                    output << ",\"flags\":" << method.flags << ",\"slot\":" << method.slot
                           << ",\"role\":";
                    switch (method_roles_[method_index]) {
                        case MethodRole::Getter: write_json_string(output, "getter"); break;
                        case MethodRole::Setter: write_json_string(output, "setter"); break;
                        case MethodRole::EventAdd: write_json_string(output, "event_add"); break;
                        case MethodRole::EventRemove: write_json_string(output, "event_remove"); break;
                        case MethodRole::EventRaise: write_json_string(output, "event_raise"); break;
                        default: write_json_string(output, "method"); break;
                    }
                    output
                           << ",\"generic_container_index\":"
                           << method.generic_container_index
                           << ",\"generic_parameters\":";
                    if (!write_generic_parameters_json(output,
                                                       method.generic_container_index)) {
                        return false;
                    }
                    output << ",\"parameters\":[";
                    for (uint32_t parameter_local = 0;
                         parameter_local < method.parameter_count; ++parameter_local) {
                        ParameterDefinition parameter{};
                        if (!read_parameter(static_cast<int64_t>(method.parameter_start) +
                                            parameter_local, parameter) ||
                            parameter.type_index < 0) return false;
                        if (parameter_local) output << ',';
                        output << "{\"position\":" << parameter_local << ",\"name\":";
                        const std::string_view parameter_name =
                                metadata_.string(parameter.name_index);
                        write_json_string(output, is_obfuscated_name(parameter_name)
                                                  ? "arg" + std::to_string(parameter_local)
                                                  : std::string(parameter_name));
                        output << ",\"type_original\":";
                        write_json_string(output, type_name(
                                static_cast<uint32_t>(parameter.type_index)));
                        output << ",\"type_alias\":";
                        write_json_string(output, type_name(
                                static_cast<uint32_t>(parameter.type_index), false, 0,
                                OutputMode::Readable));
                        output << '}';
                    }
                    output << "],\"callers\":";
                    write_method_references_json(output, method_callers_[method_index]);
                    output << ",\"calls\":";
                    write_method_references_json(output, analysis.calls);
                    output << ",\"indirect_calls\":";
                    write_method_references_json(output, analysis.indirect_calls);
                    output << ",\"virtual_calls\":";
                    write_method_references_json(output, analysis.virtual_calls);
                    output << ",\"callback_targets\":";
                    write_method_references_json(output, analysis.callback_targets);
                    output << ",\"propagated_calls\":";
                    write_method_references_json(output, analysis.propagated_calls);
                    output << ",\"fields_read\":";
                    write_field_references_json(output, analysis.fields_read);
                    output << ",\"fields_written\":";
                    write_field_references_json(output, analysis.fields_written);
                    output << ",\"strings\":[";
                    bool first_string = true;
                    size_t strings_emitted = 0;
                    for (const uint32_t literal : analysis.string_literals) {
                        if (strings_emitted++ >= 24) break;
                        if (!first_string) output << ',';
                        first_string = false;
                        write_json_string(output, xref_text(metadata_.string_literal(literal), 240));
                    }
                    for (const std::string &native : analysis.native_strings) {
                        if (strings_emitted++ >= 24) break;
                        if (!first_string) output << ',';
                        first_string = false;
                        write_json_string(output, xref_text(native, 240));
                    }
                    output << "],\"cfg\":{\"instructions\":" << analysis.instruction_count
                           << ",\"basic_blocks\":" << analysis.basic_block_count
                           << ",\"branches\":" << analysis.branch_count
                           << ",\"conditional_branches\":"
                           << analysis.conditional_branch_count
                           << ",\"unresolved_indirect_calls\":"
                           << analysis.unresolved_indirect_calls << '}';
                    output << ",\"shared_native_methods\":";
                    if (pointer) {
                        const auto shared = methods_by_pointer_.find(pointer);
                        if (shared != methods_by_pointer_.end()) {
                            write_method_references_json(output, shared->second, 64);
                        } else {
                            output << "[]";
                        }
                    } else {
                        output << "[]";
                    }
                    output << ",\"event_di_edges\":[";
                    bool first_edge = true;
                    if (method_index < method_event_di_edges_.size()) {
                        for (const uint32_t edge_index : method_event_di_edges_[method_index]) {
                            if (edge_index >= event_di_edges_.size()) continue;
                            const EventDiEdge &edge = event_di_edges_[edge_index];
                            if (!first_edge) output << ',';
                            first_edge = false;
                            output << "{\"relation\":";
                            write_json_string(output, edge.relation);
                            output << ",\"source_method_index\":" << edge.source_method
                                   << ",\"callee_method_index\":" << edge.callee_method
                                   << ",\"target_method_index\":" << edge.target_method
                                   << ",\"subject\":";
                            write_json_string(output, edge.subject);
                            output << ",\"confidence_score\":" << edge.confidence_score << '}';
                        }
                    }
                    output << "]}\n";
                    ++records;
                }
            }
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || failed_ || records == 0) return false;
        result.ai_context_records = records;
        result.ai_context_size = size;
        result.ai_context_sha256 = std::move(digest);
        LOGI("Generated AI context: %u JSONL records", records);
        return true;
    }

    static bool json_identity_string(std::string_view line, std::string_view field,
                                     std::string &value) {
        const std::string marker = "\"" + std::string(field) + "\":\"";
        const size_t start = line.find(marker);
        if (start == std::string_view::npos) return false;
        const size_t value_start = start + marker.size();
        const size_t end = line.find('"', value_start);
        if (end == std::string_view::npos) return false;
        value.assign(line.substr(value_start, end - value_start));
        return true;
    }

    static bool json_identity_index(std::string_view line, uint32_t &value) {
        constexpr std::string_view marker = "\"index\":";
        const size_t start = line.find(marker);
        if (start == std::string_view::npos) return false;
        size_t position = start + marker.size();
        uint64_t parsed = 0;
        const size_t first = position;
        while (position < line.size() && line[position] >= '0' && line[position] <= '9') {
            parsed = parsed * 10U + static_cast<uint64_t>(line[position] - '0');
            if (parsed > std::numeric_limits<uint32_t>::max()) return false;
            ++position;
        }
        if (position == first) return false;
        value = static_cast<uint32_t>(parsed);
        return true;
    }

    bool write_ai_context_index(const std::string &context_path,
                                const std::string &temporary_path,
                                DumpResult &result) {
        std::ifstream context(context_path, std::ios::binary);
        if (!context) return false;
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) return false;
        std::ostream output(&buffer);
        output << "schema,kind,index,structural_fingerprint,offset,length\n";
        std::string line;
        uint64_t offset = 0;
        uint32_t records = 0;
        while (std::getline(context, line)) {
            std::string kind;
            std::string fingerprint;
            uint32_t index = 0;
            if (!json_identity_string(line, "kind", kind) ||
                !json_identity_string(line, "structural_fingerprint", fingerprint) ||
                !json_identity_index(line, index) ||
                fingerprint.size() != 28 || !fingerprint.starts_with("so2:")) {
                LOGE("Cannot index AI context record %u", records + 1);
                return false;
            }
            const uint64_t length = static_cast<uint64_t>(line.size()) + 1U;
            output << "so2.ai-context-index.v1," << csv_escape(kind) << ',' << index << ','
                   << csv_escape(fingerprint) << ',' << offset << ',' << length << '\n';
            if (offset > std::numeric_limits<uint64_t>::max() - length) return false;
            offset += length;
            ++records;
        }
        if (!context.eof() || records != result.ai_context_records ||
            offset != result.ai_context_size) {
            LOGE("AI context index mismatch: records=%u/%u size=%llu/%llu", records,
                 result.ai_context_records, static_cast<unsigned long long>(offset),
                 static_cast<unsigned long long>(result.ai_context_size));
            return false;
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || size == 0) return false;
        result.ai_context_index_records = records;
        result.ai_context_index_size = size;
        result.ai_context_index_sha256 = std::move(digest);
        LOGI("Generated AI context byte index: %u records", records);
        return true;
    }

    bool write_semantic_xrefs(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);
        output << "kind,index,image,owner,symbol,symbol_alias,rva,relation,call_count,calls,"
                  "indirect_call_count,indirect_calls,virtual_call_count,virtual_calls,"
                  "callback_target_count,callback_targets,unresolved_indirect_count,"
                  "string_count,string_literals,fields_read_count,fields_read,"
                  "fields_written_count,fields_written,interprocedural_depth,"
                  "propagated_call_count,propagated_calls,details\n";
        uint32_t rows = 0;
        for (uint32_t method_index = 0; method_index < profile_.counts.methods; ++method_index) {
            const MethodAnalysis &analysis = method_analysis_[method_index];
            const size_t string_count = analysis.string_literals.size() +
                                        analysis.native_strings.size();
            MethodDefinition method{};
            if (!read_method(method_index, method) ||
                method.declaring_type >= profile_.counts.type_definitions) {
                return false;
            }
            const std::string_view method_name = metadata_.string(method.name_index);
            if (analysis.calls.empty() && string_count == 0 && analysis.fields_read.empty() &&
                analysis.fields_written.empty() &&
                analysis.callback_targets.empty() && analysis.unresolved_indirect_calls == 0 &&
                analysis.interprocedural_depth == 0 &&
                generated_types_by_method_[method_index].empty() &&
                !(compiler_generated_methods_[method_index] &&
                  is_obfuscated_name(method_name))) {
                continue;
            }
            TypeDefinition owner_definition{};
            if (!read_type_definition(method.declaring_type, owner_definition) ||
                owner_definition.byval_type_index < 0) {
                return false;
            }
            const uint32_t image_index = method_image_indices_[method_index];
            ImageDefinition image{};
            if (!read_image(image_index, image)) return false;
            const std::string owner = type_name(
                    static_cast<uint32_t>(owner_definition.byval_type_index));
            const std::string method_alias = method_xref_name(method_index);

            const auto methods_text = [this](const std::vector<uint32_t> &methods,
                                             size_t maximum = 24) {
                std::string text;
                const size_t limit = std::min(methods.size(), maximum);
                for (size_t index = 0; index < limit; ++index) {
                    if (!text.empty()) text += ';';
                    text += std::to_string(methods[index]) + ':' +
                            method_xref_name(methods[index]);
                }
                return text;
            };
            const std::string calls = methods_text(analysis.calls);
            const std::string indirect_calls = methods_text(analysis.indirect_calls);
            const std::string virtual_calls = methods_text(analysis.virtual_calls);
            const std::string callback_targets = methods_text(analysis.callback_targets);
            const std::string propagated_calls = methods_text(analysis.propagated_calls);
            std::string strings;
            size_t emitted_strings = 0;
            for (const uint32_t literal : analysis.string_literals) {
                if (emitted_strings++ == 16) break;
                if (!strings.empty()) strings += ';';
                strings += std::to_string(literal) + ':' +
                           xref_text(metadata_.string_literal(literal));
            }
            for (const std::string &native : analysis.native_strings) {
                if (emitted_strings++ >= 16) break;
                if (!strings.empty()) strings += ';';
                strings += "native:" + xref_text(native);
            }
            const auto fields_text = [this](const std::vector<uint32_t> &fields) {
                std::string text;
                const size_t limit = std::min<size_t>(fields.size(), 24);
                for (size_t index = 0; index < limit; ++index) {
                    if (!text.empty()) text += ';';
                    text += std::to_string(fields[index]) + ':' +
                            field_xref_name(fields[index]);
                }
                return text;
            };

            std::string relation = !analysis.virtual_calls.empty()
                                   ? "arm64_virtual_dispatch"
                                   : (!analysis.indirect_calls.empty()
                                      ? "arm64_indirect_call" : "arm64_analysis");
            std::string details;
            if (compiler_generated_methods_[method_index]) {
                details = "compiler_generated=true";
            }
            if (!generated_types_by_method_[method_index].empty()) {
                if (!details.empty()) details += ';';
                details += "generated_types=";
                bool first = true;
                for (const uint32_t type_index : generated_types_by_method_[method_index]) {
                    TypeDefinition generated{};
                    if (!read_type_definition(type_index, generated)) return false;
                    if (!first) details += '|';
                    first = false;
                    details += std::to_string(type_index) + ':' +
                               std::string(metadata_.string(generated.name_index));
                }
                relation = analysis.calls.empty() && string_count == 0 &&
                           analysis.fields_read.empty() && analysis.fields_written.empty()
                           ? "generated_relationship" : "arm64_and_generated";
            }
            if (analysis.interprocedural_depth != 0) {
                if (!details.empty()) details += ';';
                details += "propagated_strings=" +
                           std::to_string(analysis.propagated_string_literals.size() +
                                          analysis.propagated_native_strings.size()) +
                           ";propagated_fields_read=" +
                           std::to_string(analysis.propagated_fields_read.size()) +
                           ";propagated_fields_written=" +
                           std::to_string(analysis.propagated_fields_written.size());
                if (analysis.calls.empty() && string_count == 0 &&
                    analysis.fields_read.empty() && analysis.fields_written.empty()) {
                    relation = "interprocedural";
                }
            }

            output << csv_escape("method") << ',' << method_index << ','
                   << csv_escape(metadata_.string(image.name_index)) << ','
                   << csv_escape(owner) << ','
                   << csv_escape(method_name) << ','
                   << csv_escape(method_alias) << ','
                   << csv_escape(method_pointers_[method_index]
                                 ? hex_value(method_pointers_[method_index] - base_) : "-1") << ','
                   << csv_escape(relation) << ',' << analysis.calls.size() << ','
                   << csv_escape(calls) << ','
                   << analysis.indirect_calls.size() << ',' << csv_escape(indirect_calls) << ','
                   << analysis.virtual_calls.size() << ',' << csv_escape(virtual_calls) << ','
                   << analysis.callback_targets.size() << ',' << csv_escape(callback_targets) << ','
                   << analysis.unresolved_indirect_calls << ',' << string_count << ','
                   << csv_escape(strings) << ','
                   << analysis.fields_read.size() << ','
                   << csv_escape(fields_text(analysis.fields_read)) << ','
                   << analysis.fields_written.size() << ','
                   << csv_escape(fields_text(analysis.fields_written)) << ','
                   << static_cast<uint32_t>(analysis.interprocedural_depth) << ','
                   << analysis.propagated_calls.size() << ','
                   << csv_escape(propagated_calls) << ','
                   << csv_escape(details) << '\n';
            ++rows;
        }

        const auto write_symbol_row = [&output, &rows](
                std::string_view kind, uint32_t index, std::string_view image,
                std::string_view owner, std::string_view symbol,
                std::string_view alias, std::string_view relation,
                std::string_view details) {
            output << csv_escape(kind) << ',' << index << ',' << csv_escape(image) << ','
                   << csv_escape(owner) << ',' << csv_escape(symbol) << ','
                   << csv_escape(alias) << ',' << csv_escape("-1") << ','
                   << csv_escape(relation)
                   << ",0,\"\",0,\"\",0,\"\",0,\"\",0,0,\"\",0,\"\",0,\"\","
                      "0,0,\"\","
                   << csv_escape(details) << '\n';
            ++rows;
        };

        for (uint32_t image_index = 0; image_index < metadata_.count(kImages); ++image_index) {
            ImageDefinition image{};
            if (!read_image(image_index, image)) return false;
            const std::string image_name(metadata_.string(image.name_index));
            for (uint32_t local_type = 0; local_type < image.type_count; ++local_type) {
                const uint32_t type_index = static_cast<uint32_t>(image.type_start) + local_type;
                TypeDefinition definition{};
                if (!read_type_definition(type_index, definition) ||
                    definition.byval_type_index < 0) return false;
                const std::string owner = type_name(
                        static_cast<uint32_t>(definition.byval_type_index));
                const std::string_view type_symbol = metadata_.string(definition.name_index);
                const std::string type_alias_value =
                        !type_aliases_[type_index].empty() ? type_aliases_[type_index]
                                                          : std::string(type_symbol);
                std::string type_relation;
                std::string type_details;
                const StateMachineLink &state = state_machine_links_[type_index];
                if (state.kind != StateMachineKind::None) {
                    type_relation = state.kind == StateMachineKind::Async
                                    ? "async_state_machine" : "iterator_state_machine";
                    type_details = "source_method_index=" + std::to_string(state.method_index) +
                                   ";source_method=" + method_xref_name(state.method_index);
                } else if (closure_source_methods_[type_index] >= 0) {
                    type_relation = "closure";
                    type_details = "source_method_index=" +
                                   std::to_string(closure_source_methods_[type_index]) +
                                   ";source_method=" + method_xref_name(
                                           static_cast<uint32_t>(
                                                   closure_source_methods_[type_index]));
                }
                const SerializationHint &type_serialization =
                        type_serialization_hints_[type_index];
                if (!type_serialization.name.empty()) {
                    if (!type_relation.empty()) type_relation += "+serialization";
                    else type_relation = "serialization";
                    if (!type_details.empty()) type_details += ';';
                    type_details += "attribute=" + type_serialization.attribute +
                                    ";name=" + type_serialization.name;
                }
                if (!type_relation.empty()) {
                    write_symbol_row("type", type_index, image_name, "", type_symbol,
                                     type_alias_value, type_relation, type_details);
                }

                for (uint32_t local = 0; local < definition.field_count; ++local) {
                    const uint32_t field_index =
                            static_cast<uint32_t>(definition.field_start) + local;
                    const SerializationHint &hint = field_serialization_hints_[field_index];
                    if (hint.name.empty()) continue;
                    FieldDefinition field{};
                    if (!read_field(field_index, field)) return false;
                    write_symbol_row(
                            "field", field_index, image_name, owner,
                            metadata_.string(field.name_index), field_xref_name(field_index),
                            "serialization", "attribute=" + hint.attribute + ";name=" + hint.name);
                }
                for (uint32_t local = 0; local < definition.property_count; ++local) {
                    const uint32_t property_index =
                            static_cast<uint32_t>(definition.property_start) + local;
                    const SerializationHint &hint =
                            property_serialization_hints_[property_index];
                    if (hint.name.empty()) continue;
                    PropertyDefinition property{};
                    if (!read_property(property_index, property)) return false;
                    const std::string alias = !property_aliases_[property_index].empty()
                                              ? property_aliases_[property_index]
                                              : std::string(metadata_.string(property.name_index));
                    write_symbol_row(
                            "property", property_index, image_name, owner,
                            metadata_.string(property.name_index), alias, "serialization",
                            "attribute=" + hint.attribute + ";name=" + hint.name);
                }
                for (uint32_t local = 0; local < definition.event_count; ++local) {
                    const uint32_t event_index =
                            static_cast<uint32_t>(definition.event_start) + local;
                    const SerializationHint &hint = event_serialization_hints_[event_index];
                    if (hint.name.empty()) continue;
                    EventDefinition event{};
                    if (!read_event(event_index, event)) return false;
                    const std::string alias = !event_aliases_[event_index].empty()
                                              ? event_aliases_[event_index]
                                              : std::string(metadata_.string(event.name_index));
                    write_symbol_row(
                            "event", event_index, image_name, owner,
                            metadata_.string(event.name_index), alias, "serialization",
                            "attribute=" + hint.attribute + ";name=" + hint.name);
                }
            }
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || rows == 0) {
            LOGE("Failed generating semantic xrefs");
            return false;
        }
        result.semantic_xrefs = rows;
        result.semantic_xrefs_size = size;
        result.semantic_xrefs_sha256 = std::move(digest);
        LOGI("Generated semantic xrefs: %u rows", rows);
        return true;
    }

    bool write_event_di_graph(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);
        output << "relation,source_method_index,source_method,source_owner,callee_method_index,"
                  "callee_method,callee_owner,target_method_index,target_method,target_owner,"
                  "subject,evidence,confidence_score\n";
        for (const EventDiEdge &edge : event_di_edges_) {
            const bool target_valid = edge.target_method >= 0 &&
                                      static_cast<uint32_t>(edge.target_method) <
                                              profile_.counts.methods;
            output << csv_escape(edge.relation) << ',' << edge.source_method << ','
                   << csv_escape(method_xref_name(edge.source_method)) << ','
                   << csv_escape(method_owner_name(edge.source_method)) << ','
                   << edge.callee_method << ','
                   << csv_escape(method_xref_name(edge.callee_method)) << ','
                   << csv_escape(method_owner_name(edge.callee_method)) << ','
                   << (target_valid ? std::to_string(edge.target_method) : "-1") << ','
                   << csv_escape(target_valid
                                 ? method_xref_name(static_cast<uint32_t>(edge.target_method))
                                 : std::string()) << ','
                   << csv_escape(target_valid
                                 ? method_owner_name(static_cast<uint32_t>(edge.target_method))
                                 : std::string()) << ','
                   << csv_escape(edge.subject) << ',' << csv_escape(edge.evidence) << ','
                   << edge.confidence_score << '\n';
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || event_di_edges_.empty()) {
            LOGE("Failed generating Event/DI graph");
            return false;
        }
        result.event_di_edges = static_cast<uint32_t>(event_di_edges_.size());
        result.event_di_graph_size = size;
        result.event_di_graph_sha256 = std::move(digest);
        LOGI("Generated Event/DI graph: %u rows", result.event_di_edges);
        return true;
    }

    bool write_native_symbols(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);
        output << "rva,index,image,owner,original,alias,native_name,confidence,confidence_score,"
                  "evidence,shared_method_count\n";
        uint32_t rows = 0;
        for (const uintptr_t pointer : sorted_method_pointers_) {
            const auto found = methods_by_pointer_.find(pointer);
            if (found == methods_by_pointer_.end() || found->second.empty()) continue;
            uint32_t selected = found->second.front();
            uint32_t selected_score = 0;
            for (const uint32_t candidate : found->second) {
                MethodDefinition definition{};
                if (!read_method(candidate, definition)) return false;
                const bool aliased = candidate < method_aliases_.size() &&
                                     !method_aliases_[candidate].empty();
                const uint32_t score = aliased && candidate < method_assessments_.size()
                                       ? method_assessments_[candidate].score : 100;
                if (score > selected_score ||
                    (score == selected_score && candidate < selected)) {
                    selected = candidate;
                    selected_score = score;
                }
            }
            MethodDefinition method{};
            if (!read_method(selected, method)) return false;
            ImageDefinition image{};
            if (selected >= method_image_indices_.size() ||
                !read_image(method_image_indices_[selected], image)) {
                return false;
            }
            const std::string_view original = metadata_.string(method.name_index);
            const std::string alias = method_xref_name(selected);
            const std::string owner = method_owner_name(selected);
            std::string native_name = sanitize_identifier(owner, "Type") + "__" +
                                      sanitize_identifier(alias, "Method");
            if (native_name.size() > 120) native_name.resize(120);
            native_name += "__RVA_" + hex_value(pointer - base_).substr(2);
            const bool aliased = selected < method_aliases_.size() &&
                                 !method_aliases_[selected].empty();
            AliasAssessment assessment = aliased && selected < method_assessments_.size()
                                         ? method_assessments_[selected]
                                         : AliasAssessment{100, 1, "metadata_name"};
            output << csv_escape(hex_value(pointer - base_)) << ',' << selected << ','
                   << csv_escape(metadata_.string(image.name_index)) << ','
                   << csv_escape(owner) << ',' << csv_escape(original) << ','
                   << csv_escape(alias) << ',' << csv_escape(native_name) << ','
                   << csv_escape(aliased
                                 ? confidence_name(method_confidences_[selected]) : "exact") << ','
                   << assessment.score << ',' << csv_escape(assessment.evidence) << ','
                   << found->second.size() << '\n';
            ++rows;
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || rows == 0) {
            LOGE("Failed generating native symbol export");
            return false;
        }
        result.native_symbols = rows;
        result.native_symbols_size = size;
        result.native_symbols_sha256 = std::move(digest);
        LOGI("Generated native symbol export: %u unique RVAs", rows);
        return true;
    }

    static bool write_text_artifact(const std::string &temporary_path,
                                    std::string_view content, uint64_t &size,
                                    std::string &digest) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) return false;
        std::ostream output(&buffer);
        output.write(content.data(), static_cast<std::streamsize>(content.size()));
        output.flush();
        const bool stream_ok = output.good();
        return buffer.close(digest, size) && stream_ok && size == content.size();
    }

    bool write_disassembler_imports(const std::string &ida_path,
                                    const std::string &ghidra_path,
                                    DumpResult &result) {
        constexpr std::string_view ida_script = R"PY(# so2_dumper IDA importer by kvuco.
import csv
import ida_kernwin
import ida_name
import ida_nalt

path = ida_kernwin.ask_file(False, "*.csv", "Select native-symbols.csv")
if not path:
    raise RuntimeError("native-symbols.csv was not selected")
base = ida_nalt.get_imagebase()
renamed = 0
with open(path, "r", encoding="utf-8", newline="") as source:
    for row in csv.DictReader(source):
        address = base + int(row["rva"], 0)
        if ida_name.set_name(address, row["native_name"], ida_name.SN_FORCE | ida_name.SN_NOCHECK):
            renamed += 1
print("so2_dumper renamed %d functions" % renamed)
)PY";
        constexpr std::string_view ghidra_script = R"PY(# so2_dumper Ghidra importer by kvuco.
# @category so2_dumper
import csv
from ghidra.program.model.symbol import SourceType

path = askFile("Select native-symbols.csv", "Open")
base = currentProgram.getImageBase().getOffset()
renamed = 0
with open(path.getAbsolutePath(), "rb") as source:
    for row in csv.DictReader(source):
        address = toAddr(base + int(row["rva"], 0))
        createLabel(address, row["native_name"], True, SourceType.USER_DEFINED)
        renamed += 1
print("so2_dumper renamed %d functions" % renamed)
)PY";
        return write_text_artifact(ida_path, ida_script, result.ida_import_size,
                                   result.ida_import_sha256) &&
               write_text_artifact(ghidra_path, ghidra_script, result.ghidra_import_size,
                                   result.ghidra_import_sha256);
    }

    bool write_version_diff(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);
        output << "status,match_mode,similarity_score,kind,structural_fingerprint,"
                  "matching_fingerprint,old_index,new_index,old_original,new_original,"
                  "old_alias,new_alias,old_confidence_score,new_confidence_score,"
                  "old_evidence,new_evidence\n";
        for (const VersionDiffRow &row : version_diff_rows_) {
            output << csv_escape(row.status) << ',' << csv_escape(row.match_mode) << ','
                   << csv_escape(row.similarity_score) << ',' << csv_escape(row.kind) << ','
                   << csv_escape(row.fingerprint) << ','
                   << csv_escape(row.matching_fingerprint) << ','
                   << csv_escape(row.old_index) << ',' << csv_escape(row.new_index) << ','
                   << csv_escape(row.old_original) << ',' << csv_escape(row.new_original) << ','
                   << csv_escape(row.old_alias) << ',' << csv_escape(row.new_alias) << ','
                   << csv_escape(row.old_confidence_score) << ','
                   << csv_escape(row.new_confidence_score) << ','
                   << csv_escape(row.old_evidence) << ',' << csv_escape(row.new_evidence) << '\n';
        }
        output.flush();
        const bool stream_ok = output.good();
        std::string digest;
        uint64_t size = 0;
        const bool closed = buffer.close(digest, size);
        if (!stream_ok || !closed || size == 0) {
            LOGE("Failed generating version diff");
            return false;
        }
        result.version_diff_rows = static_cast<uint32_t>(version_diff_rows_.size());
        result.version_diff_size = size;
        result.version_diff_sha256 = std::move(digest);
        LOGI("Generated version diff: %u changed symbols from %u previous aliases",
             result.version_diff_rows, previous_alias_count_);
        return true;
    }

    static void write_member_access(std::ostream &output, uint16_t flags) {
        switch (flags & kMemberAccessMask) {
            case kPrivate: output << "private "; break;
            case kPublic: output << "public "; break;
            case kFamily: output << "protected "; break;
            case kAssembly:
            case kFamAndAssem: output << "internal "; break;
            case kFamOrAssem: output << "protected internal "; break;
            default: break;
        }
    }

    static void write_method_modifiers(std::ostream &output, uint16_t flags) {
        write_member_access(output, flags);
        if ((flags & kStatic) != 0) {
            output << "static ";
        }
        if ((flags & kAbstract) != 0) {
            output << "abstract ";
            if ((flags & kNewSlot) == 0) {
                output << "override ";
            }
        } else if ((flags & kFinal) != 0) {
            if ((flags & kNewSlot) == 0) {
                output << "sealed override ";
            }
        } else if ((flags & kVirtual) != 0) {
            output << (((flags & kNewSlot) != 0) ? "virtual " : "override ");
        }
        if ((flags & kPInvokeImpl) != 0) {
            output << "extern ";
        }
    }

    static void write_type_modifiers(std::ostream &output, const TypeDefinition &definition) {
        if ((definition.flags & kTypeSerializable) != 0) {
            output << "[Serializable]\n";
        }
        switch (definition.flags & kTypeVisibilityMask) {
            case kTypePublic:
            case kTypeNestedPublic: output << "public "; break;
            case kTypeNotPublic:
            case kTypeNestedFamAndAssem:
            case kTypeNestedAssembly: output << "internal "; break;
            case kTypeNestedPrivate: output << "private "; break;
            case kTypeNestedFamily: output << "protected "; break;
            case kTypeNestedFamOrAssem: output << "protected internal "; break;
            default: break;
        }

        if ((definition.flags & kTypeAbstract) != 0 &&
            (definition.flags & kTypeSealed) != 0) {
            output << "static ";
        } else if ((definition.flags & kTypeInterface) == 0 &&
                   (definition.flags & kTypeAbstract) != 0) {
            output << "abstract ";
        } else if (!definition.is_value_type() && !definition.is_enum() &&
                   (definition.flags & kTypeSealed) != 0) {
            output << "sealed ";
        }

        if ((definition.flags & kTypeInterface) != 0) {
            output << "interface ";
        } else if (definition.is_enum()) {
            output << "enum ";
        } else if (definition.is_value_type()) {
            output << "struct ";
        } else {
            output << "class ";
        }
    }

    int32_t field_offset(uint32_t type_index, uint32_t field_index,
                         bool value_type, bool is_static) {
        if (type_index >= field_offset_count_) {
            failed_ = true;
            return -1;
        }
        const uintptr_t offsets = read_value<uint64_t>(
                reinterpret_cast<const void *>(field_offsets_ + type_index * sizeof(uint64_t)));
        if (!offsets) {
            return -1;
        }
        const uintptr_t value_address = offsets + field_index * sizeof(int32_t);
        if (!address_valid(value_address, sizeof(int32_t))) {
            failed_ = true;
            return -1;
        }
        int32_t result = read_value<int32_t>(reinterpret_cast<const void *>(value_address));
        if (result > 0 && value_type && !is_static) {
            result -= 16;
        }
        return result;
    }

    uintptr_t method_pointer(const ModuleInfo &module, const MethodDefinition &method) {
        const uint32_t index = method.token & 0x00FFFFFFU;
        if (index == 0 || index > module.method_count) {
            failed_ = true;
            return 0;
        }
        return read_value<uint64_t>(reinterpret_cast<const void *>(
                module.method_pointers + static_cast<size_t>(index - 1) * sizeof(uint64_t)));
    }

    static std::string_view member_display_name(std::string_view original,
                                                uint32_t index,
                                                const std::vector<std::string> &aliases,
                                                OutputMode mode) {
        if (mode == OutputMode::Readable && index < aliases.size() && !aliases[index].empty()) {
            return aliases[index];
        }
        return original;
    }

    static std::string parameter_display_name(std::string_view original,
                                              uint32_t position,
                                              OutputMode mode) {
        if (mode == OutputMode::Readable && is_obfuscated_name(original)) {
            return "arg" + std::to_string(position);
        }
        return std::string(original);
    }

    bool write_fields(std::ostream &output, uint32_t type_index,
                      const TypeDefinition &definition, OutputMode mode) {
        if (!definition.field_count) {
            return true;
        }
        output << "\n\t// Fields\n";
        for (uint32_t local = 0; local < definition.field_count; ++local) {
            const int32_t field_index = definition.field_start + static_cast<int32_t>(local);
            FieldDefinition field{};
            if (!read_field(field_index, field) ||
                field.type_index < 0 || static_cast<uint32_t>(field.type_index) >= type_count_) {
                return false;
            }
            const RuntimeType runtime = runtime_type(static_cast<uint32_t>(field.type_index));
            output << "\t// Token: 0x" << std::hex << std::uppercase << field.token
                   << std::dec << std::nouppercase << "\n\t";
            write_member_access(output, runtime.attrs);
            const bool is_static = (runtime.attrs & kStatic) != 0;
            const bool is_literal = (runtime.attrs & kFieldLiteral) != 0;
            if (is_literal) {
                output << "const ";
            } else {
                if (is_static) {
                    output << "static ";
                }
                if ((runtime.attrs & kFieldInitOnly) != 0) {
                    output << "readonly ";
                }
            }
            output << type_name(static_cast<uint32_t>(field.type_index), false, 0, mode) << ' '
                   << member_display_name(metadata_.string(field.name_index),
                                          static_cast<uint32_t>(field_index), field_aliases_, mode);
            if (!write_default_value(output, field_defaults_, field_index, true)) {
                return false;
            }
            if (is_literal) {
                output << ";\n";
            } else {
                output << "; // 0x" << std::hex << std::uppercase
                       << static_cast<uint32_t>(field_offset(type_index, local,
                                                             definition.is_value_type(), is_static))
                       << std::dec << std::nouppercase << "\n";
            }
            ++written_fields_;
        }
        return !failed_;
    }

    bool write_properties(std::ostream &output, const TypeDefinition &definition,
                          OutputMode mode) {
        if (!definition.property_count) {
            return true;
        }
        output << "\n\t// Properties\n";
        for (uint32_t local = 0; local < definition.property_count; ++local) {
            PropertyDefinition property{};
            if (!read_property(static_cast<int64_t>(definition.property_start) + local, property)) {
                return false;
            }
            MethodDefinition accessor{};
            int32_t property_type = -1;
            if (property.get >= 0) {
                if (!read_method(static_cast<int64_t>(definition.method_start) + property.get, accessor)) {
                    return false;
                }
                property_type = accessor.return_type;
            } else if (property.set >= 0) {
                if (!read_method(static_cast<int64_t>(definition.method_start) + property.set, accessor)) {
                    return false;
                }
                ParameterDefinition parameter{};
                if (!read_parameter(accessor.parameter_start, parameter)) {
                    return false;
                }
                property_type = parameter.type_index;
            } else {
                const uint32_t property_index =
                        static_cast<uint32_t>(definition.property_start) + local;
                output << "\t// unknown property "
                       << member_display_name(metadata_.string(property.name_index), property_index,
                                              property_aliases_, mode)
                       << "\n";
                continue;
            }
            if (property_type < 0 || static_cast<uint32_t>(property_type) >= type_count_) {
                return false;
            }
            output << "\t// Token: 0x" << std::hex << std::uppercase << property.token
                   << std::dec << std::nouppercase << "\n\t";
            write_method_modifiers(output, accessor.flags);
            const uint32_t property_index =
                    static_cast<uint32_t>(definition.property_start) + local;
            output << type_name(static_cast<uint32_t>(property_type), false, 0, mode) << ' '
                   << member_display_name(metadata_.string(property.name_index), property_index,
                                          property_aliases_, mode)
                   << " { ";
            if (property.get >= 0) {
                output << "get; ";
            }
            if (property.set >= 0) {
                output << "set; ";
            }
            output << "}\n";
            ++written_properties_;
        }
        return !failed_;
    }

    bool write_events(std::ostream &output, const TypeDefinition &definition, OutputMode mode) {
        if (!definition.event_count) {
            return true;
        }
        output << "\n\t// Events\n";
        for (uint32_t local = 0; local < definition.event_count; ++local) {
            EventDefinition event{};
            if (!read_event(static_cast<int64_t>(definition.event_start) + local, event) ||
                event.type_index < 0 || static_cast<uint32_t>(event.type_index) >= type_count_) {
                return false;
            }

            MethodDefinition accessor{};
            bool has_accessor = false;
            for (const int32_t relative : {event.add, event.remove, event.raise}) {
                if (relative >= 0) {
                    if (!read_method(static_cast<int64_t>(definition.method_start) + relative,
                                     accessor)) {
                        return false;
                    }
                    has_accessor = true;
                    break;
                }
            }

            output << "\t// Token: 0x" << std::hex << std::uppercase << event.token
                   << std::dec << std::nouppercase << "\n\t";
            if (has_accessor) {
                write_method_modifiers(output, accessor.flags);
            }
            const uint32_t event_index = static_cast<uint32_t>(definition.event_start) + local;
            output << "event " << type_name(static_cast<uint32_t>(event.type_index), false, 0,
                                             mode)
                   << ' ' << member_display_name(metadata_.string(event.name_index), event_index,
                                                 event_aliases_, mode)
                   << ";\n";
            ++written_events_;
        }
        return !failed_;
    }

    bool write_methods(std::ostream &output, const TypeDefinition &definition,
                       const ModuleInfo &module, OutputMode mode) {
        if (!definition.method_count) {
            return true;
        }
        output << "\n\t// Methods\n";
        for (uint32_t local = 0; local < definition.method_count; ++local) {
            MethodDefinition method{};
            if (!read_method(static_cast<int64_t>(definition.method_start) + local, method) ||
                method.return_type < 0 || static_cast<uint32_t>(method.return_type) >= type_count_) {
                return false;
            }
            const uintptr_t pointer = method_pointer(module, method);
            output << "\n\t// ";
            if (pointer) {
                const uintptr_t relative = pointer - base_;
                output << "RVA: 0x" << std::hex << std::uppercase << relative
                       << " Offset: 0x" << relative << " VA: 0x" << relative;
            } else {
                output << "RVA: -1 Offset: -1 VA: -1";
            }
            output << " Token: 0x" << std::hex << std::uppercase << method.token;
            if (method.slot != std::numeric_limits<uint16_t>::max()) {
                output << " Slot: " << std::dec << method.slot;
            }
            output << std::dec << std::nouppercase;
            output << "\n\t";
            write_method_modifiers(output, method.flags);
            const RuntimeType return_type = runtime_type(static_cast<uint32_t>(method.return_type));
            if (return_type.byref) {
                output << "ref ";
            }
            const uint32_t method_index = static_cast<uint32_t>(definition.method_start) + local;
            output << type_name(static_cast<uint32_t>(method.return_type), false, 0, mode) << ' '
                   << member_display_name(metadata_.string(method.name_index), method_index,
                                          method_aliases_, mode);
            if (method.generic_container_index >= 0) {
                output << generic_parameters(method.generic_container_index, mode);
            }
            output << '(';

            for (uint32_t parameter_index = 0;
                 parameter_index < method.parameter_count;
                 ++parameter_index) {
                ParameterDefinition parameter{};
                if (!read_parameter(static_cast<int64_t>(method.parameter_start) + parameter_index,
                                    parameter) ||
                    parameter.type_index < 0 ||
                    static_cast<uint32_t>(parameter.type_index) >= type_count_) {
                    return false;
                }
                if (parameter_index) {
                    output << ", ";
                }
                const RuntimeType parameter_type = runtime_type(
                        static_cast<uint32_t>(parameter.type_index));
                if (parameter_type.byref) {
                    if ((parameter_type.attrs & kParamOut) != 0 &&
                        (parameter_type.attrs & kParamIn) == 0) {
                        output << "out ";
                    } else if ((parameter_type.attrs & kParamIn) != 0 &&
                               (parameter_type.attrs & kParamOut) == 0) {
                        output << "in ";
                    } else {
                        output << "ref ";
                    }
                } else {
                    if ((parameter_type.attrs & kParamIn) != 0) {
                        output << "[In] ";
                    }
                    if ((parameter_type.attrs & kParamOut) != 0) {
                        output << "[Out] ";
                    }
                }
                const int32_t global_parameter_index =
                        method.parameter_start + static_cast<int32_t>(parameter_index);
                output << type_name(static_cast<uint32_t>(parameter.type_index), false, 0, mode)
                       << ' ' << parameter_display_name(metadata_.string(parameter.name_index),
                                                       parameter_index, mode);
                if (!write_default_value(output, parameter_defaults_, global_parameter_index, false)) {
                    return false;
                }
            }
            output << ')';
            if (!write_generic_constraints(output, method.generic_container_index, " ", mode)) {
                return false;
            }
            const bool declaration_only =
                    (method.flags & (kAbstract | kPInvokeImpl)) != 0;
            output << (declaration_only ? ";\n" : " { }\n");
            ++written_methods_;
        }
        return !failed_;
    }

    bool write_type(std::ostream &output, const std::string &image_name,
                    int64_t type_index, const ModuleInfo &module, OutputMode mode) {
        TypeDefinition definition{};
        if (!read_type_definition(type_index, definition) || definition.byval_type_index < 0 ||
            static_cast<uint32_t>(definition.byval_type_index) >= type_count_) {
            return false;
        }

        output << "\n// Dll : " << image_name
               << "\n// Namespace: " << metadata_.string(definition.namespace_index)
               << "\n// Token: 0x" << std::hex << std::uppercase << definition.token
               << " TypeDefIndex: " << std::dec << type_index << std::nouppercase << "\n";
        write_type_modifiers(output, definition);
        output << type_name(static_cast<uint32_t>(definition.byval_type_index), false, 0, mode);

        std::vector<std::string> extends;
        if (!definition.is_value_type() && !definition.is_enum() && definition.parent_index >= 0) {
            const std::string parent = type_name(static_cast<uint32_t>(definition.parent_index),
                                                 false, 0, mode);
            if (parent != "object" && parent != "Object") {
                extends.push_back(parent);
            }
        }
        for (uint32_t index = 0; index < definition.interfaces_count; ++index) {
            const uint8_t *interface_index = metadata_.record(
                    kInterfaces, static_cast<int64_t>(definition.interfaces_start) + index, 4);
            if (!interface_index) {
                return false;
            }
            const int32_t runtime_index = read_value<int32_t>(interface_index);
            if (runtime_index < 0 || static_cast<uint32_t>(runtime_index) >= type_count_) {
                return false;
            }
            extends.push_back(type_name(static_cast<uint32_t>(runtime_index), false, 0, mode));
        }
        if (!extends.empty()) {
            output << " : " << extends.front();
            for (size_t index = 1; index < extends.size(); ++index) {
                output << ", " << extends[index];
            }
        }
        if (!write_generic_constraints(output, definition.generic_container_index, "\n", mode)) {
            return false;
        }
        output << "\n{";
        if (!write_fields(output, static_cast<uint32_t>(type_index), definition, mode) ||
            !write_properties(output, definition, mode) ||
            !write_events(output, definition, mode) ||
            !write_methods(output, definition, module, mode)) {
            return false;
        }
        output << "}\n";
        ++written_types_;
        return !failed_;
    }

    uintptr_t base_;
    MetadataView metadata_;
    ReadableMaps readable_maps_;
    MappedFile mapped_file_;
    std::string libunity_path_;
    std::string_view previous_alias_map_;
    std::string_view ai_overrides_input_;
    const VersionProfile &profile_;
    bool quiet_;
    uint32_t type_count_ = 0;
    uintptr_t type_pointers_ = 0;
    uint32_t field_offset_count_ = 0;
    uintptr_t field_offsets_ = 0;
    std::unordered_map<uintptr_t, uint32_t> type_index_by_pointer_;
    std::unordered_map<std::string, ModuleInfo> modules_;
    std::unordered_map<int32_t, DefaultValueDefinition> field_defaults_;
    std::unordered_map<int32_t, DefaultValueDefinition> parameter_defaults_;
    std::vector<std::string> type_names_;
    std::vector<std::string> nested_type_names_;
    std::vector<std::string> readable_type_names_;
    std::vector<std::string> readable_nested_type_names_;
    std::vector<uint8_t> type_name_states_;
    std::vector<uint8_t> nested_type_name_states_;
    std::vector<uint8_t> readable_type_name_states_;
    std::vector<uint8_t> readable_nested_type_name_states_;
    std::vector<std::string> type_aliases_;
    std::vector<std::string> field_aliases_;
    std::vector<std::string> method_aliases_;
    std::vector<std::string> property_aliases_;
    std::vector<std::string> event_aliases_;
    std::vector<std::string> inherited_method_names_;
    std::vector<MethodRole> method_roles_;
    std::vector<AliasConfidence> method_confidences_;
    std::vector<AliasSource> method_sources_;
    std::vector<AliasAssessment> method_assessments_;
    std::vector<AliasConfidence> property_confidences_;
    std::vector<AliasSource> property_sources_;
    std::vector<AliasAssessment> property_assessments_;
    std::vector<AliasConfidence> event_confidences_;
    std::vector<AliasSource> event_sources_;
    std::vector<AliasAssessment> event_assessments_;
    std::vector<std::string> type_fingerprints_;
    std::vector<std::string> type_matching_fingerprints_;
    std::vector<std::string> type_neighborhood_fingerprints_;
    std::vector<std::string> field_fingerprints_;
    std::vector<std::string> field_matching_fingerprints_;
    std::vector<std::string> field_neighborhood_fingerprints_;
    std::vector<std::string> property_fingerprints_;
    std::vector<std::string> property_matching_fingerprints_;
    std::vector<std::string> property_neighborhood_fingerprints_;
    std::vector<std::string> event_fingerprints_;
    std::vector<std::string> event_matching_fingerprints_;
    std::vector<std::string> event_neighborhood_fingerprints_;
    std::vector<std::string> method_fingerprints_;
    std::vector<std::string> method_matching_fingerprints_;
    std::vector<std::string> method_neighborhood_fingerprints_;
    std::vector<AliasConfidence> type_confidences_;
    std::vector<AliasSource> type_sources_;
    std::vector<AliasAssessment> type_assessments_;
    std::vector<AliasConfidence> field_confidences_;
    std::vector<AliasSource> field_sources_;
    std::vector<AliasAssessment> field_assessments_;
    std::vector<SerializationHint> field_serialization_hints_;
    std::vector<SerializationHint> property_serialization_hints_;
    std::vector<SerializationHint> event_serialization_hints_;
    std::vector<SerializationHint> type_serialization_hints_;
    std::vector<StateMachineLink> state_machine_links_;
    std::vector<uint8_t> compiler_generated_types_;
    std::vector<uint8_t> compiler_generated_methods_;
    std::vector<int32_t> closure_source_methods_;
    std::vector<std::string> method_member_subjects_;
    std::vector<SemanticCandidate> method_graph_candidates_;
    std::vector<uint32_t> method_graph_scores_;
    std::vector<MethodAnalysis> method_analysis_;
    std::vector<EventDiEdge> event_di_edges_;
    std::vector<uint32_t> method_caller_counts_;
    std::vector<std::vector<uint32_t>> method_callers_;
    std::vector<uint32_t> method_graph_edge_counts_;
    std::vector<std::vector<uint32_t>> method_event_di_edges_;
    std::vector<uint32_t> field_read_reference_counts_;
    std::vector<uint32_t> field_write_reference_counts_;
    std::vector<std::vector<uint32_t>> field_readers_;
    std::vector<std::vector<uint32_t>> field_writers_;
    std::vector<std::vector<uint32_t>> generated_types_by_method_;
    std::vector<uintptr_t> method_pointers_;
    std::vector<uint32_t> method_image_indices_;
    std::vector<int32_t> definition_by_runtime_type_;
    std::vector<std::vector<InstanceField>> own_instance_fields_;
    std::unordered_map<uintptr_t, std::vector<uint32_t>> methods_by_pointer_;
    std::vector<uintptr_t> sorted_method_pointers_;
    std::vector<PreviousAlias> previous_alias_rows_;
    std::unordered_map<std::string, size_t> previous_by_structural_;
    std::unordered_map<std::string, std::vector<size_t>> previous_by_matching_;
    std::vector<VersionDiffRow> version_diff_rows_;
    std::vector<AiOverrideRow> ai_override_rows_;
    std::unordered_map<std::string, size_t> ai_override_by_key_;
    uint32_t previous_alias_count_ = 0;
    uint32_t migrated_aliases_ = 0;
    uint32_t inferred_vtable_offset_ = 0;
    uint32_t resolved_virtual_dispatches_ = 0;
    bool failed_ = false;
    DumpStats stats_{};
    uint32_t written_types_ = 0;
    uint32_t written_methods_ = 0;
    uint32_t written_fields_ = 0;
    uint32_t written_properties_ = 0;
    uint32_t written_events_ = 0;
    uint32_t written_field_defaults_ = 0;
    uint32_t written_parameter_defaults_ = 0;
    uint32_t written_generic_constraints_ = 0;
};

} // namespace

bool validate_dump_runtime(const void *libunity_base,
                           const std::vector<uint8_t> &metadata,
                           const VersionProfile &profile) {
    if (!libunity_base) {
        return false;
    }
    DumpGenerator generator(libunity_base, metadata, nullptr, {}, {}, profile, true);
    return generator.validate();
}

bool generate_dump_cs(const void *libunity_base,
                      const std::vector<uint8_t> &metadata,
                      const char *libunity_path,
                      const char *game_data_dir,
                      const std::string &previous_alias_map,
                      const std::string &ai_overrides,
                      const VersionProfile &profile,
                      DumpResult &result) {
    if (!libunity_base || !libunity_path || !game_data_dir) {
        return false;
    }
    const std::string files_dir = std::string(game_data_dir) + "/files/";
    const std::string path = files_dir + "dump.cs";
    const std::string readable_path = files_dir + "dump-readable.cs";
    const std::string aliases_path = files_dir + "deobfuscation-map.csv";
    const std::string xrefs_path = files_dir + "semantic-xrefs.csv";
    const std::string version_diff_path = files_dir + "version-diff.csv";
    const std::string event_di_graph_path = files_dir + "event-di-graph.csv";
    const std::string native_symbols_path = files_dir + "native-symbols.csv";
    const std::string ida_import_path = files_dir + "ida-import.py";
    const std::string ghidra_import_path = files_dir + "ghidra-import.py";
    const std::string ai_context_path = files_dir + "ai-context.jsonl";
    const std::string ai_context_index_path = files_dir + "ai-context-index.csv";
    const std::string so2_query_path = files_dir + "so2-query.py";
    const std::string so2_ctl_path = files_dir + "so2ctl.py";
    const std::string ai_overrides_status_path = files_dir + "ai-overrides-status.csv";
    const std::string ai_overrides_example_path = files_dir + "ai-overrides.example.csv";
    LOGI("Generating canonical, semantic, graph, AI, and disassembler outputs");
    DumpGenerator generator(libunity_base, metadata, libunity_path, previous_alias_map,
                            ai_overrides, profile, false);
    return generator.generate(path, readable_path, aliases_path, xrefs_path,
                              version_diff_path, event_di_graph_path, native_symbols_path,
                              ida_import_path, ghidra_import_path, ai_context_path,
                              ai_context_index_path, so2_query_path, so2_ctl_path,
                              ai_overrides_status_path, ai_overrides_example_path, result);
}

} // namespace standoff2
