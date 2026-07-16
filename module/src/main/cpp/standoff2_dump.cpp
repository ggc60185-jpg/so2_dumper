// so2_dumper by kvuco.

#include "standoff2_dump.h"

#include "log.h"
#include "sha256.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <streambuf>
#include <unordered_map>
#include <utility>
#include <vector>

namespace standoff2 {
namespace {

constexpr uintptr_t kCodeRegistrationOffset = 0xA3290C0;
constexpr uintptr_t kMetadataRegistrationOffset = 0xA329140;
constexpr uintptr_t kProtectedMetadataOffset = 0x1836360;
constexpr uintptr_t kProtectedTypeDefinitionsOffset = 0x0AEDCE4;
constexpr uintptr_t kProtectedGenericParametersOffset = 0x169E028;
constexpr uintptr_t kRuntimeImageSpan = 0x0C000000;

constexpr uint32_t kExpectedTypeCount = 94631;
constexpr uint32_t kExpectedTypeDefinitionCount = 32644;
constexpr uint32_t kExpectedMethodCount = 194219;
constexpr uint32_t kExpectedFieldCount = 119744;
constexpr uint32_t kExpectedPropertyCount = 40662;
constexpr uint32_t kExpectedEventCount = 653;
constexpr uint32_t kExpectedFieldDefaultCount = 29489;
constexpr uint32_t kExpectedParameterDefaultCount = 4510;
constexpr uint32_t kExpectedGenericConstraintCount = 2447;
constexpr uint32_t kExpectedFieldOffsetCount = 32644;
constexpr uint32_t kExpectedCodeGenModuleCount = 338;
[[maybe_unused]] constexpr uint64_t kExpectedDumpSize = 41732992;
[[maybe_unused]] constexpr char kExpectedDumpSha256[] =
        "bd9d6cacf5b92c62ed6e0845463239195eb95f8cfd307933cb50008384776d7c";
[[maybe_unused]] constexpr uint64_t kExpectedReadableDumpSize = 42209966;
[[maybe_unused]] constexpr char kExpectedReadableDumpSha256[] =
        "431f10434621cabc54d0d830b5b9889c9ecdf6be6bc353116302483ea0ea49b7";
[[maybe_unused]] constexpr uint32_t kExpectedStructuralAliasCount = 107506;
[[maybe_unused]] constexpr uint64_t kExpectedAliasMapSize = 27173921;
[[maybe_unused]] constexpr char kExpectedAliasMapSha256[] =
        "6770faaae2e26b9f4571237c3bfc4f6e2fdc92164c9d060a70ef386625823a30";

constexpr uint32_t kMetadataMagic = 0xFAB11BAF;
constexpr uint32_t kMetadataVersion = 39;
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
    explicit MetadataView(const std::vector<uint8_t> &data) : data_(data) {
        if (data_.size() < 8 + kMetadataSectionCount * 12 ||
            read_value<uint32_t>(data_.data()) != kMetadataMagic ||
            read_value<uint32_t>(data_.data() + 4) != kMetadataVersion) {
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

private:
    const uint8_t *current_;
    const uint8_t *end_;
};

class DumpGenerator {
public:
    DumpGenerator(const void *libunity_base, const std::vector<uint8_t> &metadata, bool quiet)
            : base_(reinterpret_cast<uintptr_t>(libunity_base)),
              metadata_(metadata),
              readable_maps_(base_, kRuntimeImageSpan),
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
        for (uint32_t type_index = 0; type_index < kExpectedTypeDefinitionCount; ++type_index) {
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
                  const std::string &aliases_path, DumpResult &result) {
        if (!initialize()) {
            return false;
        }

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

        const std::string temporary_readable_path = readable_path + ".tmp";
        std::remove(temporary_readable_path.c_str());
        HashingFileBuffer readable_buffer;
        if (!readable_buffer.open(temporary_readable_path)) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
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
            LOGE("Failed while generating %s after %u types and %u methods",
                 readable_path.c_str(), written_types_, written_methods_);
            return false;
        }
        result.readable_dump_size = readable_size;
        result.readable_dump_sha256 = std::move(readable_digest);
#if !defined(SO2_DUMPER_CAPTURE_OUTPUTS)
        if (result.dump_size != kExpectedDumpSize ||
            result.dump_sha256 != kExpectedDumpSha256 ||
            result.readable_dump_size != kExpectedReadableDumpSize ||
            result.readable_dump_sha256 != kExpectedReadableDumpSha256 ||
            result.aliases != kExpectedStructuralAliasCount ||
            result.aliases_size != kExpectedAliasMapSize ||
            result.aliases_sha256 != kExpectedAliasMapSha256) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            std::remove(temporary_readable_path.c_str());
            LOGE("Generated output fingerprints do not match the supported build");
            return false;
        }
#endif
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
        output << "// so2_dumper v1.4.0\n"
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
        return written_types_ == kExpectedTypeDefinitionCount &&
               written_methods_ == kExpectedMethodCount &&
               written_fields_ == kExpectedFieldCount &&
               written_properties_ == kExpectedPropertyCount &&
               written_events_ == kExpectedEventCount &&
               written_field_defaults_ == kExpectedFieldDefaultCount &&
               written_parameter_defaults_ == kExpectedParameterDefaultCount &&
               written_generic_constraints_ == kExpectedGenericConstraintCount;
    }

    bool address_valid(uintptr_t address, size_t size) const {
        return address >= base_ && size <= kRuntimeImageSpan &&
               address - base_ <= kRuntimeImageSpan - size &&
               readable_maps_.contains(address, size);
    }

    bool initialize() {
        if (sizeof(void *) != sizeof(uint64_t) || !base_ || !readable_maps_.valid() ||
            !metadata_.valid() ||
            metadata_.count(kTypeDefinitions) != kExpectedTypeDefinitionCount ||
            metadata_.count(kMethods) != kExpectedMethodCount ||
            metadata_.count(kFields) != kExpectedFieldCount ||
            metadata_.count(kProperties) != kExpectedPropertyCount ||
            metadata_.count(kEvents) != kExpectedEventCount ||
            metadata_.count(kImages) != kExpectedCodeGenModuleCount) {
            if (!quiet_) {
                LOGE("Unexpected metadata/runtime layout for dump.cs");
            }
            return false;
        }

        const uintptr_t code_registration = base_ + kCodeRegistrationOffset;
        const uintptr_t metadata_registration = base_ + kMetadataRegistrationOffset;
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

        if (type_count_ != kExpectedTypeCount ||
            field_offset_count_ != kExpectedFieldOffsetCount ||
            module_count != kExpectedCodeGenModuleCount ||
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
            if (method_count > kExpectedMethodCount ||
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

        if (modules_.size() != module_count || total_method_pointers != kExpectedMethodCount) {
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
        };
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
        const uintptr_t start = base_ + kProtectedMetadataOffset + kProtectedTypeDefinitionsOffset;
        if (handle < start || (handle - start) % 82 != 0) {
            failed_ = true;
            return "InvalidTypeDefinition";
        }
        const uint64_t index = (handle - start) / 82;
        TypeDefinition definition{};
        if (index >= kExpectedTypeDefinitionCount || !read_type_definition(index, definition)) {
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
        const uintptr_t start = base_ + kProtectedMetadataOffset + kProtectedGenericParametersOffset;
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
        const uintptr_t start = base_ + kProtectedMetadataOffset + kProtectedTypeDefinitionsOffset;
        if (type.data < start || (type.data - start) % 82 != 0) {
            return false;
        }
        TypeDefinition definition{};
        const uint64_t index = (type.data - start) / 82;
        if (index >= kExpectedTypeDefinitionCount ||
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
            default: return "none";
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
        if (result[0] >= '0' && result[0] <= '9') {
            result.insert(result.begin(), '_');
        }
        return result;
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

    static void write_alias_row(std::ostream &output, std::string_view kind, uint32_t index,
                                std::string_view image, std::string_view owner,
                                std::string_view owner_alias, uint32_t token,
                                std::string_view rva, std::string_view original,
                                std::string_view alias, std::string_view details,
                                AliasConfidence confidence = AliasConfidence::Structural,
                                AliasSource source = AliasSource::MetadataIndex,
                                std::string_view descriptor = {}) {
        std::string default_descriptor;
        if (descriptor.empty()) {
            default_descriptor = std::string(kind) + '|' + std::string(image) + '|' +
                                 std::string(owner) + '|' + std::to_string(index);
            descriptor = default_descriptor;
        }
        output << csv_escape(kind) << ',' << index << ',' << csv_escape(image) << ','
               << csv_escape(owner) << ',' << csv_escape(owner_alias) << ','
               << csv_escape(hex_value(token)) << ',' << csv_escape(rva) << ','
               << csv_escape(original) << ',' << csv_escape(alias) << ','
               << csv_escape(confidence_name(confidence)) << ','
               << csv_escape(source_name(source)) << ','
               << csv_escape(structural_fingerprint(descriptor)) << ','
               << csv_escape(details) << '\n';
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

    bool prepare_alias_catalog() {
        type_aliases_.assign(kExpectedTypeDefinitionCount, {});
        field_aliases_.assign(kExpectedFieldCount, {});
        method_aliases_.assign(kExpectedMethodCount, {});
        property_aliases_.assign(kExpectedPropertyCount, {});
        event_aliases_.assign(kExpectedEventCount, {});
        inherited_method_names_.assign(kExpectedMethodCount, {});
        method_roles_.assign(kExpectedMethodCount, MethodRole::None);
        method_confidences_.assign(kExpectedMethodCount, AliasConfidence::None);
        method_sources_.assign(kExpectedMethodCount, AliasSource::None);
        property_confidences_.assign(kExpectedPropertyCount, AliasConfidence::None);
        property_sources_.assign(kExpectedPropertyCount, AliasSource::None);
        event_confidences_.assign(kExpectedEventCount, AliasConfidence::None);
        event_sources_.assign(kExpectedEventCount, AliasSource::None);
        type_fingerprints_.assign(kExpectedTypeDefinitionCount, {});

        std::vector<int32_t> definition_by_runtime_type(type_count_, -1);
        for (uint32_t type_index = 0; type_index < kExpectedTypeDefinitionCount; ++type_index) {
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition) ||
                definition.byval_type_index < 0 ||
                static_cast<uint32_t>(definition.byval_type_index) >= type_count_) {
                return false;
            }
            definition_by_runtime_type[static_cast<uint32_t>(definition.byval_type_index)] =
                    static_cast<int32_t>(type_index);
            if (is_obfuscated_name(metadata_.string(definition.name_index))) {
                type_aliases_[type_index] = type_alias(definition, type_index);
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

        std::vector<uint8_t> ambiguous(kExpectedMethodCount, 0);
        constexpr uint32_t kMethodDefinitionUsage = 3;
        constexpr uint32_t kEncodedIndexMask = 0x1FFFFFFF;
        for (uint32_t type_index = 0; type_index < kExpectedTypeDefinitionCount; ++type_index) {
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
                            definition_by_runtime_type.size() ||
                    vtable_offset < 0) {
                    continue;
                }
                const int32_t interface_type_index =
                        definition_by_runtime_type[static_cast<uint32_t>(interface_runtime_index)];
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
                    if (implementation_index >= kExpectedMethodCount) {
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
        for (uint32_t index = 0; index < kExpectedMethodCount; ++index) {
            if (ambiguous[index]) {
                inherited_method_names_[index].clear();
            }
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
                  "structural_fingerprint,details\n";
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
                const std::string owner_alias = type_name(
                        static_cast<uint32_t>(definition.byval_type_index), false, 0,
                        OutputMode::Readable);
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
                const std::string type_descriptor =
                        type_shape.str() + "|ordinal=" + std::to_string(shape_ordinal);
                type_fingerprints_[type_index] = structural_fingerprint(type_descriptor);
                if (is_obfuscated_name(raw_type_name)) {
                    const std::string details = "base=" + parent + ";namespace=" +
                                                std::string(metadata_.string(definition.namespace_index)) +
                                                ";shape_ordinal=" +
                                                std::to_string(shape_ordinal);
                    write_alias_row(output, "type", type_index, image_name, "", "",
                                    definition.token, "-1", raw_type_name,
                                    type_aliases_[type_index], details,
                                    AliasConfidence::Structural, AliasSource::MetadataIndex,
                                    type_descriptor);
                    ++aliases;
                }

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
                            const std::string property_alias = inherited
                                                               ? inherited_subject + "__" +
                                                                 alias_index(property_index)
                                                               : "Property_" +
                                                                 type_component(
                                                                         static_cast<uint32_t>(
                                                                                 field.type_index),
                                                                         "Value") +
                                                                 "__" +
                                                                 alias_index(property_index);
                            alias = property_alias + "__BackingField";
                            field_confidence = inherited ? AliasConfidence::Inherited
                                                         : AliasConfidence::Guess;
                            field_source = inherited ? AliasSource::InterfaceVtable
                                                     : AliasSource::MetadataAccessor;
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
                    field_aliases_[field_index] = alias;
                    std::string details = "type=" + field_type + ";static=" +
                                          (is_static ? "true" : "false") + ";offset=" +
                                          (offset < 0 ? "-1" : hex_value(offset));
                    if (backing_property_index >= 0) {
                        details += ";backing_property_index=" +
                                   std::to_string(backing_property_index);
                    }
                    const std::string descriptor = type_fingerprints_[type_index] +
                                                   "|field|local=" + std::to_string(local) +
                                                   "|type=" +
                                                   normalized_structure_name(field_type) +
                                                   "|attrs=" +
                                                   std::to_string(runtime.attrs) + "|offset=" +
                                                   std::to_string(offset);
                    write_alias_row(output, "field", field_index, image_name, owner, owner_alias,
                                    field.token, "-1", name, alias, details,
                                    field_confidence, field_source, descriptor);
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
                    const std::string alias = inherited
                                              ? inherited_subject + "__" +
                                                alias_index(property_index)
                                              : "Property_" +
                                                type_component(
                                                        static_cast<uint32_t>(property_type),
                                                        "Value") +
                                                "__" + alias_index(property_index);
                    property_aliases_[property_index] = alias;
                    property_confidences_[property_index] = inherited
                                                              ? AliasConfidence::Inherited
                                                              : AliasConfidence::Guess;
                    property_sources_[property_index] = inherited
                                                        ? AliasSource::InterfaceVtable
                                                        : AliasSource::MetadataAccessor;
                    const std::string details = "type=" + value_type + ";get=" +
                                                std::to_string(property.get) + ";set=" +
                                                std::to_string(property.set);
                    const std::string descriptor = type_fingerprints_[type_index] +
                                                   "|property|local=" + std::to_string(local) +
                                                   "|type=" +
                                                   normalized_structure_name(value_type) +
                                                   "|get=" +
                                                   std::to_string(property.get >= 0) + "|set=" +
                                                   std::to_string(property.set >= 0);
                    write_alias_row(output, "property", property_index, image_name, owner,
                                    owner_alias, property.token, "-1", name, alias, details,
                                    property_confidences_[property_index],
                                    property_sources_[property_index], descriptor);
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
                    const std::string alias = inherited
                                              ? inherited_subject + "__" + alias_index(event_index)
                                              : "Event_" +
                                                type_component(
                                                        static_cast<uint32_t>(event.type_index),
                                                        "Handler") +
                                                "__" + alias_index(event_index);
                    event_aliases_[event_index] = alias;
                    event_confidences_[event_index] = inherited
                                                      ? AliasConfidence::Inherited
                                                      : AliasConfidence::Guess;
                    event_sources_[event_index] = inherited
                                                  ? AliasSource::InterfaceVtable
                                                  : AliasSource::MetadataAccessor;
                    const std::string details = "type=" + event_type + ";add=" +
                                                std::to_string(event.add) + ";remove=" +
                                                std::to_string(event.remove);
                    const std::string descriptor = type_fingerprints_[type_index] +
                                                   "|event|local=" + std::to_string(local) +
                                                   "|type=" +
                                                   normalized_structure_name(event_type);
                    write_alias_row(output, "event", event_index, image_name, owner, owner_alias,
                                    event.token, "-1", name, alias, details,
                                    event_confidences_[event_index],
                                    event_sources_[event_index], descriptor);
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

                    if (!accessor_alias_prefix(name).empty()) {
                        std::string alias;
                        if (!inherited_method_names_[method_index].empty()) {
                            alias = inherited_member_alias(
                                    inherited_method_names_[method_index], method_index);
                            method_confidences_[method_index] = AliasConfidence::Inherited;
                            method_sources_[method_index] = AliasSource::InterfaceVtable;
                        } else {
                            uint32_t subject_type = static_cast<uint32_t>(method.return_type);
                            if (role != MethodRole::Getter && !parameters.empty()) {
                                subject_type = static_cast<uint32_t>(parameters.front().type_index);
                            }
                            const std::string subject = type_component(subject_type, "Value");
                            switch (role) {
                                case MethodRole::Getter: alias = "Get" + subject; break;
                                case MethodRole::Setter: alias = "Set" + subject; break;
                                case MethodRole::EventAdd: alias = "Add" + subject; break;
                                case MethodRole::EventRemove: alias = "Remove" + subject; break;
                                case MethodRole::EventRaise: alias = "Raise" + subject; break;
                                default: alias = "Method_" + subject; break;
                            }
                            alias += "__" + alias_index(method_index);
                            method_confidences_[method_index] = role == MethodRole::None
                                                               ? AliasConfidence::Structural
                                                               : AliasConfidence::Guess;
                            method_sources_[method_index] = role == MethodRole::None
                                                           ? AliasSource::MetadataIndex
                                                           : AliasSource::MetadataAccessor;
                        }
                        method_aliases_[method_index] = alias;
                        std::string details = "parameters=" +
                                              std::to_string(method.parameter_count) +
                                              ";role=" + role_name + ";signature=" + signature;
                        if (!inherited_method_names_[method_index].empty()) {
                            details += ";contract=" + inherited_method_names_[method_index];
                        }
                        write_alias_row(output, "method", method_index, image_name, owner,
                                        owner_alias, method.token, rva, name, alias, details,
                                        method_confidences_[method_index],
                                        method_sources_[method_index], method_descriptor);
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
                        write_alias_row(output, "parameter", global_parameter_index, image_name,
                                        owner, owner_alias, parameter.token, rva, parameter_name,
                                        parameter_alias, details, AliasConfidence::Exact,
                                        AliasSource::ParameterPosition, descriptor);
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
        LOGI("Generated deobfuscation map: %u structural aliases", aliases);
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
    std::vector<AliasConfidence> property_confidences_;
    std::vector<AliasSource> property_sources_;
    std::vector<AliasConfidence> event_confidences_;
    std::vector<AliasSource> event_sources_;
    std::vector<std::string> type_fingerprints_;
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
                           const std::vector<uint8_t> &metadata) {
    if (!libunity_base) {
        return false;
    }
    DumpGenerator generator(libunity_base, metadata, true);
    return generator.validate();
}

bool generate_dump_cs(const void *libunity_base,
                      const std::vector<uint8_t> &metadata,
                      const char *game_data_dir,
                      DumpResult &result) {
    if (!libunity_base || !game_data_dir) {
        return false;
    }
    const std::string files_dir = std::string(game_data_dir) + "/files/";
    const std::string path = files_dir + "dump.cs";
    const std::string readable_path = files_dir + "dump-readable.cs";
    const std::string aliases_path = files_dir + "deobfuscation-map.csv";
    LOGI("Generating canonical and readable dumps without exported IL2CPP APIs");
    DumpGenerator generator(libunity_base, metadata, false);
    return generator.generate(path, readable_path, aliases_path, result);
}

} // namespace standoff2
