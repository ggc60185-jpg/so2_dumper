// so2_dumper by kvuco.

#include "standoff2_dump.h"

#include "log.h"
#include "sha256.h"

#include <algorithm>
#include <array>
#include <cmath>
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
constexpr uint64_t kExpectedDumpSize = 41732992;
constexpr char kExpectedDumpSha256[] =
        "81dae03d426bee818b995facf6524bf5ef510c7e73a0330f9c2feea6426a6ca4";
constexpr uint32_t kExpectedStructuralAliasCount = 95592;
constexpr uint64_t kExpectedAliasMapSize = 18678516;
constexpr char kExpectedAliasMapSha256[] =
        "0d2fb9a046fe6b0cc277046b384fb7ae13e09be5493fd92affbcabf21baac924";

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

    bool generate(const std::string &path, const std::string &aliases_path, DumpResult &result) {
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

        const bool generated = write_contents(output);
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
        if (result.dump_size != kExpectedDumpSize ||
            result.dump_sha256 != kExpectedDumpSha256 ||
            result.aliases != kExpectedStructuralAliasCount ||
            result.aliases_size != kExpectedAliasMapSize ||
            result.aliases_sha256 != kExpectedAliasMapSha256) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            LOGE("Generated output fingerprints do not match the supported build");
            return false;
        }
        if (std::rename(temporary_aliases_path.c_str(), aliases_path.c_str()) != 0) {
            std::remove(temporary_path.c_str());
            std::remove(temporary_aliases_path.c_str());
            LOGE("Cannot move generated alias map to %s", aliases_path.c_str());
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

    bool write_contents(std::ostream &output) {
        output << "// so2_dumper v1.3.0\n"
               << "// Address mode: ELF-relative (ASLR-independent)\n\n";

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
                if (!write_type(output, image_name, type_index, module->second)) {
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
        type_name_states_.assign(type_count_, 0);
        nested_type_name_states_.assign(type_count_, 0);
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

    std::string generic_parameters(int16_t container_index) {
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
            result += metadata_.string(parameter.name_index);
        }
        result += ">";
        return result;
    }

    bool write_generic_constraints(std::ostream &output, int16_t container_index,
                                   std::string_view prefix) {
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
                constraints.push_back(type_name(static_cast<uint32_t>(runtime_index)));
            }
            if (!value_type && (parameter.flags & kGenericDefaultConstructor) != 0) {
                constraints.emplace_back("new()");
            }
            if (constraints.empty()) {
                continue;
            }

            output << prefix << "where " << metadata_.string(parameter.name_index) << " : "
                   << constraints.front();
            for (size_t index = 1; index < constraints.size(); ++index) {
                output << ", " << constraints[index];
            }
            written_generic_constraints_ += static_cast<uint32_t>(constraints.size());
        }
        return !failed_;
    }

    std::string type_name(uint32_t index, bool nested = false, uint32_t depth = 0) {
        if (index >= type_count_ || depth > 32) {
            failed_ = true;
            return "InvalidType";
        }
        std::vector<std::string> &cache = nested ? nested_type_names_ : type_names_;
        std::vector<uint8_t> &states = nested ? nested_type_name_states_ : type_name_states_;
        if (states[index] == 2) {
            return cache[index];
        }
        if (states[index] == 1) {
            return "RecursiveType";
        }
        states[index] = 1;
        const uintptr_t pointer = read_value<uint64_t>(
                reinterpret_cast<const void *>(type_pointers_ + index * sizeof(uint64_t)));
        cache[index] = format_type(pointer, nested, depth + 1);
        states[index] = 2;
        return cache[index];
    }

    std::string type_name_at(uintptr_t pointer, bool nested, uint32_t depth) {
        const auto found = type_index_by_pointer_.find(pointer);
        if (found != type_index_by_pointer_.end()) {
            return type_name(found->second, nested, depth + 1);
        }
        return format_type(pointer, nested, depth + 1);
    }

    std::string format_type(uintptr_t pointer, bool nested, uint32_t depth) {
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
                return type_definition_name(type.data, nested, depth + 1);
            case 0x13:
            case 0x1E:
                return generic_parameter_name(type.data);
            case 0x0F:
                return type_name_at(type.data, false, depth + 1) + "*";
            case 0x10:
                return type_name_at(type.data, false, depth + 1) + "&";
            case 0x1D:
                return type_name_at(type.data, false, depth + 1) + "[]";
            case 0x14:
                return array_type_name(type.data, depth + 1);
            case 0x15:
                return generic_instance_name(type.data, depth + 1);
            default: {
                char buffer[24];
                std::snprintf(buffer, sizeof(buffer), "Type_0x%02X", type.kind);
                return buffer;
            }
        }
    }

    std::string type_definition_name(uintptr_t handle, bool nested, uint32_t depth) {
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
            result = type_name(static_cast<uint32_t>(definition.declaring_type_index), true, depth + 1);
            result += '.';
        }
        std::string name(metadata_.string(definition.name_index));
        if (definition.generic_container_index >= 0) {
            const size_t marker = name.find('`');
            if (marker != std::string::npos) {
                name.resize(marker);
            }
            if (!nested) {
                name += generic_parameters(definition.generic_container_index);
            }
        }
        result += name;
        return result;
    }

    std::string generic_parameter_name(uintptr_t handle) {
        const uintptr_t start = base_ + kProtectedMetadataOffset + kProtectedGenericParametersOffset;
        if (handle < start || (handle - start) % 14 != 0) {
            failed_ = true;
            return "InvalidGenericParameter";
        }
        const uint64_t index = (handle - start) / 14;
        const uint8_t *parameter = metadata_.record(kGenericParameters, index, 14);
        if (!parameter) {
            failed_ = true;
            return "InvalidGenericParameter";
        }
        return std::string(metadata_.string(read_value<uint32_t>(parameter + 2)));
    }

    std::string array_type_name(uintptr_t pointer, uint32_t depth) {
        if (!address_valid(pointer, 40)) {
            failed_ = true;
            return "InvalidArray";
        }
        const uintptr_t element = read_value<uint64_t>(reinterpret_cast<const void *>(pointer + 16));
        const uint8_t rank = static_cast<uint8_t>(
                read_value<uint64_t>(reinterpret_cast<const void *>(pointer + 32)) & 0xFF);
        std::string result = type_name_at(element, false, depth + 1);
        result += '[';
        if (rank > 1) {
            result.append(rank - 1, ',');
        }
        result += ']';
        return result;
    }

    std::string generic_instance_name(uintptr_t pointer, uint32_t depth) {
        if (!address_valid(pointer, 32)) {
            failed_ = true;
            return "InvalidGenericInstance";
        }
        const uintptr_t class_instance = read_value<uint64_t>(
                reinterpret_cast<const void *>(pointer + 8));
        const uintptr_t type_pointer = read_value<uint64_t>(
                reinterpret_cast<const void *>(pointer + 16));
        std::string result = type_name_at(type_pointer, true, depth + 1);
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
            result += type_name_at(argument, false, depth + 1);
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
        if (name.size() != 15) {
            return false;
        }
        return std::all_of(name.begin(), name.end(),
                           [](char value) { return value >= 'A' && value <= 'H'; });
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

    static void write_alias_row(std::ostream &output, std::string_view kind, uint32_t index,
                                std::string_view image, std::string_view owner,
                                std::string_view owner_alias, uint32_t token,
                                std::string_view rva, std::string_view original,
                                std::string_view alias, std::string_view details) {
        output << csv_escape(kind) << ',' << index << ',' << csv_escape(image) << ','
               << csv_escape(owner) << ',' << csv_escape(owner_alias) << ','
               << csv_escape(hex_value(token)) << ',' << csv_escape(rva) << ','
               << csv_escape(original) << ',' << csv_escape(alias) << ','
               << csv_escape("structural") << ',' << csv_escape(details) << '\n';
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

    bool write_alias_map(const std::string &temporary_path, DumpResult &result) {
        HashingFileBuffer buffer;
        if (!buffer.open(temporary_path)) {
            LOGE("Cannot open %s", temporary_path.c_str());
            return false;
        }
        std::ostream output(&buffer);
        output << "kind,index,image,owner,owner_alias,token,rva,original,alias,confidence,details\n";
        uint32_t aliases = 0;

        std::vector<std::string> aliases_by_runtime_type(type_count_);
        std::unordered_map<std::string, std::string> aliases_by_original_name;
        for (uint32_t type_index = 0;
             type_index < kExpectedTypeDefinitionCount && !failed_;
             ++type_index) {
            TypeDefinition definition{};
            if (!read_type_definition(type_index, definition) ||
                definition.byval_type_index < 0 ||
                static_cast<uint32_t>(definition.byval_type_index) >= type_count_) {
                failed_ = true;
                break;
            }
            if (is_obfuscated_name(metadata_.string(definition.name_index))) {
                const std::string alias = type_alias(definition, type_index);
                aliases_by_runtime_type[static_cast<uint32_t>(definition.byval_type_index)] = alias;
                aliases_by_original_name.emplace(
                        std::string(metadata_.string(definition.name_index)), alias);
            }
        }
        const auto type_component = [this, &aliases_by_runtime_type, &aliases_by_original_name](
                uint32_t runtime_type_index, std::string_view fallback) {
            if (runtime_type_index < aliases_by_runtime_type.size() &&
                !aliases_by_runtime_type[runtime_type_index].empty()) {
                return aliases_by_runtime_type[runtime_type_index];
            }
            const std::string runtime_name = type_name(runtime_type_index);
            const auto structural = aliases_by_original_name.find(alias_key(runtime_name));
            if (structural != aliases_by_original_name.end()) {
                return structural->second;
            }
            return alias_component(runtime_name, fallback);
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
                const std::string owner_alias =
                        aliases_by_runtime_type[static_cast<uint32_t>(definition.byval_type_index)]
                                .empty()
                        ? owner
                        : aliases_by_runtime_type[
                                static_cast<uint32_t>(definition.byval_type_index)];
                if (is_obfuscated_name(raw_type_name)) {
                    const std::string parent = definition.parent_index >= 0
                                               ? type_name(static_cast<uint32_t>(definition.parent_index))
                                               : std::string();
                    const std::string details = "base=" + parent + ";namespace=" +
                                                std::string(metadata_.string(definition.namespace_index));
                    write_alias_row(output, "type", type_index, image_name, "", "",
                                    definition.token, "-1", raw_type_name,
                                    type_alias(definition, type_index), details);
                    ++aliases;
                }

                std::vector<std::string_view> method_roles(definition.method_count);

                for (uint32_t local = 0; local < definition.field_count; ++local) {
                    const uint32_t field_index = static_cast<uint32_t>(definition.field_start) + local;
                    FieldDefinition field{};
                    if (!read_field(field_index, field) || field.type_index < 0 ||
                        static_cast<uint32_t>(field.type_index) >= type_count_) {
                        failed_ = true;
                        break;
                    }
                    const std::string_view name = metadata_.string(field.name_index);
                    if (!is_obfuscated_name(name)) {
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
                    const std::string alias = "Field_" +
                                              type_component(
                                                      static_cast<uint32_t>(field.type_index),
                                                      "Value") +
                                              '_' + alias_index(field_index);
                    const std::string details = "type=" + field_type + ";static=" +
                                                (is_static ? "true" : "false") + ";offset=" +
                                                (offset < 0 ? "-1" : hex_value(offset));
                    write_alias_row(output, "field", field_index, image_name, owner, owner_alias,
                                    field.token, "-1", name, alias, details);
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
                    if (property.get >= 0 &&
                        static_cast<uint32_t>(property.get) < method_roles.size()) {
                        method_roles[static_cast<uint32_t>(property.get)] = "Getter";
                    }
                    if (property.set >= 0 &&
                        static_cast<uint32_t>(property.set) < method_roles.size()) {
                        method_roles[static_cast<uint32_t>(property.set)] = "Setter";
                    }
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
                    const std::string alias = "Property_" +
                                              type_component(
                                                      static_cast<uint32_t>(property_type),
                                                      "Value") +
                                              '_' + alias_index(property_index);
                    const std::string details = "type=" + value_type + ";get=" +
                                                std::to_string(property.get) + ";set=" +
                                                std::to_string(property.set);
                    write_alias_row(output, "property", property_index, image_name, owner,
                                    owner_alias, property.token, "-1", name, alias, details);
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
                    if (event.add >= 0 && static_cast<uint32_t>(event.add) < method_roles.size()) {
                        method_roles[static_cast<uint32_t>(event.add)] = "EventAdd";
                    }
                    if (event.remove >= 0 &&
                        static_cast<uint32_t>(event.remove) < method_roles.size()) {
                        method_roles[static_cast<uint32_t>(event.remove)] = "EventRemove";
                    }
                    if (event.raise >= 0 &&
                        static_cast<uint32_t>(event.raise) < method_roles.size()) {
                        method_roles[static_cast<uint32_t>(event.raise)] = "EventRaise";
                    }
                    if (!is_obfuscated_name(name)) {
                        continue;
                    }
                    const std::string event_type = type_name(static_cast<uint32_t>(event.type_index));
                    const std::string alias = "Event_" +
                                              type_component(
                                                      static_cast<uint32_t>(event.type_index),
                                                      "Handler") +
                                              '_' + alias_index(event_index);
                    const std::string details = "type=" + event_type + ";add=" +
                                                std::to_string(event.add) + ";remove=" +
                                                std::to_string(event.remove);
                    write_alias_row(output, "event", event_index, image_name, owner, owner_alias,
                                    event.token, "-1", name, alias, details);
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
                    std::string prefix;
                    if (is_obfuscated_name(name)) {
                        prefix = method_roles[local].empty()
                                 ? "Method"
                                 : std::string(method_roles[local]);
                    } else {
                        prefix = accessor_alias_prefix(name);
                    }
                    if (prefix.empty()) {
                        continue;
                    }
                    const std::string return_type = type_name(static_cast<uint32_t>(method.return_type));
                    std::string signature = return_type + " " + std::string(name) + '(';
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
                        if (parameter_index) {
                            signature += ", ";
                        }
                        signature += type_name(static_cast<uint32_t>(parameter.type_index));
                    }
                    signature += ')';
                    const uintptr_t pointer = method_pointer(module->second, method);
                    const std::string rva = pointer ? hex_value(pointer - base_) : "-1";
                    std::string alias = prefix;
                    if (prefix == "Method" || prefix == "Getter") {
                        alias += '_' + type_component(
                                static_cast<uint32_t>(method.return_type), "Value");
                    }
                    alias += '_' + alias_index(method_index);
                    const std::string details = "parameters=" +
                                                std::to_string(method.parameter_count) +
                                                ";signature=" + signature;
                    write_alias_row(output, "method", method_index, image_name, owner, owner_alias,
                                    method.token, rva, name, alias, details);
                    ++aliases;
                }
            }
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

    bool write_fields(std::ostream &output, uint32_t type_index,
                      const TypeDefinition &definition) {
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
            output << type_name(static_cast<uint32_t>(field.type_index)) << ' '
                   << metadata_.string(field.name_index);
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

    bool write_properties(std::ostream &output, const TypeDefinition &definition) {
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
                output << "\t// unknown property " << metadata_.string(property.name_index) << "\n";
                continue;
            }
            if (property_type < 0 || static_cast<uint32_t>(property_type) >= type_count_) {
                return false;
            }
            output << "\t// Token: 0x" << std::hex << std::uppercase << property.token
                   << std::dec << std::nouppercase << "\n\t";
            write_method_modifiers(output, accessor.flags);
            output << type_name(static_cast<uint32_t>(property_type)) << ' '
                   << metadata_.string(property.name_index) << " { ";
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

    bool write_events(std::ostream &output, const TypeDefinition &definition) {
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
            output << "event " << type_name(static_cast<uint32_t>(event.type_index)) << ' '
                   << metadata_.string(event.name_index) << ";\n";
            ++written_events_;
        }
        return !failed_;
    }

    bool write_methods(std::ostream &output, const TypeDefinition &definition,
                       const ModuleInfo &module) {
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
            output << type_name(static_cast<uint32_t>(method.return_type)) << ' '
                   << metadata_.string(method.name_index);
            if (method.generic_container_index >= 0) {
                output << generic_parameters(method.generic_container_index);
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
                output << type_name(static_cast<uint32_t>(parameter.type_index)) << ' '
                       << metadata_.string(parameter.name_index);
                if (!write_default_value(output, parameter_defaults_, global_parameter_index, false)) {
                    return false;
                }
            }
            output << ')';
            if (!write_generic_constraints(output, method.generic_container_index, " ")) {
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
                    int64_t type_index, const ModuleInfo &module) {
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
        output << type_name(static_cast<uint32_t>(definition.byval_type_index));

        std::vector<std::string> extends;
        if (!definition.is_value_type() && !definition.is_enum() && definition.parent_index >= 0) {
            const std::string parent = type_name(static_cast<uint32_t>(definition.parent_index));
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
            extends.push_back(type_name(static_cast<uint32_t>(runtime_index)));
        }
        if (!extends.empty()) {
            output << " : " << extends.front();
            for (size_t index = 1; index < extends.size(); ++index) {
                output << ", " << extends[index];
            }
        }
        if (!write_generic_constraints(output, definition.generic_container_index, "\n")) {
            return false;
        }
        output << "\n{";
        if (!write_fields(output, static_cast<uint32_t>(type_index), definition) ||
            !write_properties(output, definition) ||
            !write_events(output, definition) ||
            !write_methods(output, definition, module)) {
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
    std::vector<uint8_t> type_name_states_;
    std::vector<uint8_t> nested_type_name_states_;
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
    const std::string aliases_path = files_dir + "deobfuscation-map.csv";
    LOGI("Generating dump.cs without exported IL2CPP APIs");
    DumpGenerator generator(libunity_base, metadata, false);
    return generator.generate(path, aliases_path, result);
}

} // namespace standoff2
