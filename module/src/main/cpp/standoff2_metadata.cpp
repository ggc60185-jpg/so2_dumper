// so2_dumper by kvuco.

#include "standoff2_metadata.h"

#include "log.h"
#include "standoff2_dump.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace standoff2 {
namespace {

constexpr uint32_t kMetadataOffset = 0x1836360;
constexpr uint32_t kMetadataVersion = 39;
constexpr uint32_t kMetadataMagic = 0xFAB11BAF;
constexpr size_t kSectionCount = 31;
constexpr size_t kHeaderSize = 8 + kSectionCount * 12;
constexpr size_t kExpectedOutputSize = 23788108;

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

bool rebuild(const uint8_t *libunity_base, std::vector<uint8_t> &output) {
    const uint8_t *metadata = libunity_base + kMetadataOffset;
    if (!is_supported_build(metadata)) {
        return false;
    }

    output.assign(kHeaderSize, 0);
    write_u32(output.data(), 0, kMetadataMagic);
    write_u32(output.data(), 4, kMetadataVersion);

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

    return output.size() == kExpectedOutputSize;
}

} // namespace

bool dump_protected_metadata(const void *libunity_base,
                             const char *libunity_path,
                             const char *game_data_dir) {
    if (!libunity_base || !game_data_dir) {
        return false;
    }

    std::vector<uint8_t> metadata;
    if (!rebuild(static_cast<const uint8_t *>(libunity_base), metadata)) {
        LOGW("libunity does not match supported Standoff 2 Unity 6000.3.13f1_patched layout");
        return false;
    }

    const std::string files_dir = std::string(game_data_dir) + "/files/";
    const std::string metadata_path = files_dir + "global-metadata.dat";
    std::ofstream metadata_stream(metadata_path, std::ios::binary | std::ios::trunc);
    if (!metadata_stream) {
        LOGE("Cannot open %s", metadata_path.c_str());
        return false;
    }
    metadata_stream.write(reinterpret_cast<const char *>(metadata.data()),
                          static_cast<std::streamsize>(metadata.size()));
    metadata_stream.close();
    if (!metadata_stream) {
        LOGE("Failed writing %s", metadata_path.c_str());
        return false;
    }

    const std::string dump_path = files_dir + "dump.cs";
    if (!generate_dump_cs(libunity_base, metadata, game_data_dir)) {
        LOGE("Failed generating %s", dump_path.c_str());
        return false;
    }

    const std::string info_path = files_dir + "so2-dump-info.txt";
    std::ofstream info_stream(info_path, std::ios::trunc);
    if (info_stream) {
        info_stream << "package=com.axlebolt.standoff2\n"
                    << "unity=6000.3.13f1_patched\n"
                    << "metadata_version=39\n"
                    << "metadata=" << metadata_path << "\n"
                    << "dump_cs=" << dump_path << "\n"
                    << "libunity=" << (libunity_path ? libunity_path : "libunity.so") << "\n"
                    << "project=so2_dumper\n"
                    << "author=kvuco\n";
    }

    LOGI("so2_dumper rebuilt metadata: %s (%zu bytes)", metadata_path.c_str(), metadata.size());
    return true;
}

} // namespace standoff2
