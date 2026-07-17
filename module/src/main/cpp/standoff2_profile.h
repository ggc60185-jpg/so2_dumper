// so2_dumper by kvuco. Compile-time profiles for supported Standoff 2 builds.

#ifndef SO2_DUMPER_STANDOFF2_PROFILE_H
#define SO2_DUMPER_STANDOFF2_PROFILE_H

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace standoff2 {

struct ProfileCounts {
    uint32_t runtime_types;
    uint32_t type_definitions;
    uint32_t methods;
    uint32_t fields;
    uint32_t properties;
    uint32_t events;
    uint32_t field_defaults;
    uint32_t parameter_defaults;
    uint32_t generic_constraints;
    uint32_t field_offset_tables;
    uint32_t codegen_modules;
    uint32_t aliases;
};

struct VersionProfile {
    const char *id;
    const char *package_name;
    const char *game_version_name;
    const char *game_version_code;
    const char *unity_version;
    uint32_t metadata_version;

    uintptr_t metadata_offset;
    uintptr_t protected_type_definitions_offset;
    uintptr_t protected_generic_parameters_offset;
    uintptr_t code_registration_offset;
    uintptr_t metadata_registration_offset;
    uintptr_t runtime_image_span;
    uintptr_t text_start_rva;
    uintptr_t text_end_rva;
    uintptr_t rodata_start_rva;
    uintptr_t rodata_end_rva;
    uintptr_t data_start_rva;
    uintptr_t data_end_rva;
    size_t data_file_offset;
    uint32_t vtable_search_min_offset;
    uint32_t vtable_search_max_offset;
    uint32_t vtable_offset;
    uint32_t virtual_invoke_stride;

    uint64_t libunity_size;
    const char *libunity_sha256;
    uint64_t rebuilt_metadata_size;
    const char *rebuilt_metadata_sha256;
    uint64_t canonical_dump_size;
    const char *canonical_dump_sha256;
    ProfileCounts counts;
};

// Adding another supported Standoff 2 build only requires a new verified profile
// and its protected metadata section layout.
inline constexpr VersionProfile kSupportedProfiles[] = {
        {
                "standoff2-0.39.2-unity-6000.3.13f1-patched",
                "com.axlebolt.standoff2",
                "0.39.2",
                "203897",
                "6000.3.13f1_patched",
                39,
                0x01836360,
                0x00AEDCE4,
                0x0169E028,
                0x0A3290C0,
                0x0A329140,
                0x0C000000,
                0x04C26380,
                0x0A2D8AC8,
                0x0165AD00,
                0x035A6D20,
                0x0A939CC0,
                0x0AECC4F8,
                0x0A92DCC0,
                0x80,
                0x400,
                0x1A8,
                16,
                183242048,
                "2927ed2e4a8ca24632ae15e322f05d0566338a50b4b18af7aa14cb10b31dc7ed",
                23788108,
                "4d7051dae8ef04b372473294983bc5d5e36b0f1d42d86bfd4b244ac5effb5e78",
                41732992,
                "024ec7d2e9e1f88b6531b671b30d8c29665dfac4589c7bcd0f9f9cbd940a3af4",
                {94631, 32644, 194219, 119744, 40662, 653, 29489, 4510, 2447,
                 32644, 338, 107506},
        },
};

inline constexpr const VersionProfile &kActiveProfile = kSupportedProfiles[0];

inline constexpr const VersionProfile *profile_for_libunity(
        uint64_t size, std::string_view sha256) {
    for (const VersionProfile &profile : kSupportedProfiles) {
        if (profile.libunity_size == size && sha256 == profile.libunity_sha256) {
            return &profile;
        }
    }
    return nullptr;
}

inline constexpr const VersionProfile *profile_by_id(std::string_view id) {
    for (const VersionProfile &profile : kSupportedProfiles) {
        if (id == profile.id) {
            return &profile;
        }
    }
    return nullptr;
}

} // namespace standoff2

#endif // SO2_DUMPER_STANDOFF2_PROFILE_H
