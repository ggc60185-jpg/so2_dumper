// so2_dumper by kvuco. This target is intentionally limited to Standoff 2.

#ifndef SO2_DUMPER_TARGET_H
#define SO2_DUMPER_TARGET_H

#include "standoff2_profile.h"

inline constexpr const char *kTargetPackageName = standoff2::kActiveProfile.package_name;
inline constexpr char kTargetLibraryName[] = "libunity.so";

#endif // SO2_DUMPER_TARGET_H
