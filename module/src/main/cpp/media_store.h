// so2_dumper by kvuco. Scoped-storage bridge for AI-ready exports.

#ifndef SO2_DUMPER_MEDIA_STORE_H
#define SO2_DUMPER_MEDIA_STORE_H

#include <jni.h>

#include <cstdint>
#include <string>
#include <string_view>

namespace standoff2 {

bool media_store_read_ai_overrides(JavaVM *vm, std::string &data);
bool media_store_replace_ai_overrides(JavaVM *vm, std::string_view data);
bool media_store_app_version(JavaVM *vm, std::string &version_name,
                             int64_t &version_code);
bool media_store_export_outputs(JavaVM *vm, const char *game_data_dir,
                                bool dump_success);

} // namespace standoff2

#endif // SO2_DUMPER_MEDIA_STORE_H
