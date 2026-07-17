//
// so2_dumper by kvuco.
//

#include "hack.h"
#include "log.h"
#include "media_store.h"
#include "standoff2_metadata.h"
#include "target.h"
#include "xdl.h"

#include <cstdio>
#include <fstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace {

constexpr int kTriggerWaitAttempts = 30;
constexpr size_t kMaximumOverrideSize = 4U * 1024U * 1024U;
constexpr char kOverrideHeader[] = "kind,structural_fingerprint,alias,reason\n";

bool read_override_inbox(const char *game_data_dir, std::string &path,
                         std::string &data) {
    path = std::string(game_data_dir) + "/files/ai-overrides-import.csv";
    struct stat status{};
    if (stat(path.c_str(), &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_size < 0 || static_cast<uint64_t>(status.st_size) >
                                  kMaximumOverrideSize) {
        return false;
    }
    data.resize(static_cast<size_t>(status.st_size));
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    if (!data.empty()) {
        input.read(data.data(), static_cast<std::streamsize>(data.size()));
    }
    return input.good() || (input.eof() && input.gcount() ==
                                             static_cast<std::streamsize>(data.size()));
}

} // namespace

void hack_start(const char *game_data_dir, JavaVM *vm) {
    void *trigger_handle = nullptr;
    for (int i = 0; i < kTriggerWaitAttempts; i++) {
        trigger_handle = xdl_open(kTargetLibraryName, XDL_DEFAULT);
        if (trigger_handle) {
            break;
        }
        sleep(1);
    }
    if (!trigger_handle) {
        LOGE("%s was not loaded by %s", kTargetLibraryName, kTargetPackageName);
        return;
    }

    xdl_info_t trigger_info{};
    bool dumped = false;
    if (xdl_info(trigger_handle, XDL_DI_DLINFO, &trigger_info) == 0) {
        std::string ai_overrides;
        std::string override_inbox;
        bool overrides_ready = read_override_inbox(
                game_data_dir, override_inbox, ai_overrides);
        if (overrides_ready) {
            if (standoff2::media_store_replace_ai_overrides(vm, ai_overrides)) {
                if (std::remove(override_inbox.c_str()) != 0) {
                    LOGW("Cannot consume AI override inbox %s", override_inbox.c_str());
                }
            } else {
                LOGW("Cannot publish imported AI overrides; keeping inbox for retry");
            }
            LOGI("Loaded atomically staged AI overrides: %zu bytes", ai_overrides.size());
            if (ai_overrides == kOverrideHeader ||
                ai_overrides == std::string_view(
                                        kOverrideHeader, sizeof(kOverrideHeader) - 2)) {
                ai_overrides.clear();
            }
        } else {
            for (int attempt = 0; attempt < 5 && !overrides_ready; ++attempt) {
                overrides_ready = standoff2::media_store_read_ai_overrides(vm, ai_overrides);
                if (!overrides_ready) sleep(1);
            }
        }
        if (!overrides_ready) {
            LOGW("AI overrides are unavailable through MediaStore; using no overrides");
            ai_overrides.clear();
        } else if (!ai_overrides.empty()) {
            LOGI("Loaded AI override input from Download/so2dumper: %zu bytes",
                 ai_overrides.size());
        }
        std::string app_version_name;
        int64_t app_version_code = 0;
        if (!standoff2::media_store_app_version(
                    vm, app_version_name, app_version_code)) {
            LOGW("Cannot read installed Standoff 2 version for diagnostics");
        }
        dumped = standoff2::dump_protected_metadata(
                trigger_info.dli_fbase, trigger_info.dli_fname, game_data_dir,
                ai_overrides, app_version_name,
                app_version_code > 0 ? std::to_string(app_version_code) : std::string());
    } else {
        LOGE("Unable to resolve loaded %s information", kTargetLibraryName);
    }
    xdl_close(trigger_handle);
    const bool exported = standoff2::media_store_export_outputs(vm, game_data_dir, dumped);
    if (dumped && exported) {
        LOGI("so2_dumper finished successfully");
    } else if (dumped) {
        LOGE("so2_dumper generated internal outputs but MediaStore export failed");
    } else {
        LOGE("so2_dumper failed for %s; inspect logcat", kTargetPackageName);
    }
}

void hack_prepare(std::string game_data_dir, JavaVM *vm) {
    LOGI("hack thread: %d", gettid());
    hack_start(game_data_dir.c_str(), vm);
}
