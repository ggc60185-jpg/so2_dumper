//
// so2_dumper by kvuco.
//

#include "hack.h"
#include "log.h"
#include "media_store.h"
#include "standoff2_metadata.h"
#include "target.h"
#include "xdl.h"

#include <unistd.h>

namespace {

constexpr int kTriggerWaitAttempts = 30;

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
        bool overrides_ready = false;
        for (int attempt = 0; attempt < 5 && !overrides_ready; ++attempt) {
            overrides_ready = standoff2::media_store_read_ai_overrides(vm, ai_overrides);
            if (!overrides_ready) sleep(1);
        }
        if (!overrides_ready) {
            LOGW("AI overrides are unavailable through MediaStore; using no overrides");
            ai_overrides.clear();
        } else if (!ai_overrides.empty()) {
            LOGI("Loaded AI override input from Download/so2dumper: %zu bytes",
                 ai_overrides.size());
        }
        dumped = standoff2::dump_protected_metadata(trigger_info.dli_fbase,
                                                    trigger_info.dli_fname,
                                                    game_data_dir,
                                                    ai_overrides);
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
