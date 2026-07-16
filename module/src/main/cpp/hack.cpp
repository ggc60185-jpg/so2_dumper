//
// so2_dumper by kvuco.
//

#include "hack.h"
#include "log.h"
#include "standoff2_metadata.h"
#include "target.h"
#include "xdl.h"

#include <unistd.h>

namespace {

constexpr int kTriggerWaitAttempts = 30;

} // namespace

void hack_start(const char *game_data_dir) {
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
        dumped = standoff2::dump_protected_metadata(trigger_info.dli_fbase,
                                                    trigger_info.dli_fname,
                                                    game_data_dir);
    } else {
        LOGE("Unable to resolve loaded %s information", kTargetLibraryName);
    }
    xdl_close(trigger_handle);
    if (dumped) {
        LOGI("so2_dumper finished successfully");
    } else {
        LOGE("so2_dumper failed for %s; inspect logcat", kTargetPackageName);
    }
}

void hack_prepare(std::string game_data_dir) {
    LOGI("hack thread: %d", gettid());
    hack_start(game_data_dir.c_str());
}
