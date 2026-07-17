// so2_dumper by kvuco.

#include "media_store.h"

#include "log.h"

#include <array>
#include <cerrno>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace standoff2 {
namespace {

constexpr char kCollectionUri[] = "content://media/external/downloads";
constexpr char kRelativePath[] = "Download/so2dumper/";
constexpr char kOverrideHeader[] = "kind,structural_fingerprint,alias,reason\n";
constexpr size_t kMaximumOverrideSize = 4U * 1024U * 1024U;
constexpr size_t kTransferBufferSize = 256U * 1024U;

struct Artifact {
    const char *name;
    const char *mime_type;
};

constexpr Artifact kArtifacts[] = {
        {"global-metadata.dat", "application/octet-stream"},
        // MediaProvider rewrites unknown text/plain extensions to .txt. Binary MIME
        // preserves the required .cs display names while keeping the bytes unchanged.
        {"dump.cs", "application/octet-stream"},
        {"dump-readable.cs", "application/octet-stream"},
        {"deobfuscation-map.csv", "text/csv"},
        {"semantic-xrefs.csv", "text/csv"},
        {"version-diff.csv", "text/csv"},
        {"event-di-graph.csv", "text/csv"},
        {"native-symbols.csv", "text/csv"},
        {"ida-import.py", "text/x-python"},
        {"ghidra-import.py", "text/x-python"},
        {"ai-context.jsonl", "application/x-ndjson"},
        {"ai-context-index.csv", "text/csv"},
        {"so2-query.py", "text/x-python"},
        {"so2ctl.py", "text/x-python"},
        {"ai-overrides-status.csv", "text/csv"},
        {"ai-overrides.example.csv", "text/csv"},
        {"unsupported-build.json", "application/json"},
        {"so2-dump-error.txt", "text/plain"},
        {"so2-dump-info.txt", "text/plain"},
};

class AttachedEnvironment {
public:
    explicit AttachedEnvironment(JavaVM *vm) : vm_(vm) {
        if (!vm_) return;
        void *current = nullptr;
        const jint status = vm_->GetEnv(&current, JNI_VERSION_1_6);
        if (status == JNI_OK) {
            env_ = static_cast<JNIEnv *>(current);
        } else if (status == JNI_EDETACHED &&
                   vm_->AttachCurrentThread(&env_, nullptr) == JNI_OK) {
            attached_ = true;
        }
    }

    ~AttachedEnvironment() {
        if (attached_ && vm_) vm_->DetachCurrentThread();
    }

    JNIEnv *get() const { return env_; }

private:
    JavaVM *vm_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool attached_ = false;
};

class MediaStoreBridge {
public:
    explicit MediaStoreBridge(JNIEnv *env) : env_(env) {}

    ~MediaStoreBridge() {
        if (!env_) return;
        if (collection_) env_->DeleteLocalRef(collection_);
        if (resolver_) env_->DeleteLocalRef(resolver_);
        if (application_) env_->DeleteLocalRef(application_);
    }

    bool initialize() {
        if (!env_) return false;
        jclass activity_thread = env_->FindClass("android/app/ActivityThread");
        if (exception("ActivityThread") || !activity_thread) return false;
        const jmethodID current_application = env_->GetStaticMethodID(
                activity_thread, "currentApplication", "()Landroid/app/Application;");
        if (exception("currentApplication method") || !current_application) {
            env_->DeleteLocalRef(activity_thread);
            return false;
        }
        application_ = env_->CallStaticObjectMethod(activity_thread, current_application);
        env_->DeleteLocalRef(activity_thread);
        if (exception("currentApplication") || !application_) return false;

        jclass context = env_->FindClass("android/content/Context");
        if (exception("Context") || !context) return false;
        const jmethodID get_resolver = env_->GetMethodID(
                context, "getContentResolver", "()Landroid/content/ContentResolver;");
        env_->DeleteLocalRef(context);
        if (exception("getContentResolver method") || !get_resolver) return false;
        resolver_ = env_->CallObjectMethod(application_, get_resolver);
        if (exception("getContentResolver") || !resolver_) return false;

        jclass uri = env_->FindClass("android/net/Uri");
        if (exception("Uri") || !uri) return false;
        const jmethodID parse = env_->GetStaticMethodID(
                uri, "parse", "(Ljava/lang/String;)Landroid/net/Uri;");
        if (exception("Uri.parse method") || !parse) {
            env_->DeleteLocalRef(uri);
            return false;
        }
        jstring collection_text = env_->NewStringUTF(kCollectionUri);
        collection_ = env_->CallStaticObjectMethod(uri, parse, collection_text);
        env_->DeleteLocalRef(collection_text);
        env_->DeleteLocalRef(uri);
        return !exception("Uri.parse") && collection_;
    }

    bool app_version(std::string &version_name, int64_t &version_code) {
        version_name.clear();
        version_code = 0;
        if (!application_) return false;

        jclass context = env_->FindClass("android/content/Context");
        const jmethodID get_package_manager = context
                                              ? env_->GetMethodID(
                                                        context, "getPackageManager",
                                                        "()Landroid/content/pm/PackageManager;")
                                              : nullptr;
        const jmethodID get_package_name = context
                                           ? env_->GetMethodID(
                                                     context, "getPackageName",
                                                     "()Ljava/lang/String;")
                                           : nullptr;
        if (context) env_->DeleteLocalRef(context);
        if (exception("Context package methods") || !get_package_manager ||
            !get_package_name) {
            return false;
        }
        jobject manager = env_->CallObjectMethod(application_, get_package_manager);
        jstring package_name = static_cast<jstring>(
                env_->CallObjectMethod(application_, get_package_name));
        if (exception("Context package values") || !manager || !package_name) {
            if (manager) env_->DeleteLocalRef(manager);
            if (package_name) env_->DeleteLocalRef(package_name);
            return false;
        }

        jclass manager_class = env_->FindClass("android/content/pm/PackageManager");
        const jmethodID get_package_info = manager_class
                                           ? env_->GetMethodID(
                                                     manager_class, "getPackageInfo",
                                                     "(Ljava/lang/String;I)"
                                                     "Landroid/content/pm/PackageInfo;")
                                           : nullptr;
        if (manager_class) env_->DeleteLocalRef(manager_class);
        jobject package_info = get_package_info
                               ? env_->CallObjectMethod(
                                         manager, get_package_info, package_name, 0)
                               : nullptr;
        env_->DeleteLocalRef(manager);
        env_->DeleteLocalRef(package_name);
        if (exception("PackageManager.getPackageInfo") || !package_info) return false;

        jclass info_class = env_->GetObjectClass(package_info);
        const jfieldID name_field = info_class
                                    ? env_->GetFieldID(
                                              info_class, "versionName", "Ljava/lang/String;")
                                    : nullptr;
        const jmethodID get_long_version = info_class
                                           ? env_->GetMethodID(
                                                     info_class, "getLongVersionCode", "()J")
                                           : nullptr;
        if (exception("PackageInfo version members") || !name_field ||
            !get_long_version) {
            if (info_class) env_->DeleteLocalRef(info_class);
            env_->DeleteLocalRef(package_info);
            return false;
        }
        jstring version = static_cast<jstring>(
                env_->GetObjectField(package_info, name_field));
        const jlong code = env_->CallLongMethod(package_info, get_long_version);
        if (exception("PackageInfo version values") || !version || code < 0) {
            if (version) env_->DeleteLocalRef(version);
            env_->DeleteLocalRef(info_class);
            env_->DeleteLocalRef(package_info);
            return false;
        }
        const char *characters = env_->GetStringUTFChars(version, nullptr);
        if (exception("PackageInfo versionName UTF") || !characters) {
            env_->DeleteLocalRef(version);
            env_->DeleteLocalRef(info_class);
            env_->DeleteLocalRef(package_info);
            return false;
        }
        version_name.assign(characters);
        version_code = static_cast<int64_t>(code);
        env_->ReleaseStringUTFChars(version, characters);
        env_->DeleteLocalRef(version);
        env_->DeleteLocalRef(info_class);
        env_->DeleteLocalRef(package_info);
        return !exception("PackageInfo version cleanup");
    }

    bool read(std::string_view name, std::string &data, bool &found) {
        data.clear();
        found = false;
        bool query_ok = false;
        uint64_t ignored_size = 0;
        jobject item = query_item(name, ignored_size, query_ok);
        if (!query_ok) return false;
        if (!item) return true;
        found = true;

        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID open = resolver_class
                               ? env_->GetMethodID(resolver_class, "openInputStream",
                                                  "(Landroid/net/Uri;)Ljava/io/InputStream;")
                               : nullptr;
        if (exception("openInputStream method") || !open) {
            if (resolver_class) env_->DeleteLocalRef(resolver_class);
            env_->DeleteLocalRef(item);
            return false;
        }
        jobject stream = env_->CallObjectMethod(resolver_, open, item);
        env_->DeleteLocalRef(resolver_class);
        env_->DeleteLocalRef(item);
        if (exception("openInputStream") || !stream) return false;

        jclass stream_class = env_->FindClass("java/io/InputStream");
        const jmethodID read_method = stream_class
                                      ? env_->GetMethodID(stream_class, "read", "([B)I")
                                      : nullptr;
        const jmethodID close_method = stream_class
                                       ? env_->GetMethodID(stream_class, "close", "()V")
                                       : nullptr;
        if (exception("InputStream methods") || !read_method || !close_method) {
            if (stream_class) env_->DeleteLocalRef(stream_class);
            env_->DeleteLocalRef(stream);
            return false;
        }
        jbyteArray buffer = env_->NewByteArray(static_cast<jsize>(64U * 1024U));
        bool ok = !exception("InputStream buffer") && buffer != nullptr;
        while (ok) {
            const jint count = env_->CallIntMethod(stream, read_method, buffer);
            if (exception("InputStream.read")) {
                ok = false;
                break;
            }
            if (count < 0) break;
            if (count == 0) continue;
            if (data.size() > kMaximumOverrideSize - static_cast<size_t>(count)) {
                ok = false;
                break;
            }
            const size_t offset = data.size();
            data.resize(offset + static_cast<size_t>(count));
            env_->GetByteArrayRegion(buffer, 0, count,
                                     reinterpret_cast<jbyte *>(data.data() + offset));
            if (exception("GetByteArrayRegion")) ok = false;
        }
        env_->CallVoidMethod(stream, close_method);
        if (exception("InputStream.close")) ok = false;
        if (buffer) env_->DeleteLocalRef(buffer);
        env_->DeleteLocalRef(stream_class);
        env_->DeleteLocalRef(stream);
        if (!ok) data.clear();
        return ok;
    }

    bool sync_file(std::string_view name, const std::string &source_path,
                   std::string_view mime_type, bool force) {
        struct stat status{};
        if (stat(source_path.c_str(), &status) != 0 || !S_ISREG(status.st_mode) ||
            status.st_size < 0) {
            const bool removed = !force || delete_existing(name);
            if (!removed) {
                LOGE("Cannot remove stale MediaStore item %.*s",
                     static_cast<int>(name.size()), name.data());
            }
            return removed;
        }
        const uint64_t source_size = static_cast<uint64_t>(status.st_size);
        bool query_ok = false;
        uint64_t existing_size = 0;
        jobject existing = query_item(name, existing_size, query_ok);
        if (!query_ok) {
            LOGE("Cannot query MediaStore item %.*s",
                 static_cast<int>(name.size()), name.data());
            return false;
        }
        if (existing) env_->DeleteLocalRef(existing);
        if (!force && existing_size == source_size) return true;

        std::ifstream input(source_path, std::ios::binary);
        if (!input) {
            LOGE("Cannot open export source %s", source_path.c_str());
            return false;
        }
        const std::string temporary_name = ".so2dumper-" + std::to_string(getpid()) + "-" +
                                           std::to_string(sequence_++) + ".tmp";
        jobject pending = insert_pending(temporary_name, mime_type);
        if (!pending) {
            LOGE("Cannot insert pending MediaStore item for %.*s",
                 static_cast<int>(name.size()), name.data());
            return false;
        }
        const bool written = write_stream(pending, input);
        input.close();
        const bool deleted = written && delete_existing(name);
        const bool committed = deleted && commit_pending(pending, name, mime_type);
        if (!written || !deleted || !committed) {
            LOGE("Cannot publish MediaStore item %.*s: write=%d delete=%d commit=%d",
                 static_cast<int>(name.size()), name.data(), written, deleted, committed);
            delete_uri(pending);
            env_->DeleteLocalRef(pending);
            return false;
        }
        env_->DeleteLocalRef(pending);
        bool final_query_ok = false;
        uint64_t final_size = 0;
        jobject final_item = query_item(name, final_size, final_query_ok);
        if (final_item) env_->DeleteLocalRef(final_item);
        if (!final_query_ok || final_size != source_size) {
            LOGE("MediaStore verification failed for %.*s: query=%d size=%llu/%llu",
                 static_cast<int>(name.size()), name.data(), final_query_ok,
                 static_cast<unsigned long long>(final_size),
                 static_cast<unsigned long long>(source_size));
        }
        return final_query_ok && final_size == source_size;
    }

    bool ensure_text_file(std::string_view name, std::string_view content,
                          std::string_view mime_type) {
        bool query_ok = false;
        uint64_t existing_size = 0;
        jobject existing = query_item(name, existing_size, query_ok);
        if (!query_ok) return false;
        if (existing) {
            env_->DeleteLocalRef(existing);
            return true;
        }
        const std::string temporary_name = ".so2dumper-" + std::to_string(getpid()) + "-" +
                                           std::to_string(sequence_++) + ".tmp";
        jobject pending = insert_pending(temporary_name, mime_type);
        if (!pending) return false;
        const bool written = write_bytes(pending, content);
        if (!written || !commit_pending(pending, name, mime_type)) {
            delete_uri(pending);
            env_->DeleteLocalRef(pending);
            return false;
        }
        env_->DeleteLocalRef(pending);
        return true;
    }

    bool replace_text_file(std::string_view name, std::string_view content,
                           std::string_view mime_type) {
        const std::string temporary_name = ".so2dumper-" + std::to_string(getpid()) + "-" +
                                           std::to_string(sequence_++) + ".tmp";
        jobject pending = insert_pending(temporary_name, mime_type);
        if (!pending) return false;
        const bool written = write_bytes(pending, content);
        if (!written || !delete_existing(name) ||
            !commit_pending(pending, name, mime_type)) {
            delete_uri(pending);
            env_->DeleteLocalRef(pending);
            return false;
        }
        env_->DeleteLocalRef(pending);
        return true;
    }

    bool remove(std::string_view name) {
        return delete_existing(name);
    }

private:
    bool exception(const char *operation) {
        if (!env_->ExceptionCheck()) return false;
        env_->ExceptionClear();
        LOGE("MediaStore JNI failure during %s", operation);
        return true;
    }

    jobjectArray selection_arguments(std::string_view name) {
        jclass string_class = env_->FindClass("java/lang/String");
        if (exception("String class") || !string_class) return nullptr;
        jobjectArray values = env_->NewObjectArray(2, string_class, nullptr);
        env_->DeleteLocalRef(string_class);
        if (exception("selection arguments") || !values) return nullptr;
        jstring file_name = env_->NewStringUTF(std::string(name).c_str());
        jstring path = env_->NewStringUTF(kRelativePath);
        env_->SetObjectArrayElement(values, 0, file_name);
        env_->SetObjectArrayElement(values, 1, path);
        env_->DeleteLocalRef(file_name);
        env_->DeleteLocalRef(path);
        if (exception("selection argument values")) {
            env_->DeleteLocalRef(values);
            return nullptr;
        }
        return values;
    }

    jobject query_item(std::string_view name, uint64_t &size, bool &ok) {
        ok = false;
        size = std::numeric_limits<uint64_t>::max();
        jclass string_class = env_->FindClass("java/lang/String");
        if (exception("String projection class") || !string_class) return nullptr;
        jobjectArray projection = env_->NewObjectArray(2, string_class, nullptr);
        jstring id_column = env_->NewStringUTF("_id");
        jstring size_column = env_->NewStringUTF("_size");
        env_->SetObjectArrayElement(projection, 0, id_column);
        env_->SetObjectArrayElement(projection, 1, size_column);
        env_->DeleteLocalRef(id_column);
        env_->DeleteLocalRef(size_column);
        env_->DeleteLocalRef(string_class);
        jobjectArray arguments = selection_arguments(name);
        jstring selection = env_->NewStringUTF("_display_name=? AND relative_path=?");
        if (exception("query arguments") || !projection || !arguments || !selection) {
            if (projection) env_->DeleteLocalRef(projection);
            if (arguments) env_->DeleteLocalRef(arguments);
            if (selection) env_->DeleteLocalRef(selection);
            return nullptr;
        }
        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID query = resolver_class
                                ? env_->GetMethodID(
                                          resolver_class, "query",
                                          "(Landroid/net/Uri;[Ljava/lang/String;Ljava/lang/String;"
                                          "[Ljava/lang/String;Ljava/lang/String;)Landroid/database/Cursor;")
                                : nullptr;
        if (exception("ContentResolver.query method") || !query) {
            if (resolver_class) env_->DeleteLocalRef(resolver_class);
            env_->DeleteLocalRef(projection);
            env_->DeleteLocalRef(arguments);
            env_->DeleteLocalRef(selection);
            return nullptr;
        }
        jobject cursor = env_->CallObjectMethod(resolver_, query, collection_, projection,
                                                selection, arguments, nullptr);
        env_->DeleteLocalRef(resolver_class);
        env_->DeleteLocalRef(projection);
        env_->DeleteLocalRef(arguments);
        env_->DeleteLocalRef(selection);
        if (exception("ContentResolver.query") || !cursor) return nullptr;

        jclass cursor_class = env_->FindClass("android/database/Cursor");
        const jmethodID move = cursor_class
                               ? env_->GetMethodID(cursor_class, "moveToFirst", "()Z") : nullptr;
        const jmethodID get_long = cursor_class
                                   ? env_->GetMethodID(cursor_class, "getLong", "(I)J") : nullptr;
        const jmethodID close = cursor_class
                                ? env_->GetMethodID(cursor_class, "close", "()V") : nullptr;
        if (exception("Cursor methods") || !move || !get_long || !close) {
            if (cursor_class) env_->DeleteLocalRef(cursor_class);
            env_->DeleteLocalRef(cursor);
            return nullptr;
        }
        jobject result = nullptr;
        bool cursor_failed = false;
        const jboolean moved = env_->CallBooleanMethod(cursor, move);
        const bool move_failed = exception("Cursor.moveToFirst");
        cursor_failed |= move_failed;
        if (!move_failed && moved == JNI_TRUE) {
            const jlong id = env_->CallLongMethod(cursor, get_long, 0);
            const bool id_failed = exception("Cursor.getLong id");
            const jlong stored_size = id_failed ? -1 :
                                      env_->CallLongMethod(cursor, get_long, 1);
            const bool size_failed = !id_failed && exception("Cursor.getLong size");
            cursor_failed |= id_failed || size_failed || id < 0 || stored_size < 0;
            if (!cursor_failed) {
                jclass content_uris = env_->FindClass("android/content/ContentUris");
                const jmethodID append = content_uris
                                         ? env_->GetStaticMethodID(
                                                   content_uris, "withAppendedId",
                                                   "(Landroid/net/Uri;J)Landroid/net/Uri;")
                                         : nullptr;
                const bool append_method_failed = exception("ContentUris method");
                if (append && !append_method_failed) {
                    result = env_->CallStaticObjectMethod(content_uris, append, collection_, id);
                    cursor_failed = exception("ContentUris.withAppendedId") || !result;
                } else {
                    cursor_failed = true;
                }
                if (content_uris) env_->DeleteLocalRef(content_uris);
                if (!cursor_failed) size = static_cast<uint64_t>(stored_size);
            }
        }
        env_->CallVoidMethod(cursor, close);
        const bool close_failed = exception("Cursor.close");
        env_->DeleteLocalRef(cursor_class);
        env_->DeleteLocalRef(cursor);
        ok = !cursor_failed && !close_failed;
        if (!ok && result) {
            env_->DeleteLocalRef(result);
            result = nullptr;
        }
        return result;
    }

    jobject content_values(std::string_view display_name, std::string_view mime_type,
                           bool pending) {
        jclass values_class = env_->FindClass("android/content/ContentValues");
        if (exception("ContentValues") || !values_class) return nullptr;
        const jmethodID constructor = env_->GetMethodID(values_class, "<init>", "()V");
        const jmethodID put_string = env_->GetMethodID(
                values_class, "put", "(Ljava/lang/String;Ljava/lang/String;)V");
        const jmethodID put_integer = env_->GetMethodID(
                values_class, "put", "(Ljava/lang/String;Ljava/lang/Integer;)V");
        if (exception("ContentValues methods") ||
            !constructor || !put_string || !put_integer) {
            env_->DeleteLocalRef(values_class);
            return nullptr;
        }
        jobject values = env_->NewObject(values_class, constructor);
        jclass integer_class = env_->FindClass("java/lang/Integer");
        const jmethodID integer_value = integer_class
                                        ? env_->GetStaticMethodID(
                                                  integer_class, "valueOf", "(I)Ljava/lang/Integer;")
                                        : nullptr;
        jobject pending_value = integer_value
                                ? env_->CallStaticObjectMethod(integer_class, integer_value,
                                                              pending ? 1 : 0)
                                : nullptr;
        const std::array<std::pair<const char *, std::string>, 3> strings = {{
                {"_display_name", std::string(display_name)},
                {"mime_type", std::string(mime_type)},
                {"relative_path", kRelativePath},
        }};
        for (const auto &[key_text, value_text] : strings) {
            jstring key = env_->NewStringUTF(key_text);
            jstring value = env_->NewStringUTF(value_text.c_str());
            env_->CallVoidMethod(values, put_string, key, value);
            env_->DeleteLocalRef(key);
            env_->DeleteLocalRef(value);
        }
        jstring pending_key = env_->NewStringUTF("is_pending");
        env_->CallVoidMethod(values, put_integer, pending_key, pending_value);
        env_->DeleteLocalRef(pending_key);
        if (pending_value) env_->DeleteLocalRef(pending_value);
        if (integer_class) env_->DeleteLocalRef(integer_class);
        env_->DeleteLocalRef(values_class);
        if (exception("ContentValues.put")) {
            if (values) env_->DeleteLocalRef(values);
            return nullptr;
        }
        return values;
    }

    jobject insert_pending(std::string_view display_name, std::string_view mime_type) {
        jobject values = content_values(display_name, mime_type, true);
        if (!values) return nullptr;
        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID insert = resolver_class
                                 ? env_->GetMethodID(
                                           resolver_class, "insert",
                                           "(Landroid/net/Uri;Landroid/content/ContentValues;)"
                                           "Landroid/net/Uri;")
                                 : nullptr;
        jobject result = insert ? env_->CallObjectMethod(resolver_, insert, collection_, values)
                                : nullptr;
        if (resolver_class) env_->DeleteLocalRef(resolver_class);
        env_->DeleteLocalRef(values);
        if (exception("ContentResolver.insert") || !result) {
            if (result) env_->DeleteLocalRef(result);
            return nullptr;
        }
        return result;
    }

    bool write_stream(jobject uri, std::istream &input) {
        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID open = resolver_class
                               ? env_->GetMethodID(
                                         resolver_class, "openOutputStream",
                                         "(Landroid/net/Uri;Ljava/lang/String;)Ljava/io/OutputStream;")
                               : nullptr;
        jstring mode = env_->NewStringUTF("w");
        jobject stream = open ? env_->CallObjectMethod(resolver_, open, uri, mode) : nullptr;
        if (mode) env_->DeleteLocalRef(mode);
        if (resolver_class) env_->DeleteLocalRef(resolver_class);
        if (exception("openOutputStream") || !stream) return false;
        jclass stream_class = env_->FindClass("java/io/OutputStream");
        const jmethodID write = stream_class
                                ? env_->GetMethodID(stream_class, "write", "([BII)V") : nullptr;
        const jmethodID flush = stream_class
                                ? env_->GetMethodID(stream_class, "flush", "()V") : nullptr;
        const jmethodID close = stream_class
                                ? env_->GetMethodID(stream_class, "close", "()V") : nullptr;
        jbyteArray bytes = env_->NewByteArray(static_cast<jsize>(kTransferBufferSize));
        bool ok = !exception("OutputStream methods") &&
                  write && flush && close && bytes;
        std::array<char, kTransferBufferSize> buffer{};
        while (ok && input) {
            input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            const std::streamsize count = input.gcount();
            if (count <= 0) break;
            env_->SetByteArrayRegion(bytes, 0, static_cast<jsize>(count),
                                     reinterpret_cast<const jbyte *>(buffer.data()));
            env_->CallVoidMethod(stream, write, bytes, 0, static_cast<jint>(count));
            if (exception("OutputStream.write")) ok = false;
        }
        if (input.bad()) ok = false;
        if (ok) env_->CallVoidMethod(stream, flush);
        if (exception("OutputStream.flush")) ok = false;
        env_->CallVoidMethod(stream, close);
        if (exception("OutputStream.close")) ok = false;
        if (bytes) env_->DeleteLocalRef(bytes);
        if (stream_class) env_->DeleteLocalRef(stream_class);
        env_->DeleteLocalRef(stream);
        return ok;
    }

    bool write_bytes(jobject uri, std::string_view content) {
        std::istringstream input(std::string(content), std::ios::binary);
        return write_stream(uri, input);
    }

    bool commit_pending(jobject uri, std::string_view display_name,
                        std::string_view mime_type) {
        jobject values = content_values(display_name, mime_type, false);
        if (!values) return false;
        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID update = resolver_class
                                 ? env_->GetMethodID(
                                           resolver_class, "update",
                                           "(Landroid/net/Uri;Landroid/content/ContentValues;"
                                           "Ljava/lang/String;[Ljava/lang/String;)I")
                                 : nullptr;
        const jint changed = update
                             ? env_->CallIntMethod(resolver_, update, uri, values, nullptr, nullptr)
                             : 0;
        if (resolver_class) env_->DeleteLocalRef(resolver_class);
        env_->DeleteLocalRef(values);
        const bool failed = exception("ContentResolver.update");
        return !failed && changed == 1;
    }

    bool delete_uri(jobject uri) {
        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID remove = resolver_class
                                 ? env_->GetMethodID(
                                           resolver_class, "delete",
                                           "(Landroid/net/Uri;Ljava/lang/String;"
                                           "[Ljava/lang/String;)I")
                                 : nullptr;
        if (remove) env_->CallIntMethod(resolver_, remove, uri, nullptr, nullptr);
        if (resolver_class) env_->DeleteLocalRef(resolver_class);
        const bool failed = exception("ContentResolver.delete uri");
        return !failed && remove;
    }

    bool delete_existing(std::string_view name) {
        jobjectArray arguments = selection_arguments(name);
        jstring selection = env_->NewStringUTF("_display_name=? AND relative_path=?");
        if (exception("delete arguments") || !arguments || !selection) {
            if (arguments) env_->DeleteLocalRef(arguments);
            if (selection) env_->DeleteLocalRef(selection);
            return false;
        }
        jclass resolver_class = env_->FindClass("android/content/ContentResolver");
        const jmethodID remove = resolver_class
                                 ? env_->GetMethodID(
                                           resolver_class, "delete",
                                           "(Landroid/net/Uri;Ljava/lang/String;"
                                           "[Ljava/lang/String;)I")
                                 : nullptr;
        if (remove) env_->CallIntMethod(resolver_, remove, collection_, selection, arguments);
        if (resolver_class) env_->DeleteLocalRef(resolver_class);
        env_->DeleteLocalRef(arguments);
        env_->DeleteLocalRef(selection);
        const bool failed = exception("ContentResolver.delete selection");
        return !failed && remove;
    }

    JNIEnv *env_ = nullptr;
    jobject application_ = nullptr;
    jobject resolver_ = nullptr;
    jobject collection_ = nullptr;
    uint32_t sequence_ = 0;
};

bool marker_present(const char *game_data_dir) {
    return game_data_dir &&
           access((std::string(game_data_dir) + "/files/so2-export-ready").c_str(), F_OK) == 0;
}

} // namespace

bool media_store_read_ai_overrides(JavaVM *vm, std::string &data) {
    data.clear();
    AttachedEnvironment attached(vm);
    MediaStoreBridge bridge(attached.get());
    if (!bridge.initialize()) return false;
    bool found = false;
    if (!bridge.read("ai-overrides.csv", data, found)) return false;
    if (!found || data == kOverrideHeader ||
        data == std::string_view(kOverrideHeader, sizeof(kOverrideHeader) - 2)) {
        data.clear();
    }
    return true;
}

bool media_store_replace_ai_overrides(JavaVM *vm, std::string_view data) {
    if (data.size() > kMaximumOverrideSize) return false;
    AttachedEnvironment attached(vm);
    MediaStoreBridge bridge(attached.get());
    return bridge.initialize() &&
           bridge.replace_text_file("ai-overrides.csv", data, "text/csv");
}

bool media_store_app_version(JavaVM *vm, std::string &version_name,
                             int64_t &version_code) {
    AttachedEnvironment attached(vm);
    MediaStoreBridge bridge(attached.get());
    return bridge.initialize() && bridge.app_version(version_name, version_code);
}

bool media_store_export_outputs(JavaVM *vm, const char *game_data_dir,
                                bool dump_success) {
    if (!vm || !game_data_dir) return false;
    AttachedEnvironment attached(vm);
    MediaStoreBridge bridge(attached.get());
    if (!bridge.initialize()) return false;
    const std::string files_dir = std::string(game_data_dir) + "/files/";
    const bool force = marker_present(game_data_dir);
    if (force && dump_success &&
        (!bridge.remove("dump.cs.txt") ||
         !bridge.remove("dump-readable.cs.txt"))) {
        LOGE("Cannot clean MediaProvider-renamed legacy C# exports");
        return false;
    }
    for (const Artifact &artifact : kArtifacts) {
        const std::string_view artifact_name(artifact.name);
        const bool diagnostic_artifact = artifact_name == "so2-dump-error.txt" ||
                                         artifact_name == "unsupported-build.json";
        const bool artifact_force = (force && (dump_success || diagnostic_artifact)) ||
                                    (dump_success && diagnostic_artifact);
        if (!bridge.sync_file(artifact.name, files_dir + artifact.name,
                              artifact.mime_type, artifact_force)) {
            LOGE("MediaStore export failed for %s", artifact.name);
            return false;
        }
    }
    if (!bridge.ensure_text_file("ai-overrides.csv", kOverrideHeader, "text/csv")) {
        LOGE("Cannot create AI override input in Download/so2dumper");
        return false;
    }
    std::ostringstream status;
    status << "project=so2_dumper\n"
           << "path=/storage/emulated/0/Download/so2dumper\n"
           << "dump_complete=" << (dump_success ? "true" : "false") << "\n"
           << "export_complete=true\n"
           << "pid=" << getpid() << "\n"
           << "exported_at_epoch=" << static_cast<long long>(std::time(nullptr)) << "\n";
    if (!bridge.replace_text_file("export-status.txt", status.str(), "text/plain")) {
        return false;
    }
    const std::string marker = files_dir + "so2-export-ready";
    if (std::remove(marker.c_str()) != 0 && errno != ENOENT) {
        LOGW("Cannot consume MediaStore export marker %s", marker.c_str());
    }
    LOGI("Exported %s result to Download/so2dumper through MediaStore",
         dump_success ? "verified" : "failure");
    return true;
}

} // namespace standoff2
