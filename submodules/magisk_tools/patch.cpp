#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <strings.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <linux/fs.h>

#include "magiskboot.hpp"
#include "boot-rs.hpp"
#include "first_stage.hpp"

static bool write_all(int fd, const void *data, size_t size) {
    auto *p = static_cast<const char *>(data);
    while (size) {
        ssize_t written = write(fd, p, size);
        if (written < 0 && errno == EINTR) continue;
        if (written < 0) return false;
        if (written == 0) {
            errno = EIO;
            return false;
        }
        p += written;
        size -= static_cast<size_t>(written);
    }
    return true;
}

static void print_errno(const char *action, const char *path, int error) {
    fprintf(stdout, "[!] %s %s 失败: %s (errno=%d)\n",
            action, path, strerror(error), error);
}

static bool set_block_writable(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        print_errno("打开块设备", path, errno);
        return false;
    }

    int read_only = 0;
    if (ioctl(fd, BLKROGET, &read_only) != 0) {
        int error = errno;
        close(fd);
        print_errno("读取只读状态", path, error);
        return false;
    }
    if (read_only) {
        read_only = 0;
        if (ioctl(fd, BLKROSET, &read_only) != 0) {
            int error = errno;
            close(fd);
            print_errno("解除只读", path, error);
            return false;
        }
    }

    if (close(fd) != 0) {
        print_errno("关闭块设备", path, errno);
        return false;
    }
    return true;
}

static bool verify_written_image(const char *image, const char *block) {
    int image_fd = open(image, O_RDONLY | O_CLOEXEC);
    if (image_fd < 0) {
        print_errno("打开校验镜像", image, errno);
        return false;
    }
    int block_fd = open(block, O_RDONLY | O_CLOEXEC);
    if (block_fd < 0) {
        int error = errno;
        close(image_fd);
        print_errno("打开校验分区", block, error);
        return false;
    }

    char image_buf[65536];
    char block_buf[65536];
    bool ok = true;
    for (;;) {
        ssize_t image_size;
        do {
            image_size = read(image_fd, image_buf, sizeof(image_buf));
        } while (image_size < 0 && errno == EINTR);
        if (image_size < 0) {
            print_errno("读取校验镜像", image, errno);
            ok = false;
            break;
        }
        if (image_size == 0) break;

        size_t offset = 0;
        while (offset < static_cast<size_t>(image_size)) {
            ssize_t block_size = read(block_fd, block_buf + offset,
                                      static_cast<size_t>(image_size) - offset);
            if (block_size < 0 && errno == EINTR) continue;
            if (block_size <= 0) {
                if (block_size < 0) {
                    print_errno("读取校验分区", block, errno);
                } else {
                    fprintf(stdout, "[!] 校验分区提前结束: %s\n", block);
                }
                ok = false;
                break;
            }
            offset += static_cast<size_t>(block_size);
        }
        if (!ok ||
            memcmp(image_buf, block_buf, static_cast<size_t>(image_size)) != 0) {
            if (ok) fprintf(stdout, "[!] 写入后校验不一致: %s\n", block);
            ok = false;
            break;
        }
    }

    if (close(image_fd) != 0) ok = false;
    if (close(block_fd) != 0) ok = false;
    return ok;
}

static bool copy_file(const char *src, const char *dst, bool flush = false) {
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        print_errno("打开源文件", src, errno);
        return false;
    }
    if (flush && !set_block_writable(dst)) {
        close(sfd);
        return false;
    }

    int flags = O_WRONLY | O_CLOEXEC | (flush ? 0 : O_CREAT | O_TRUNC);
    int dfd = open(dst, flags, 0644);
    if (dfd < 0) {
        int error = errno;
        close(sfd);
        print_errno("打开目标", dst, error);
        return false;
    }

    if (flush) {
        struct stat source_info{};
        uint64_t block_size = 0;
        if (fstat(sfd, &source_info) != 0) {
            print_errno("读取镜像大小", src, errno);
            close(sfd);
            close(dfd);
            return false;
        }
        if (ioctl(dfd, BLKGETSIZE64, &block_size) != 0) {
            print_errno("读取分区大小", dst, errno);
            close(sfd);
            close(dfd);
            return false;
        }
        if (source_info.st_size <= 0 ||
            static_cast<uint64_t>(source_info.st_size) > block_size) {
            fprintf(stdout, "[!] 镜像大小无效或超过目标分区: %lld / %llu bytes\n",
                    static_cast<long long>(source_info.st_size),
                    static_cast<unsigned long long>(block_size));
            close(sfd);
            close(dfd);
            return false;
        }
    }

    char buf[65536];
    bool ok = true;
    for (;;) {
        ssize_t n = read(sfd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n < 0) {
                print_errno("读取源文件", src, errno);
                ok = false;
            }
            break;
        }
        if (!write_all(dfd, buf, static_cast<size_t>(n))) {
            print_errno("写入目标", dst, errno);
            ok = false;
            break;
        }
    }
    if (flush && ok && ioctl(dfd, BLKFLSBUF, 0) != 0) {
        print_errno("刷新块设备缓存", dst, errno);
        ok = false;
    }
    if (close(sfd) != 0) {
        print_errno("关闭源文件", src, errno);
        ok = false;
    }
    if (close(dfd) != 0) {
        print_errno("关闭目标", dst, errno);
        ok = false;
    }
    if (flush && ok) {
        ok = verify_written_image(src, dst);
    }
    return ok;
}

class WorkDir {
public:
    WorkDir() {
        bool created = false;
        for (unsigned int attempt = 0; attempt < 100; ++attempt) {
            int len = ssprintf(path_, sizeof(path_), ".patch_tools.%d.%u",
                               getpid(), attempt);
            if (len <= 0 || static_cast<size_t>(len) >= sizeof(path_)) return;
            if (mkdir(path_, 0700) == 0) {
                created = true;
                break;
            }
            if (errno != EEXIST) return;
        }
        if (!created) return;
        if (chdir(path_) != 0) {
            rmdir(path_);
            return;
        }
        ready_ = true;
    }

    ~WorkDir() {
        if (!ready_) return;
        if (chdir("..") == 0) rm_rf(path_);
    }

    explicit operator bool() const { return ready_; }

private:
    char path_[64]{};
    bool ready_ = false;
};

static bool file_exists(const char *filename) {
    struct stat st;
    return stat(filename, &st) == 0;
}

static bool write_file(const char *path, const void *data, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    bool ok = write_all(fd, data, size);
    if (close(fd) != 0) ok = false;
    return ok;
}

static bool filter_file(const char *path, std::string_view key) {
    std::string content = full_read(path);
    if (content.empty()) return true;

    std::string out;
    out.reserve(content.size());
    for (size_t pos = 0; pos < content.size();) {
        size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) nl = content.size();
        std::string_view line(content.data() + pos, nl - pos);
        if (!str_contains(line, key)) {
            out.append(line);
            out += '\n';
        }
        pos = nl + 1;
    }
    return out == content || write_file(path, out.data(), out.size());
}

static bool update_header_cmdline(const char *path, std::string_view param) {
    std::string content = full_read(path);
    if (content.empty()) return true;
    if (str_contains(content, param)) return true;

    std::string out;
    out.reserve(content.size() + param.size() + 1);
    bool found = false;
    for (size_t pos = 0; pos < content.size();) {
        size_t nl = content.find('\n', pos);
        if (nl == std::string::npos) nl = content.size();
        size_t len = nl - pos;
        if (len && content[pos + len - 1] == '\r') --len;
        std::string_view line(content.data() + pos, len);
        out.append(line);
        if (str_starts(line, "cmdline=")) {
            out += ' ';
            out += param;
            found = true;
        }
        out += '\n';
        pos = nl + 1;
    }
    return !found || write_file(path, out.data(), out.size());
}

static bool cpio_command(const char *archive, const char *command) {
    const char *args[] = {archive, command};
    return rust::cpio_commands(2, args);
}

static const char *parse_slot(const char *arg) {
    if (!arg) return nullptr;
    if (!strcasecmp(arg, "a") || !strcasecmp(arg, "_a")) return "_a";
    if (!strcasecmp(arg, "b") || !strcasecmp(arg, "_b")) return "_b";
    return nullptr;
}

static bool extract_entry(const char *archive, const char *entry) {
    unlink("tmp_modules.load.recovery");
    char command[256];
    ssprintf(command, sizeof(command), "extract %s tmp_modules.load.recovery", entry);
    return cpio_command(archive, command) && file_exists("tmp_modules.load.recovery");
}

int patch_vendor_boot(int argc, char *argv[]) {
    const bool image_mode = argc == 2;
    const char *slot = argc == 1 ? parse_slot(argv[0]) : nullptr;
    if (!image_mode && !slot) {
        fprintf(stderr, "Usage: patch_tools patch_vendor SLOT | INPUT.img OUTPUT.img\n");
        return 1;
    }
    std::string input, output;
    if (image_mode) {
        char cwd[4096];
        ssize_t length = readlink("/proc/self/cwd", cwd, sizeof(cwd) - 1);
        if (length <= 0 || static_cast<size_t>(length) >= sizeof(cwd) - 1) return 1;
        cwd[length] = '\0';
        auto absolute = [cwd](const char *path) {
            return path[0] == '/' ? std::string(path) : std::string(cwd) + "/" + path;
        };
        input = absolute(argv[0]);
        output = absolute(argv[1]);
        struct stat st{};
        if (lstat(output.c_str(), &st) == 0 || errno != ENOENT ||
            stat(input.c_str(), &st) || !S_ISREG(st.st_mode) ||
            st.st_size <= 0 || st.st_size > 256 * 1024 * 1024) {
            fprintf(stderr, "Invalid input or output already exists\n");
            return 1;
        }
    } else {
        input = std::string("/dev/block/by-name/vendor_boot") + slot;
        output = input;
    }
    WorkDir workdir;
    if (!workdir) {
        fprintf(stdout, "[!] 创建临时目录失败！\n");
        return 1;
    }
    if (!copy_file(input.c_str(), "vendor_boot.img")) {
        fprintf(stdout, "[!] 提取 vendor_boot%s 失败！\n", slot ? slot : " image");
        return 1;
    }
    if (unpack("vendor_boot.img", false, true) != 0) {
        fprintf(stdout, "[!] 解包 vendor_boot%s 失败！\n", slot ? slot : " image");
        return 1;
    }

    const char *target_cpio = file_exists("vendor_ramdisk/ramdisk.cpio")
            ? "vendor_ramdisk/ramdisk.cpio" : "ramdisk.cpio";
    if (!file_exists(target_cpio)) {
        fprintf(stdout, "[!] 解包失败或未找到 ramdisk\n");
        return 1;
    }

    const char *entry = "lib/modules/modules.load.recovery";
    if (!extract_entry(target_cpio, entry)) {
        entry = "modules.load.recovery";
        if (!extract_entry(target_cpio, entry)) {
            fprintf(stdout, "[!] 未找到 modules.load.recovery 文件\n");
            return 1;
        }
    }
    if (!filter_file("tmp_modules.load.recovery", "oplus_secure_guard_new")) {
        fprintf(stdout, "[!] 修改 modules.load.recovery 失败\n");
        return 1;
    }

    char command[256];
    ssprintf(command, sizeof(command), "add 0644 %s tmp_modules.load.recovery", entry);
    if (!cpio_command(target_cpio, command)) {
        fprintf(stdout, "[!] 写回 modules.load.recovery 失败\n");
        return 1;
    }

    if (file_exists("header") &&
        !update_header_cmdline("header", "module_blacklist=oplus_secure_guard_new")) {
        fprintf(stdout, "[!] 修改 vendor_boot cmdline 失败\n");
        return 1;
    }

    repack("vendor_boot.img", "new_vendor_boot.img");
    if (!file_exists("new_vendor_boot.img")) {
        fprintf(stdout, "[!] 打包 new_vendor_boot.img 失败\n");
        return 1;
    }
    if (image_mode) {
        std::string result = full_read("new_vendor_boot.img");
        if (result.empty()) return 1;
        int fd = open(output.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_SYNC, 0600);
        if (fd < 0) return 1;
        bool ok = write_all(fd, result.data(), result.size());
        if (close(fd)) ok = false;
        if (!ok) unlink(output.c_str());
        return ok ? 0 : 1;
    }
    if (!copy_file("new_vendor_boot.img", output.c_str(), true)) {
        fprintf(stdout, "[!] 写入 vendor_boot%s 失败！\n", slot ? slot : " image");
        return 1;
    }

    fprintf(stdout, "[+] 修补完成: vendor_boot%s\n", slot ? slot : " image");
    return 0;
}

int patch_first_stage(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: patch_tools patch_first_stage INPUT.img OUTPUT.img\n");
        return 1;
    }
    char cwd[4096];
    ssize_t length = readlink("/proc/self/cwd", cwd, sizeof(cwd) - 1);
    if (length <= 0 || static_cast<size_t>(length) >= sizeof(cwd) - 1) return 1;
    cwd[length] = '\0';
    auto absolute = [cwd](const char *path) {
        return path[0] == '/' ? std::string(path) : std::string(cwd) + "/" + path;
    };
    std::string input = absolute(argv[0]), output = absolute(argv[1]);
    struct stat st{};
    if (lstat(output.c_str(), &st) == 0 || errno != ENOENT ||
        stat(input.c_str(), &st) || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > 64 * 1024 * 1024) {
        fprintf(stderr, "Invalid input or output already exists\n");
        return 1;
    }
    std::string source = full_read(input.c_str());
    first_stage::Image info;
    if (!first_stage::image_info(source, info)) {
        fprintf(stderr, "Unsupported init_boot image or boot signature\n");
        return 1;
    }
    WorkDir workdir;
    if (!workdir || !write_file("input.img", source.data(), source.size()) ||
        unpack("input.img", false, false) != 0 || !file_exists("ramdisk.cpio")) return 1;
    std::string cpio = full_read("ramdisk.cpio"), entry, error;
    bool changed = false;
    if (cpio.size() > 128 * 1024 * 1024 || !first_stage::patch_cpio(cpio, changed, entry, error)) {
        fprintf(stderr, "%s\n", error.empty() ? "Ramdisk is too large" : error.c_str());
        return 1;
    }
    fprintf(stdout, "First-stage entry: %s; %s\n", entry.c_str(), changed ? "patched" : "already patched");
    std::string result = source;
    if (changed) {
        if (!write_file("ramdisk.cpio", cpio.data(), cpio.size())) return 1;
        unsetenv("PATCHVBMETAFLAG");
        repack("input.img", "patched.img");
        result = full_read("patched.img");
        if (!first_stage::preserved_image(source, result) ||
            unpack("patched.img", false, false) != 0 || full_read("ramdisk.cpio") != cpio) {
            fprintf(stderr, "Repacked init_boot verification failed\n");
            return 1;
        }
    }
    int fd = open(output.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_SYNC, 0600);
    if (fd < 0) return 1;
    bool ok = write_all(fd, result.data(), result.size());
    if (close(fd)) ok = false;
    if (!ok) unlink(output.c_str());
    return ok ? 0 : 1;
}
