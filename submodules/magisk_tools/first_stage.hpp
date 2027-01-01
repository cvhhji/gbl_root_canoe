#pragma once

#include <algorithm>
#include <array>
#include <cstring>
#include <elf.h>
#include <string>
#include <string_view>
#include <vector>

namespace first_stage {

struct Segment {
    uint64_t offset;
    uint64_t address;
    uint64_t size;
    uint32_t flags;
};

struct Word {
    uint32_t value;
    uint32_t mask = 0xffffffff;
};

static uint32_t word(std::string_view data, size_t at) {
    uint32_t value;
    memcpy(&value, data.data() + at, sizeof(value));
    return value;
}

static bool contains(size_t size, uint64_t at, uint64_t count) {
    return at <= size && count <= size - at;
}

static bool segments(std::string_view data, std::vector<Segment> &result) {
    if (data.size() < sizeof(Elf64_Ehdr)) return false;
    Elf64_Ehdr header;
    memcpy(&header, data.data(), sizeof(header));
    if (memcmp(header.e_ident, "\177ELF\2\1\1", 7) ||
        header.e_machine != EM_AARCH64 || header.e_version != EV_CURRENT ||
        (header.e_type != ET_DYN && header.e_type != ET_EXEC) ||
        header.e_ehsize != sizeof(header) || header.e_phentsize != sizeof(Elf64_Phdr) ||
        !header.e_phnum || header.e_phnum > 128 ||
        !contains(data.size(), header.e_phoff, uint64_t(header.e_phnum) * sizeof(Elf64_Phdr))) return false;
    for (size_t i = 0; i < header.e_phnum; ++i) {
        Elf64_Phdr p;
        memcpy(&p, data.data() + header.e_phoff + i * sizeof(p), sizeof(p));
        if (p.p_type != PT_LOAD) continue;
        if (p.p_filesz > p.p_memsz || !contains(data.size(), p.p_offset, p.p_filesz) ||
            ((p.p_flags & PF_X) && ((p.p_offset | p.p_vaddr) & 3)) ||
            p.p_vaddr > UINT64_MAX - p.p_memsz || ((p.p_flags & PF_X) && (p.p_flags & PF_W))) return false;
        result.push_back({p.p_offset, p.p_vaddr, p.p_filesz, p.p_flags});
    }
    return !result.empty();
}

static bool string_reference(std::string_view data, const std::vector<Segment> &loads,
                             const Segment &code, size_t at, std::string_view expected) {
    if (!contains(code.offset + code.size, at, 8)) return false;
    uint32_t adrp = word(data, at), add = word(data, at + 4);
    if ((adrp & 0x9f000000) != 0x90000000 || (add & 0xffc00000) != 0x91000000 ||
        (adrp & 31) != ((add >> 5) & 31) || (adrp & 31) != (add & 31)) return false;
    int64_t immediate = ((adrp >> 5) & 0x7ffff) * 4 | ((adrp >> 29) & 3);
    if (immediate & 0x100000) immediate -= 0x200000;
    uint64_t pc = code.address + at - code.offset;
    uint64_t address = (pc & ~uint64_t(4095)) + immediate * 4096 + ((add >> 10) & 4095);
    for (const auto &load : loads) {
        if (!(load.flags & PF_R) || address < load.address) continue;
        uint64_t delta = address - load.address;
        if (delta <= load.size && expected.size() + 1 <= load.size - delta) {
            size_t offset = load.offset + delta;
            return data.substr(offset, expected.size()) == expected && data[offset + expected.size()] == '\0';
        }
    }
    return false;
}

template<size_t N>
static bool matches(std::string_view data, size_t at, const Word (&pattern)[N]) {
    if (!contains(data.size(), at, N * 4)) return false;
    for (size_t i = 0; i < N; ++i) {
        if ((word(data, at + i * 4) & pattern[i].mask) != pattern[i].value) return false;
    }
    return true;
}

static bool patch_init(std::string &data, bool &changed, std::string &error) {
    static const Word permissive[] = {
        {0xa9024ff4}, {0x910043fd}, {0x94000000, 0xfc000000}, {0x36000180},
        {0x90000000, 0x9f00001f}, {0x91000000, 0xffc003ff}, {0x2a1f03e1},
        {0x94000000, 0xfc000000}, {0x34000060}, {0x52800020}, {0x14000006},
        {0x52800040}, {0xaa1f03e1}, {0x94000000, 0xfc000000}, {0x370000e0},
        {0x2a1f03e0}, {0xa9424ff4}, {0xa9417bfd}, {0x9100c3ff}, {0xd50323bf}, {0xd65f03c0}
    };
    static const Word hashtree[] = {
        {0xd503245f}, {0xb4000621}, {0xb9404008}, {0x7100051f}, {0x540005c0},
        {0xa940240a}, {0xeb0a013f}, {0x54000560}, {0xd503233f}, {0xa9bd7bfd},
        {0xf9000bf5}, {0xa9024ff4}, {0x910003fd}, {0x121f7908}, {0xaa0103f3}, {0x7100091f}
    };
    static const Word disabled[] = {
        {0x52800040}, {0xaa1f03e1}, {0x94000000, 0xfc000000}, {0x2a0003e8},
        {0x52800040}, {0x360004c8}
    };
    static const Word standalone[] = {
        {0xa90257f6}, {0xa9034ff4}, {0x910043fd}, {0xb9404008}, {0x121f7915},
        {0x71000abf}, {0x540000c1}, {0xaa0103f3}, {0x52800080}, {0xaa1f03e1},
        {0x94000000, 0xfc000000}, {0x37000120}, {0x71000abf}, {0x1a9f17e0},
        {0xa9434ff4}, {0xa94257f6}, {0xa9417bfd}, {0x910103ff}, {0xd50323bf}, {0xd65f03c0}
    };
    static const uint32_t original[] = {0xd503233f, 0xd100c3ff, 0xa9017bfd};
    static const uint32_t standalone_original[] = {0xd503233f, 0xd10103ff, 0xa9017bfd};
    static const uint32_t replacement[] = {0xd503245f, 0x52800020, 0xd65f03c0};
    std::vector<Segment> loads;
    if (!segments(data, loads)) {
        error = "First-stage init is not a supported ARM64 ELF";
        return false;
    }
    std::vector<size_t> allow, tree, keys;
    for (const auto &load : loads) {
        if (!(load.flags & PF_X)) continue;
        for (size_t at = load.offset; contains(load.offset + load.size, at, 0x104); at += 4) {
            if (matches(data, at + 12, permissive) &&
                (!memcmp(data.data() + at, original, sizeof(original)) ||
                 !memcmp(data.data() + at, replacement, sizeof(replacement))) &&
                string_reference(data, loads, load, at + 28, "/metadata/gsi/dsu/avb_enforce") &&
                string_reference(data, loads, load, at + 160,
                                 "Enforcing AVB verification when the device is unlocked")) allow.push_back(at);
            if (matches(data, at, hashtree) &&
                (word(data, at + 64) == 0x54000481 || word(data, at + 64) == 0xd503201f) &&
                matches(data, at + 68, disabled) &&
                word(data, at + 200) == 0x52800020 && word(data, at + 204) == 0xd65f03c0 &&
                word(data, at + 208) == 0x12000041 &&
                string_reference(data, loads, load, at + 156, "AVB HASHTREE disabled on: ")) tree.push_back(at);
            if (matches(data, at + 12, standalone) &&
                (!memcmp(data.data() + at, standalone_original, sizeof(standalone_original)) ||
                 !memcmp(data.data() + at, replacement, sizeof(replacement))) &&
                word(data, at + 148) == 0x528006c2 && word(data, at + 176) == 0x17ffffe3 &&
                string_reference(data, loads, load, at + 140,
                                 "Top-level vbmeta is disabled, skip Hashtree setup for ")) keys.push_back(at);
        }
    }
    if (allow.size() != 1 || tree.size() != 1 || keys.size() != 1) {
        error = "Unsupported or ambiguous first-stage AVB functions (" + std::to_string(allow.size()) +
                ", " + std::to_string(tree.size()) + ", " + std::to_string(keys.size()) + ")";
        return false;
    }
    std::array<std::array<size_t, 2>, 3> ranges = {{{allow[0], 0xc4}, {tree[0], 0x104}, {keys[0], 0xb4}}};
    for (size_t i = 0; i < ranges.size(); ++i) {
        for (size_t j = i + 1; j < ranges.size(); ++j) {
            if (ranges[i][0] < ranges[j][0] + ranges[j][1] &&
                ranges[j][0] < ranges[i][0] + ranges[i][1]) {
                error = "Overlapping first-stage functions";
                return false;
            }
        }
    }
    changed = memcmp(data.data() + allow[0], replacement, sizeof(replacement)) ||
              memcmp(data.data() + keys[0], replacement, sizeof(replacement)) ||
              word(data, tree[0] + 64) != 0xd503201f;
    memcpy(data.data() + allow[0], replacement, sizeof(replacement));
    memcpy(data.data() + keys[0], replacement, sizeof(replacement));
    uint32_t nop = 0xd503201f;
    memcpy(data.data() + tree[0] + 64, &nop, sizeof(nop));
    return true;
}

// Newer Android 16 init builds use larger stack frames and a different
// instruction layout for the same first-stage AVB hooks. Keep the original
// layout as the primary match and fall back to this one only when needed.
static bool patch_init_v2(std::string &data, bool &changed, std::string &error) {
    static const Word allow[] = {
        {0xa9034ff4}, {0x910083fd}, {0xd53bd053}, {0xf9401668}, {0xf81f83a8},
        {0x94000000, 0xfc000000}, {0x36000180}, {0x90000000, 0x9f00001f},
        {0x91000000, 0xffc003ff}, {0x2a1f03e1}, {0x94000000, 0xfc000000},
        {0x34000060}, {0x52800020}, {0x14000006}, {0x52800040}, {0xaa1f03e1},
        {0x94000000, 0xfc000000}, {0x37000160}, {0x2a1f03e0}
    };
    static const Word tree[] = {
        {0xd503233f}, {0xd10103ff}, {0xa9017bfd}, {0xa90257f6}, {0xa9034ff4},
        {0x910043fd}, {0xd53bd054}, {0xaa0003e8}, {0x52800020}, {0xf9401689},
        {0xf90007e9}, {0xb40006a1}, {0xb9404109}, {0x7100053f}, {0x54000640},
        {0xa940290b}, {0xeb0b015f}, {0x540005e0}, {0x121f7929}, {0xaa0103f3},
        {0x7100093f}
    };
    static const Word disabled[] = {
        {0x52800040}, {0xaa1f03e1}, {0x94000000, 0xfc000000},
        {0x2a0003e8}, {0x52800040}, {0x360004a8}
    };
    static const Word keys[] = {
        {0xf90013f7}, {0xa90357f6}, {0xa9044ff4}, {0x910043fd}, {0xd53bd055},
        {0xf94016a8}, {0xf90007e8}, {0xb9404008}, {0x121f7916}, {0x71000adf},
        {0x540000c1}, {0xaa0103f3}, {0x52800080}, {0xaa1f03e1},
        {0x94000000, 0xfc000000}, {0x370001c0}, {0xf94016a8}, {0xf94007e9},
        {0x71000adf}, {0x1a9f17e0}
    };
    static const uint32_t allow_original[] = {0xd503233f, 0xd10103ff, 0xa9027bfd};
    static const uint32_t keys_original[] = {0xd503233f, 0xd10143ff, 0xa9017bfd};
    static const uint32_t replacement[] = {0xd503245f, 0x52800020, 0xd65f03c0};
    std::vector<Segment> loads;
    if (!segments(data, loads)) {
        error = "First-stage init is not a supported ARM64 ELF";
        return false;
    }
    std::vector<size_t> allow_hits, tree_hits, keys_hits;
    for (const auto &load : loads) {
        if (!(load.flags & PF_X)) continue;
        for (size_t at = load.offset; contains(load.offset + load.size, at, 0x110); at += 4) {
            if (matches(data, at + 12, allow) &&
                (!memcmp(data.data() + at, allow_original, sizeof(allow_original)) ||
                 !memcmp(data.data() + at, replacement, sizeof(replacement))) &&
                string_reference(data, loads, load, at + 40, "/metadata/gsi/dsu/avb_enforce") &&
                string_reference(data, loads, load, at + 192,
                                 "Enforcing AVB verification when the device is unlocked")) allow_hits.push_back(at);
            if (matches(data, at, tree) &&
                (word(data, at + 84) == 0x54000461 || word(data, at + 84) == 0xd503201f) &&
                matches(data, at + 88, disabled) &&
                string_reference(data, loads, load, at + 180, "AVB HASHTREE disabled on: ") &&
                word(data, at + 224) == 0x12000041) tree_hits.push_back(at);
            if (matches(data, at + 12, keys) &&
                (!memcmp(data.data() + at, keys_original, sizeof(keys_original)) ||
                 !memcmp(data.data() + at, replacement, sizeof(replacement))) &&
                string_reference(data, loads, load, at + 176,
                                 "Top-level vbmeta is disabled, skip Hashtree setup for ")) keys_hits.push_back(at);
        }
    }
    if (allow_hits.size() != 1 || tree_hits.size() != 1 || keys_hits.size() != 1) {
        error = "Unsupported or ambiguous first-stage AVB functions (v2: " +
                std::to_string(allow_hits.size()) + ", " + std::to_string(tree_hits.size()) +
                ", " + std::to_string(keys_hits.size()) + ")";
        return false;
    }
    std::array<std::array<size_t, 2>, 3> ranges = {{{allow_hits[0], 0x88}, {tree_hits[0], 0x110}, {keys_hits[0], 0x80}}};
    for (size_t i = 0; i < ranges.size(); ++i) {
        for (size_t j = i + 1; j < ranges.size(); ++j) {
            if (ranges[i][0] < ranges[j][0] + ranges[j][1] &&
                ranges[j][0] < ranges[i][0] + ranges[i][1]) {
                error = "Overlapping first-stage functions";
                return false;
            }
        }
    }
    changed = memcmp(data.data() + allow_hits[0], replacement, sizeof(replacement)) ||
              memcmp(data.data() + keys_hits[0], replacement, sizeof(replacement)) ||
              word(data, tree_hits[0] + 84) != 0xd503201f;
    memcpy(data.data() + allow_hits[0], replacement, sizeof(replacement));
    memcpy(data.data() + keys_hits[0], replacement, sizeof(replacement));
    uint32_t nop = 0xd503201f;
    memcpy(data.data() + tree_hits[0] + 84, &nop, sizeof(nop));
    return true;
}

struct Entry {
    std::string_view name;
    size_t header;
    size_t offset;
    size_t size;
    uint32_t mode;
    bool checksum;
};

static bool hex(std::string_view text, uint32_t &value) {
    value = 0;
    for (char c : text) {
        uint32_t digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
        else return false;
        value = value * 16 + digit;
    }
    return true;
}

static bool patch_cpio(std::string &cpio, bool &changed, std::string &entry_name, std::string &error) {
    std::vector<Entry> entries;
    bool trailer = false;
    for (size_t at = 0; contains(cpio.size(), at, 110);) {
        auto header = std::string_view(cpio).substr(at, 110);
        if (header.substr(0, 6) != "070701" && header.substr(0, 6) != "070702") break;
        std::array<uint32_t, 13> fields{};
        for (size_t i = 0; i < fields.size(); ++i) {
            if (!hex(header.substr(6 + i * 8, 8), fields[i])) {
                error = "Invalid CPIO header";
                return false;
            }
        }
        size_t n = fields[11], size = fields[6];
        if (!n || !contains(cpio.size(), at + 110, n) || cpio[at + 109 + n] != '\0') break;
        std::string_view name(cpio.data() + at + 110, n - 1);
        if (name.find('\0') != name.npos || name.empty()) break;
        size_t offset = (at + 110 + n + 3) & ~size_t(3);
        if (!contains(cpio.size(), offset, size)) break;
        bool checksum = header[5] == '2';
        if (checksum) {
            uint32_t sum = 0;
            for (size_t i = 0; i < size; ++i) sum += static_cast<unsigned char>(cpio[offset + i]);
            if (sum != fields[12]) break;
        }
        if (name == "TRAILER!!!") {
            trailer = size == 0;
            size_t end = offset;
            while (end < cpio.size() && cpio[end] == '\0') ++end;
            trailer = trailer && end == cpio.size();
            break;
        }
        bool conflict = std::any_of(entries.begin(), entries.end(), [name, &fields, size](const Entry &e) {
            return e.name == name && ((e.mode & 0170000) != 0040000 ||
                   (fields[1] & 0170000) != 0040000 || e.size != 0 || size != 0);
        });
        if (conflict) break;
        if (entries.size() >= 16384) break;
        entries.push_back({name, at, offset, size, fields[1], checksum});
        at = (offset + size + 3) & ~size_t(3);
    }
    if (!trailer) {
        error = "Invalid, duplicate or concatenated CPIO archive";
        return false;
    }
    const Entry *init = nullptr, *real = nullptr;
    for (const auto &entry : entries) {
        if (entry.name == "init") init = &entry;
        if (entry.name == "init.real") real = &entry;
    }
    if (!init || (init->mode & 0170000) != 0100000) {
        error = "Ramdisk has no regular init";
        return false;
    }
    const Entry *target = init;
    if (real) {
        if ((real->mode & 0170000) != 0100000 ||
            std::string_view(cpio).substr(init->offset, init->size).find("init.real") == std::string_view::npos) {
            error = "Unsupported init.real wrapper";
            return false;
        }
        target = real;
    }
    std::string content = cpio.substr(target->offset, target->size);
    if (!patch_init(content, changed, error)) {
        std::string v2_error;
        if (!patch_init_v2(content, changed, v2_error)) {
            error += " | " + v2_error;
            return false;
        }
        error.clear();
    }
    entry_name = target->name;
    memcpy(cpio.data() + target->offset, content.data(), content.size());
    if (target->checksum) {
        uint32_t sum = 0;
        for (unsigned char c : content) sum += c;
        constexpr char digits[] = "0123456789abcdef";
        for (size_t i = 0; i < 8; ++i) {
            cpio[target->header + 102 + i] = digits[(sum >> ((7 - i) * 4)) & 15];
        }
    }
    return true;
}

struct Image {
    uint32_t ramdisk_size = 0;
    uint64_t vbmeta_offset = 0;
    uint64_t vbmeta_size = 0;
};

static uint64_t big64(std::string_view data, size_t at) {
    uint64_t result = 0;
    for (size_t i = 0; i < 8; ++i) result = (result << 8) | static_cast<unsigned char>(data[at + i]);
    return result;
}

static bool image_info(std::string_view data, Image &info) {
    if (data.size() < 8192 || data.size() > 64 * 1024 * 1024 || data.size() % 4096 ||
        data.substr(0, 8) != "ANDROID!" || word(data, 8) != 0 ||
        (word(data, 40) != 3 && word(data, 40) != 4) ||
        word(data, 20) != (word(data, 40) == 4 ? 1584 : 1580) ||
        (word(data, 40) == 4 && word(data, 1580) != 0)) return false;
    info.ramdisk_size = word(data, 12);
    if (!info.ramdisk_size || !contains(data.size(), 4096, info.ramdisk_size)) return false;
    size_t at = data.size() - 64;
    if (data.substr(at, 4) != "AVBf") return true;
    if (word(data, at + 4) != 0x01000000 || word(data, at + 8) != 0) return false;
    uint64_t original = big64(data, at + 12);
    info.vbmeta_offset = big64(data, at + 20);
    info.vbmeta_size = big64(data, at + 28);
    return original >= 4096 + uint64_t(info.ramdisk_size) && original <= info.vbmeta_offset &&
           info.vbmeta_size >= 256 && contains(at, info.vbmeta_offset, info.vbmeta_size) &&
           data.substr(info.vbmeta_offset, 4) == "AVB0";
}

static bool preserved_image(std::string_view before, std::string_view after) {
    Image a, b;
    if (before.size() != after.size() || !image_info(before, a) || !image_info(after, b) ||
        before.substr(0, 12) != after.substr(0, 12) || before.substr(16, 4080) != after.substr(16, 4080) ||
        a.vbmeta_size != b.vbmeta_size || bool(a.vbmeta_size) != bool(b.vbmeta_size)) return false;
    if (!a.vbmeta_size) return true;
    size_t at = before.size() - 64;
    return before.substr(a.vbmeta_offset, a.vbmeta_size) == after.substr(b.vbmeta_offset, b.vbmeta_size) &&
           before.substr(at, 12) == after.substr(at, 12) && before.substr(at + 28) == after.substr(at + 28);
}

}
