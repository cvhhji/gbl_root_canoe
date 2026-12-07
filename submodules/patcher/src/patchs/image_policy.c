#include "patchs/image_policy.h"
#include <stdio.h>
#include <string.h>

static uint16_t read16(const unsigned char *p) {
    return p[0] | (uint16_t)p[1] << 8;
}

static uint32_t read32(const unsigned char *p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void write32(unsigned char *p, uint32_t value) {
    p[0] = value; p[1] = value >> 8; p[2] = value >> 16; p[3] = value >> 24;
}

static bool within(uint32_t at, uint32_t bytes, uint32_t size) {
    return at <= size && bytes <= size - at;
}

bool PatchImagePolicy(char *data, int32_t signed_size) {
    if (!data || signed_size < 256) return false;
    uint32_t size = (uint32_t)signed_size;
    unsigned char *p = (unsigned char *)data;
    uint32_t pe = read32(p + 60);
    if (memcmp(p, "MZ", 2) || !within(pe, 24, size) || memcmp(p + pe, "PE\0\0", 4) ||
        read16(p + pe + 4) != 0xaa64) return false;
    uint32_t optional = pe + 24, optbytes = read16(p + pe + 20), count = read16(p + pe + 6);
    if (optbytes < 112 || !within(optional, optbytes, size) || read16(p + optional) != 0x20b ||
        read16(p + optional + 68) != 10 || count == 0 || count > 96 ||
        !within(optional + optbytes, count * 40, size)) return false;
    uint32_t matches = 0, allow = 0, result = 0;
    for (uint32_t section = 0; section < count; section++) {
        const unsigned char *header = p + optional + optbytes + section * 40;
        uint32_t bytes = read32(header + 16), raw = read32(header + 20);
        if (!within(raw, bytes, size)) return false;
        if (!(read32(header + 36) & 0x20000000u)) continue;
        if ((raw & 3) || (bytes & 3)) return false;
        const unsigned char *text = p + raw;
        for (uint32_t at = 0; within(at, 4, bytes); at += 4) {
            uint32_t instruction = read32(text + at);
            if ((instruction & 0xfffffc00u) != 0x12000000u) continue;
            uint32_t first = at > 1024 ? at - 1024 : 0;
            uint32_t last = bytes - at > 1028 ? at + 1028 : bytes;
            uint32_t markers = 0, tails = 0, tail = 0;
            for (uint32_t offset = first; within(offset, 32, last); offset += 4) {
                if (read32(text + offset) == 0x52800028u &&
                    read32(text + offset + 4) == 0x52800729u) markers++;
                uint32_t value = read32(text + offset);
                if (value != 0x52800000u && (value & 0xffe0ffffu) != 0x2a0003e0u) continue;
                if ((read32(text + offset + 4) & 0xffc003ffu) != 0x910003ffu ||
                    (read32(text + offset + 8) & 0xfc000000u) != 0x94000000u ||
                    (read32(text + offset + 12) & 0xffc07fffu) != 0xa8c07bfdu) continue;
                for (uint32_t end = 16; end <= 24; end += 4) {
                    if (read32(text + offset + end) == 0xd50323bfu &&
                        read32(text + offset + end + 4) == 0xd65f03c0u) {
                        tail = offset; tails++; break;
                    }
                }
            }
            if (markers && tails == 1) {
                allow = raw + at; result = raw + tail; matches++;
            }
        }
    }
    if (matches != 1) {
        printf("Unsupported or ambiguous loader policy (%u matches)\n", matches);
        return false;
    }
    write32(p + allow, 0x52800020u | (read32(p + allow) & 31));
    write32(p + result, 0x52800000u);
    printf("Loader policy: allow=0x%X result=0x%X\n", allow, result);
    return true;
}
