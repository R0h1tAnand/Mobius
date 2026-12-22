// Deliberately vulnerable. The bugs below are the point of this file.
#include "tlv.h"

#include <cstring>

namespace {

constexpr std::uint8_t kName = 1;
constexpr std::uint8_t kChecksum = 2;

void read_name(const std::uint8_t *value, std::size_t length) {
    char name[16];
    std::memcpy(name, value, length);  // BUG: stack overflow when length > 16
    volatile char sink = name[0];
    (void)sink;
}

void read_checksum(const std::uint8_t *value) {
    // BUG: reads four bytes without checking the record length
    std::uint32_t checksum;
    std::memcpy(&checksum, value, sizeof(checksum));
    volatile std::uint32_t sink = checksum;
    (void)sink;
}

}  // namespace

int tlv_parse(const std::uint8_t *data, std::size_t size) {
    if (size < 4 || std::memcmp(data, "TLV1", 4) != 0) return -1;

    int records = 0;
    std::size_t offset = 4;
    while (offset + 2 <= size) {
        const std::uint8_t type = data[offset];
        const std::size_t length = data[offset + 1];
        offset += 2;
        if (length > size - offset) break;
        if (type == kName) read_name(data + offset, length);
        if (type == kChecksum) read_checksum(data + offset);
        offset += length;
        ++records;
    }
    return records;
}
