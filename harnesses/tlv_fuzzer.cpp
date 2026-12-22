#include <cstddef>
#include <cstdint>

#include "tlv.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    tlv_parse(data, size);
    return 0;
}
