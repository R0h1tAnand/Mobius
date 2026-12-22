#pragma once

#include <cstddef>
#include <cstdint>

// Parses "TLV1" followed by records of: type (1 byte), length (1 byte), value.
// Returns the number of records read, or -1 if the header is wrong.
int tlv_parse(const std::uint8_t *data, std::size_t size);
