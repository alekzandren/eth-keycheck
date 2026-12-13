#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace keycheck {

    std::optional<std::vector<std::uint8_t>> hex_decode(std::string_view text);
    std::string hex_encode(const std::uint8_t* data, std::size_t size);

} // namespace keycheck