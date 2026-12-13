#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace keycheck {

    std::array<std::uint8_t, 32> keccak256(const std::uint8_t* data, std::size_t size);

} // namespace keycheck