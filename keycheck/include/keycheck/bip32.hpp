#pragma once

#include <secp256k1.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace keycheck {

    std::optional<std::array<std::uint8_t, 32>> derive_path(const secp256k1_context* context,
                                                            const std::array<std::uint8_t, 64>& seed,
                                                            std::string_view path);

} // namespace keycheck