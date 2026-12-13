#pragma once

#include <secp256k1.h>

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace keycheck {

    struct Address {
        std::array<std::uint8_t, 20> bytes{};
        std::string checksummed;
        std::string lower;
    };

    struct Secp256k1Deleter {
        void operator()(secp256k1_context* context) const noexcept;
    };

    class Deriver {
    public:
        Deriver();
        Deriver(const Deriver&) = delete;
        Deriver& operator=(const Deriver&) = delete;

        std::optional<Address> derive(const std::array<std::uint8_t, 32>& private_key) const;

        const secp256k1_context* context() const noexcept { return context_.get(); }

    private:
        std::unique_ptr<secp256k1_context, Secp256k1Deleter> context_;
    };

    std::optional<std::array<std::uint8_t, 32>> parse_private_key(std::string_view hex);
    std::string to_checksum_address(const std::array<std::uint8_t, 20>& raw);

} // namespace keycheck