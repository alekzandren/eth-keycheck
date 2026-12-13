#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace keycheck {

    class Sha256 {
    public:
        static constexpr std::size_t kBlockSize = 64;

        Sha256() noexcept;
        void update(const std::uint8_t* data, std::size_t size) noexcept;
        std::array<std::uint8_t, 32> finish() noexcept;

    private:
        void compress(const std::uint8_t* block) noexcept;

        std::array<std::uint32_t, 8> state_{};
        std::array<std::uint8_t, kBlockSize> buffer_{};
        std::size_t buffered_ = 0;
        std::uint64_t total_ = 0;
    };

    std::array<std::uint8_t, 32> sha256(const std::uint8_t* data, std::size_t size) noexcept;

} // namespace keycheck