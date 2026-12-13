#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace keycheck {

    class Sha512 {
    public:
        static constexpr std::size_t kBlockSize = 128;

        Sha512() noexcept;
        void update(const std::uint8_t* data, std::size_t size) noexcept;
        std::array<std::uint8_t, 64> finish() noexcept;

    private:
        void compress(const std::uint8_t* block) noexcept;

        std::array<std::uint64_t, 8> state_{};
        std::array<std::uint8_t, kBlockSize> buffer_{};
        std::size_t buffered_ = 0;
        std::uint64_t total_ = 0;
    };

    void hmac_sha512(const std::uint8_t* key, std::size_t key_size,
                     const std::uint8_t* data, std::size_t data_size,
                     std::uint8_t out[64]) noexcept;

    void pbkdf2_hmac_sha512(const std::uint8_t* password, std::size_t password_size,
                            const std::uint8_t* salt, std::size_t salt_size,
                            std::uint32_t iterations, std::uint8_t out[64]) noexcept;

} // namespace keycheck