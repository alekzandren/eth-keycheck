#include "keycheck/hex.hpp"

namespace keycheck {

    namespace {

        constexpr int hex_value(char c) noexcept {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

    } // namespace

    std::optional<std::vector<std::uint8_t>> hex_decode(std::string_view text) {
        if (text.size() % 2 != 0) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> out;
        out.reserve(text.size() / 2);
        for (std::size_t i = 0; i < text.size(); i += 2) {
            const int hi = hex_value(text[i]);
            const int lo = hex_value(text[i + 1]);
            if (hi < 0 || lo < 0) {
                return std::nullopt;
            }
            out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        }
        return out;
    }

    std::string hex_encode(const std::uint8_t* data, std::size_t size) {
        static constexpr char kDigits[] = "0123456789abcdef";
        std::string out;
        out.reserve(size * 2);
        for (std::size_t i = 0; i < size; ++i) {
            out.push_back(kDigits[data[i] >> 4]);
            out.push_back(kDigits[data[i] & 0x0FU]);
        }
        return out;
    }

} // namespace keycheck