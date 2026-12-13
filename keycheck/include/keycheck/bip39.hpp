#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace keycheck {

    class WordList {
    public:
        static WordList load(const std::filesystem::path& path);

        bool empty() const noexcept { return index_.empty(); }
        std::optional<std::uint16_t> index_of(std::string_view word) const;

    private:
        std::unordered_map<std::string, std::uint16_t> index_;
    };

    bool validate_mnemonic(const std::vector<std::string>& words, const WordList& list);
    std::array<std::uint8_t, 64> mnemonic_to_seed(const std::vector<std::string>& words,
                                                  std::string_view passphrase);

} // namespace keycheck