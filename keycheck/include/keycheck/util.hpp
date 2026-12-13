#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace keycheck {

    std::string to_lower(std::string_view text);
    std::string trim(std::string_view text);
    std::string collapse_spaces(std::string_view text);
    std::vector<std::string> split_words(std::string_view text);

} // namespace keycheck